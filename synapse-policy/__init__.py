"""TeleCrypt capability policy for pinned, unmodified upstream Synapse.

Cashier owns entitlements and accounting; Synapse owns events and media metadata.
Client deletion is synchronous and owner authenticated.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from synapse.api.errors import Codes, SynapseError
from synapse.util.async_helpers import Linearizer
from synapse.module_api import ModuleApi, NOT_SPAM, make_deferred_yieldable
from twisted.internet import threads
from synapse.http.server import DirectServeJsonResource

logger = logging.getLogger(__name__)

PAID = "paid"
# MatrixRTC uses state membership plus these SDK timeline signals.
PERMITTED_TIMELINE_EVENTS = frozenset((
    "m.room.encrypted", "m.room.redaction",
    "io.element.call.encryption_keys",
    "org.matrix.msc4075.call.notify",
    "org.matrix.msc4075.rtc.notification",
    "org.matrix.msc4310.rtc.decline",
))
VAULT_TYPE = "org.matrix.msc3088.purpose"
VAULT_STATE_KEY = "org.matrix.msc3089.data_tree"
VAULT_ENABLED = "org.matrix.msc3088.enabled"
# Stock Synapse generates ordinary local IDs with random_string(24), ASCII letters.
# URL-preview IDs are date-prefixed and must never reach the ordinary media deleter.
LOCAL_MEDIA_ID = re.compile(r"[A-Za-z]{24}\Z")
# The stock client JsonResource is a leaf. HAProxy maps the public client URL
# to this module resource outside that leaf.
OWNER_MEDIA_PATH = "/_telecrypt/media"

_DENIAL_MESSAGE = (
    "TeleCrypt requires encrypted conversations. "
    "Use an encrypted room or open Plan if this account is suspended."
)
_STORAGE_DENIAL_MESSAGE = (
    "Storage rooms require an active paid capability with uploads enabled. "
    "Open Plan to restore uploads."
)


def _event_type(event: Any) -> str | None:
    return event.get("type") if isinstance(event, Mapping) else getattr(event, "type", None)


def _event_state_key(event: Any) -> str | None:
    return event.get("state_key") if isinstance(event, Mapping) else getattr(event, "state_key", None)


def _event_content(event: Any) -> Mapping[str, Any]:
    content = event.get("content", {}) if isinstance(event, Mapping) else getattr(event, "content", {})
    return content if isinstance(content, Mapping) else {}


def _is_vault_event(event: Any) -> bool:
    return (
        _event_type(event) == VAULT_TYPE
        and _event_state_key(event) == VAULT_STATE_KEY
        and _event_content(event).get(VAULT_ENABLED) is True
    )


def _local_media_id(value: Any) -> bool:
    return isinstance(value, str) and LOCAL_MEDIA_ID.fullmatch(value) is not None


class TcController:
    """Apply local entitlement state through stock Synapse callbacks."""

    def __init__(self, config: dict[str, Any], api: ModuleApi) -> None:
        self._api = api
        # These pinned internals are necessary: stock ModuleApi has no committed-media
        # lookup/deletion API. The module is tested against the exact upstream image.
        self._store = api._hs.get_datastores().main
        self._clock = api._hs.get_clock()
        api.register_web_resource(OWNER_MEDIA_PATH, OwnerMediaResource(self))
        api.register_media_repository_callbacks(
            is_user_allowed_to_upload_media_of_size=self.is_user_allowed_to_upload_media_of_size,
        )
        api.register_spam_checker_callbacks(
            user_may_create_room=self.user_may_create_room,
            check_event_for_spam=self.check_event_for_spam,
        )
        api.register_third_party_rules_callbacks(
            check_event_allowed=self.check_event_allowed,
        )

    async def _get_user_type(self, user_id: str) -> str | None:
        try:
            info = await self._api.get_userinfo_by_id(user_id)
        except Exception:
            logger.error("tc_controller: native entitlement lookup failed")
            return None
        return getattr(info, "user_type", None)

    async def is_user_allowed_to_upload_media_of_size(self, user_id: str, size: int) -> bool:
        return await self._get_user_type(user_id) == PAID

    async def user_may_create_room(self, user_id: str, room_config: dict[str, Any]) -> Any:
        initial_state = room_config.get("initial_state", [])
        if not isinstance(initial_state, list):
            initial_state = []
        if any(_is_vault_event(event) for event in initial_state):
            if await self._get_user_type(user_id) != PAID:
                return Codes.FORBIDDEN, {"error": _STORAGE_DENIAL_MESSAGE, "org.telecrypt.reason": "paid_storage_required"}
        if not any(
            _event_type(event) == "m.room.encryption"
            and _event_state_key(event) in (None, "")
            and _event_content(event).get("algorithm") == "m.megolm.v1.aes-sha2"
            for event in initial_state
        ):
            return Codes.FORBIDDEN, {"error": _DENIAL_MESSAGE}
        return NOT_SPAM

    async def check_event_allowed(self, event: Any, state_events: Any) -> tuple[bool, None]:
        if _is_vault_event(event) and await self._get_user_type(event.sender) != PAID:
            return False, None
        return True, None

    async def check_event_for_spam(self, event: Any) -> Any:
        event_type = _event_type(event)
        if event_type in ("m.room.message", "m.sticker") or (
            not event.is_state() and event_type not in PERMITTED_TIMELINE_EVENTS
        ):
            return Codes.FORBIDDEN, {"error": _DENIAL_MESSAGE}
        return NOT_SPAM

    async def _delete_media(self, media_id: str) -> None:
        repo = self._api._hs.get_media_repository()
        # Pinned Synapse mixes blocking disk I/O with async metadata cleanup.
        # Complete and verify every physical operation before removing ownership.
        def delete_files() -> None:
            root = Path(repo.primary_base_path) / "local_content"
            root.stat()  # An offline media tree is not successful deletion.
            thumbnail_dir = repo.filepaths.local_media_thumbnail_dir(media_id)
            original = repo.filepaths.local_media_filepath(media_id)
            try:
                shutil.rmtree(thumbnail_dir)
            except FileNotFoundError:
                pass
            try:
                os.remove(original)
            except FileNotFoundError:
                pass
            root.stat()
            for path in (original, thumbnail_dir):
                try:
                    os.lstat(path)
                except FileNotFoundError:
                    continue
                raise OSError("Media remains on disk")

        try:
            await make_deferred_yieldable(threads.deferToThread(delete_files))
        except OSError:
            raise SynapseError(503, "Physical media deletion incomplete; retry", Codes.UNKNOWN) from None
        # Ordinary owned media has no URL-cache or remote-cache metadata. The
        # native operation deletes local ownership and thumbnails in one transaction.
        try:
            await self._store.delete_url_cache_media((media_id,))
        except Exception:
            raise SynapseError(503, "Media bytes removed; metadata cleanup unconfirmed; retry", Codes.UNKNOWN) from None


class OwnerMediaResource(DirectServeJsonResource):
    """Delete local media only with its uploader's native Matrix credential."""

    isLeaf = True

    def __init__(self, controller: TcController) -> None:
        super().__init__(clock=controller._clock)
        self._controller = controller
        self._media_locks = Linearizer(name="owner_media", clock=controller._clock)

    async def _async_render_DELETE(self, request: Any) -> tuple[int, dict]:
        controller = self._controller
        requester = await controller._api.get_user_by_req(request)
        media_id = request.path.decode("ascii", errors="replace").removeprefix(OWNER_MEDIA_PATH + "/")
        if not _local_media_id(media_id):
            raise SynapseError(400, "Invalid ordinary local media identifier", Codes.INVALID_PARAM)
        async with self._media_locks.queue(media_id):
            media = await controller._store.get_local_media(media_id)
            if media is None or media.url_cache:
                raise SynapseError(404, "Media not found", Codes.NOT_FOUND)
            if media.user_id != requester.user.to_string():
                raise SynapseError(403, "Media belongs to another user", Codes.FORBIDDEN)
            try:
                await controller._delete_media(media_id)
            except SynapseError:
                raise
            except Exception:
                logger.error("tc_controller: owner media deletion failed; retry required")
                raise SynapseError(503, "Media deletion failed; retry", Codes.UNKNOWN) from None
        return 200, {}
