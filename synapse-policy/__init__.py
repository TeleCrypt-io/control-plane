"""TeleCrypt capability policy for pinned, unmodified upstream Synapse.

Cashier owns entitlements and accounting; Synapse owns events and media metadata.
Deletion recovery walks
Synapse's persisted redactions; no separate journal or cursor is written.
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
from synapse.module_api import ModuleApi, NOT_SPAM
from synapse.module_api.callbacks.ratelimit_callbacks import RatelimitOverride
from synapse.storage.databases.main.events_worker import EventRedactBehaviour
from synapse.http.server import DirectServeJsonResource

logger = logging.getLogger(__name__)

PAID = "paid"
PAID_USER_TYPES = frozenset((PAID, "paid_over_quota"))
MAX_MEDIA_BYTES = 128 * 1024**2
VAULT_TYPE = "org.matrix.msc3088.purpose"
VAULT_STATE_KEY = "org.matrix.msc3089.data_tree"
VAULT_ENABLED = "org.matrix.msc3088.enabled"
MEDIA_ID_KEY = "io.telecrypt.media_id"
# Stock Synapse generates ordinary local IDs with random_string(24), ASCII letters.
# URL-preview IDs are date-prefixed and must never reach the ordinary media deleter.
LOCAL_MEDIA_ID = re.compile(r"[A-Za-z]{24}\Z")
# The stock client JsonResource is a leaf. HAProxy maps the public client URL
# to this module resource outside that leaf.
OWNER_MEDIA_PATH = "/_telecrypt/media"
NIGHTLY_INTERVAL_MS = 24 * 60 * 60 * 1000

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
        lookback_days = config.get("redaction_lookback_days", 30)
        if type(lookback_days) is not int or lookback_days <= 0:
            raise ValueError("redaction_lookback_days must be a positive integer")
        self._redaction_lookback_ms = lookback_days * 24 * 60 * 60 * 1000
        self._api = api
        # These pinned internals are necessary: stock ModuleApi has no committed-media
        # lookup/deletion API. The wheel is tested against the exact upstream image.
        self._store = api._hs.get_datastores().main
        self._clock = api._hs.get_clock()
        self._deleting: set[str] = set()
        api.register_web_resource(OWNER_MEDIA_PATH, OwnerMediaResource(self))
        api.register_media_repository_callbacks(
            is_user_allowed_to_upload_media_of_size=self.is_user_allowed_to_upload_media_of_size,
        )
        api.register_ratelimit_callbacks(
            get_ratelimit_override_for_user=self.get_ratelimit_override_for_user,
        )
        api.register_spam_checker_callbacks(
            user_may_create_room=self.user_may_create_room,
            check_event_for_spam=self.check_event_for_spam,
        )
        api.register_third_party_rules_callbacks(
            check_event_allowed=self.check_event_allowed,
            on_new_event=self.on_new_event,
        )
        api.looping_background_call(self.sweep_redactions, NIGHTLY_INTERVAL_MS)
        api.delayed_background_call(5000, self.sweep_redactions, desc="tc_deletion_recovery")

    async def _get_user_type(self, user_id: str) -> str | None:
        try:
            info = await self._api.get_userinfo_by_id(user_id)
        except Exception:
            logger.error("tc_controller: native entitlement lookup failed")
            return None
        return getattr(info, "user_type", None)

    async def is_user_allowed_to_upload_media_of_size(self, user_id: str, size: int) -> bool:
        if type(size) is not int or size < 0 or size > MAX_MEDIA_BYTES:
            return False
        return await self._get_user_type(user_id) == PAID

    async def get_ratelimit_override_for_user(self, user_id: str, limiter_name: str) -> RatelimitOverride | None:
        if "message" not in limiter_name.lower():
            return None
        if await self._get_user_type(user_id) in PAID_USER_TYPES:
            return RatelimitOverride(per_second=1.0, burst_count=20)
        return RatelimitOverride(per_second=0.5, burst_count=10)

    async def user_may_create_room(self, user_id: str, room_config: dict[str, Any]) -> Any:
        initial_state = room_config.get("initial_state", [])
        if not isinstance(initial_state, list):
            initial_state = []
        if any(_is_vault_event(event) for event in initial_state):
            if await self._get_user_type(user_id) != PAID:
                return Codes.FORBIDDEN, {"error": _STORAGE_DENIAL_MESSAGE}
        if not any(
            _event_type(event) == "m.room.encryption" and _event_state_key(event) == ""
            for event in initial_state
        ):
            return Codes.FORBIDDEN, {"error": _DENIAL_MESSAGE}
        return NOT_SPAM

    async def check_event_allowed(self, event: Any, state_events: Any) -> tuple[bool, None]:
        if _is_vault_event(event) and await self._get_user_type(event.sender) != PAID:
            return False, None
        return True, None

    async def check_event_for_spam(self, event: Any) -> Any:
        if _event_type(event) in ("m.room.message", "m.sticker") and not event.is_state():
            return Codes.FORBIDDEN, {"error": _DENIAL_MESSAGE}
        return NOT_SPAM

    async def _verified_redaction(self, event: Any) -> str | None:
        if (
            event is None or event.type != "m.room.redaction"
            or event.internal_metadata.is_soft_failed() or not self._api.is_mine(event.sender)
        ):
            return None
        media_id = event.content.get(MEDIA_ID_KEY)
        if not _local_media_id(media_id):
            return None
        # v11+ puts redacts inside content; earlier room versions use the top level.
        target_id = event.content.get("redacts") if event.room_version.updated_redaction_rules else event.get("redacts")
        if not isinstance(target_id, str):
            return None
        target = await self._store.get_event(target_id, allow_none=True)
        if target is None or target.room_id != event.room_id or target.sender != event.sender:
            return None
        return media_id

    async def on_new_event(self, event: Any, state_events: Any) -> None:
        if event.type == "m.room.redaction" and MEDIA_ID_KEY in event.content:
            self._api._hs.run_as_background_process("tc_redaction_delete", self._delete_redaction, event)

    async def sweep_redactions(self) -> None:
        # Portable SQL: Synapse's JSON is TEXT on both SQLite and PostgreSQL.
        # Read persisted candidate redactions without a durable cursor or second
        # intent store. Ownership still comes from Synapse's media metadata.
        def candidates(txn: Any) -> list[str]:
            txn.execute(
                "SELECT e.event_id FROM events AS e "
                "JOIN event_json AS j ON j.event_id = e.event_id "
                "WHERE e.type = ? AND j.json LIKE ? AND NOT e.outlier "
                "AND e.received_ts >= ?",
                ("m.room.redaction", '%"' + MEDIA_ID_KEY + '"%',
                 self._clock.time_msec() - self._redaction_lookback_ms),
            )
            return [row[0] for row in txn]

        for event_id in await self._api.run_db_interaction("tc_redaction_sweep", candidates):
            event = await self._store.get_event(
                event_id, allow_none=True, redact_behaviour=EventRedactBehaviour.as_is,
            )
            await self._delete_redaction(event)

    async def _delete_redaction(self, event: Any) -> None:
        media_id = await self._verified_redaction(event)
        if media_id is None or media_id in self._deleting:
            return
        self._deleting.add(media_id)
        try:
            media = await self._store.get_local_media(media_id)
            if media is None or media.url_cache or media.user_id != event.sender or media.media_length is None:
                return
            await self._delete_media(media_id)
        except Exception:
            # Never log filenames, room names, senders, HTTP bodies or exception text.
            logger.error("tc_controller: redaction deletion failed: media_id=%s", media_id)
        finally:
            self._deleting.discard(media_id)

    async def _delete_media(self, media_id: str) -> None:
        repo = self._api._hs.get_media_repository()
        root = Path(repo.primary_base_path)
        # An offline media tree must not be mistaken for successful deletion.
        (root / "local_content").stat()
        # Stock deletion ignores thumbnail errors before removing uploader
        # metadata. Preserve that ownership evidence until thumbnails are gone.
        try:
            shutil.rmtree(repo.filepaths.local_media_thumbnail_dir(media_id))
        except FileNotFoundError:
            pass
        await repo.delete_local_media_ids([media_id])
        (root / "local_content").stat()
        for path in (
            repo.filepaths.local_media_filepath(media_id),
            repo.filepaths.local_media_thumbnail_dir(media_id),
        ):
            try:
                os.lstat(path)
            except FileNotFoundError:
                continue
            raise OSError("Media remains on disk")
        if await self._store.get_local_media(media_id) is not None:
            raise OSError("Media metadata remains")


class OwnerMediaResource(DirectServeJsonResource):
    """Delete local media only with its uploader's native Matrix credential."""

    isLeaf = True

    def __init__(self, controller: TcController) -> None:
        super().__init__(clock=controller._clock)
        self._controller = controller

    async def _async_render_DELETE(self, request: Any) -> tuple[int, dict]:
        controller = self._controller
        requester = await controller._api.get_user_by_req(request)
        media_id = request.path.decode("ascii", errors="replace").removeprefix(OWNER_MEDIA_PATH + "/")
        if not _local_media_id(media_id):
            raise SynapseError(404, "Media not found", Codes.NOT_FOUND)
        media = await controller._store.get_local_media(media_id)
        if media is None or media.url_cache:
            raise SynapseError(404, "Media not found", Codes.NOT_FOUND)
        if media.user_id != requester.user.to_string():
            raise SynapseError(403, "Media belongs to another user", Codes.FORBIDDEN)
        await controller._delete_media(media_id)
        return 200, {}
