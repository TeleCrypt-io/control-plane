"""TeleCrypt capability policy for pinned, unmodified upstream Synapse.

Enforces paid plan tiers from Synapse user_type, mutual-consent team membership
from Matrix global account_data, live team upload quotas against Synapse's native
media store, mandatory room encryption, and synchronous owner-only media deletion.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from synapse.api.errors import Codes, SynapseError
from synapse.http.server import DirectServeJsonResource
from synapse.module_api import ModuleApi, NOT_SPAM, make_deferred_yieldable
from synapse.types import UserID
from synapse.util.async_helpers import Linearizer
from twisted.internet import threads

logger = logging.getLogger(__name__)

GB = 1_000_000_000
TB = 1_000 * GB


@dataclass(frozen=True)
class PlanTier:
    user_type: str
    seat_limit: int
    storage_bytes: int


@dataclass(frozen=True)
class _UserState:
    exists: bool
    active: bool
    user_type: str | None


class _LookupError(Exception):
    """Raised when Synapse user_state or account_data lookup fails; callers fail closed."""


PAID_TIERS: Mapping[str, PlanTier] = {
    "team": PlanTier("team", 3, 5 * GB),
    "business": PlanTier("business", 10, 25 * GB),
    "business_plus": PlanTier("business_plus", 25, 100 * GB),
    "max": PlanTier("max", 100, TB),
}

TEAM_ACCOUNT_DATA_TYPE = "io.telecrypt.team"

# MatrixRTC uses state membership plus these SDK timeline signals.
PERMITTED_TIMELINE_EVENTS = frozenset((
    "m.room.encrypted",
    "m.room.redaction",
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
    "Use an encrypted room or open Plan if this account is restricted."
)
_STORAGE_DENIAL_MESSAGE = (
    "Storage vaults require an active paid plan or mutual team membership. "
    "Open Plan to manage your subscription or team."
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
    """Apply TeleCrypt tier, mutual-consent team, quota, and encryption policy in stock Synapse."""

    def __init__(self, config: dict[str, Any], api: ModuleApi) -> None:
        self._api = api
        # Pinned internals: stock ModuleApi has no committed-media byte-sum or deletion API.
        self._hs = api._hs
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

    def _is_local_mxid(self, value: Any) -> bool:
        if not isinstance(value, str) or not value.startswith("@") or len(value) > 255:
            return False
        try:
            uid = UserID.from_string(value)
        except Exception:
            return False
        return bool(self._hs.is_mine(uid))

    async def _get_user_state(self, user_id: str) -> _UserState:
        try:
            info = await self._api.get_userinfo_by_id(user_id)
        except Exception as err:
            logger.error("tc_controller: native user_type lookup failed")
            raise _LookupError("native user_type lookup failed") from err
        if info is None:
            return _UserState(exists=False, active=False, user_type=None)
        inactive = bool(
            getattr(info, "is_deactivated", False)
            or getattr(info, "locked", False)
            or getattr(info, "suspended", False)
        )
        return _UserState(exists=True, active=not inactive, user_type=getattr(info, "user_type", None))

    async def _get_team_data(self, user_id: str) -> Mapping[str, Any] | None:
        try:
            data = await self._api.account_data_manager.get_global(user_id, TEAM_ACCOUNT_DATA_TYPE)
        except Exception as err:
            logger.error("tc_controller: global account_data lookup failed")
            raise _LookupError("global account_data lookup failed") from err
        return data if isinstance(data, Mapping) else None

    def _honored_owner_slots(self, owner_data: Mapping[str, Any] | None, owner_id: str, tier: PlanTier) -> list[str]:
        if owner_data is None or tier.seat_limit <= 1:
            return []
        raw_members = owner_data.get("members")
        if not isinstance(raw_members, (list, tuple)):
            return []
        max_members = tier.seat_limit - 1
        slots: list[str] = []
        seen: set[str] = set()
        for entry in raw_members:
            if not self._is_local_mxid(entry) or entry == owner_id or entry in seen:
                continue
            seen.add(entry)
            slots.append(entry)
            if len(slots) == max_members:
                break
        return slots

    async def _resolve_team(self, user_id: str) -> tuple[str, PlanTier, list[str]] | None:
        """Resolve (owner_id, tier, mutual_team_members) for user_id, or None if unpaid/on error."""
        if not self._is_local_mxid(user_id):
            return None
        try:
            state = await self._get_user_state(user_id)
            if not state.active or state.user_type == "billing_locked":
                return None
            owner_id: str
            tier: PlanTier | None = PAID_TIERS.get(state.user_type or "")
            if tier is not None:
                owner_id = user_id
            else:
                member_data = await self._get_team_data(user_id)
                claimed_owner = member_data.get("owner") if member_data else None
                if not self._is_local_mxid(claimed_owner) or claimed_owner == user_id:
                    return None
                owner_state = await self._get_user_state(claimed_owner)
                if not owner_state.active:
                    return None
                tier = PAID_TIERS.get(owner_state.user_type or "")
                if tier is None:
                    return None
                owner_id = claimed_owner

            owner_data = await self._get_team_data(owner_id)
            slots = self._honored_owner_slots(owner_data, owner_id, tier)
            if user_id != owner_id and user_id not in slots:
                return None

            # Include every non-paid-owner mutual teammate (even if deactivated or locked) so
            # leftover local_media_repository bytes stay counted until Janitor purges them.
            members = [owner_id]
            for candidate in slots:
                if candidate == user_id:
                    members.append(candidate)
                    continue
                candidate_state = await self._get_user_state(candidate)
                if not candidate_state.exists or candidate_state.user_type in PAID_TIERS:
                    continue
                candidate_data = await self._get_team_data(candidate)
                if candidate_data and candidate_data.get("owner") == owner_id:
                    members.append(candidate)
            return owner_id, tier, members
        except _LookupError:
            return None

    async def _team_storage_bytes(self, member_ids: list[str]) -> int | None:
        if not member_ids:
            return 0
        placeholders = ", ".join("?" for _ in member_ids)
        sql = (
            "SELECT COALESCE(SUM(media_length), 0) "
            f"FROM local_media_repository WHERE user_id IN ({placeholders})"
        )

        def _sum_txn(txn: Any) -> int:
            txn.execute(sql, tuple(member_ids))
            row = txn.fetchone()
            return int(row[0]) if row and row[0] is not None else 0

        try:
            return await self._store.db_pool.runInteraction("tc_team_media_usage", _sum_txn)
        except Exception:
            logger.error("tc_controller: live team media usage query failed")
            return None

    async def is_user_allowed_to_upload_media_of_size(self, user_id: str, size: int) -> bool:
        if size < 0:
            return False
        resolved = await self._resolve_team(user_id)
        if resolved is None:
            return False
        _, tier, members = resolved
        used = await self._team_storage_bytes(members)
        if used is None:
            return False
        return (used + size) <= tier.storage_bytes

    async def user_may_create_room(self, user_id: str, room_config: dict[str, Any]) -> Any:
        initial_state = room_config.get("initial_state", [])
        if not isinstance(initial_state, list):
            initial_state = []
        if any(_is_vault_event(event) for event in initial_state):
            if await self._resolve_team(user_id) is None:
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
        if _is_vault_event(event) and await self._resolve_team(event.sender) is None:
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
        repo = self._hs.get_media_repository()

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
