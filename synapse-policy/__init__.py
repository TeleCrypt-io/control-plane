"""TeleCrypt capability policy for pinned, unmodified upstream Synapse.

Cashier owns entitlements and accounting; Synapse owns events and media metadata.
Only committed local originals are reported as uploads. Deletions are recoverable
from a local journal containing opaque event/media IDs, never user/file metadata.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from synapse.api.errors import Codes
from synapse.module_api import ModuleApi, NOT_SPAM, make_deferred_yieldable
from synapse.module_api.callbacks.ratelimit_callbacks import RatelimitOverride
from synapse.storage.databases.main.events_worker import EventRedactBehaviour
from synapse.util.duration import Duration
from twisted.web.client import readBody
from twisted.web.http_headers import Headers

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
EVENT_ID = re.compile(r"\$[A-Za-z0-9_/-]+\Z")
CASHIER_TOKEN_ENV = "CASHIER_SYNAPSE_TOKEN"
UPLOAD_WEBHOOK_PATH = "/internal/cashier/file_upload_webhook"
DELETE_WEBHOOK_PATH = "/internal/cashier/file_delete_webhook"
DEFAULT_JOURNAL_PATH = "/staging/tc_pending_deletions.jsonl"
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
        for name in ("CASHIER_PLAN_TOKEN", "CASHIER_JANITOR_TOKEN"):
            if name in os.environ:
                raise ValueError(f"{name} must be unset for Synapse")
        token = os.environ.get(CASHIER_TOKEN_ENV, "")
        if len(token) != 64 or any(char not in "0123456789abcdef" for char in token):
            raise ValueError(f"{CASHIER_TOKEN_ENV} must be 64 lowercase hexadecimal characters")
        url = config.get("cashier_internal_url")
        if not isinstance(url, str):
            raise ValueError("cashier_internal_url must be an absolute HTTP or HTTPS URL")
        try:
            endpoint = urlsplit(url)
            host = endpoint.hostname
        except ValueError as error:
            raise ValueError("cashier_internal_url must be an absolute HTTP or HTTPS URL") from error
        if endpoint.scheme not in ("http", "https") or not endpoint.netloc or not host:
            raise ValueError("cashier_internal_url must be an absolute HTTP or HTTPS URL")
        journal = config.get("pending_deletion_journal_path", DEFAULT_JOURNAL_PATH)
        if not isinstance(journal, str) or not Path(journal).is_absolute():
            raise ValueError("pending_deletion_journal_path must be an absolute local persistent path")
        self._api = api
        # These pinned internals are necessary: stock ModuleApi has no committed-media
        # lookup/deletion API. The wheel is tested against the exact upstream image.
        self._store = api._hs.get_datastores().main
        self._clock = api._hs.get_clock()
        self._cashier_token = token
        self._cashier_internal_url = url.rstrip("/")
        self._journal = Path(journal)
        self._pending = self._read_pending()
        self._deleting: set[tuple[str, str]] = set()
        self._accounting: set[str] = set()
        api.register_media_repository_callbacks(
            is_user_allowed_to_upload_media_of_size=self.is_user_allowed_to_upload_media_of_size,
        )
        api.register_ratelimit_callbacks(
            get_ratelimit_override_for_user=self.get_ratelimit_override_for_user,
        )
        api.register_spam_checker_callbacks(
            user_may_create_room=self.user_may_create_room,
            check_event_for_spam=self.check_event_for_spam,
            check_media_file_for_spam=self.check_media_file_for_spam,
        )
        api.register_third_party_rules_callbacks(
            check_event_allowed=self.check_event_allowed,
            on_new_event=self.on_new_event,
        )
        api.looping_background_call(self.retry_pending_deletions, NIGHTLY_INTERVAL_MS)
        api.delayed_background_call(5000, self.retry_pending_deletions, desc="tc_deletion_recovery")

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

    async def check_media_file_for_spam(self, file: Any, file_info: Any) -> Any:
        # This callback precedes the metadata commit. Never bill from this hook.
        if (
            file_info.server_name is None and not file_info.url_cache
            and file_info.thumbnail is None and _local_media_id(file_info.file_id)
            and file_info.file_id not in self._accounting
        ):
            self._accounting.add(file_info.file_id)
            self._api._hs.run_as_background_process("tc_committed_upload", self._account_committed_upload, file_info.file_id)
        return NOT_SPAM

    async def _account_committed_upload(self, media_id: str) -> None:
        try:
            # Yield before querying, and bound the wait for failed/uncommitted uploads.
            # The daily Cashier inventory reconciles notifications missed after this window.
            for _ in range(20):
                await self._clock.sleep(Duration(seconds=0.5))
                media = await self._store.get_local_media(media_id)
                if (
                    media is not None and not media.url_cache
                    and media.user_id and self._api.is_mine(media.user_id)
                    and type(media.media_length) is int and media.media_length >= 0
                ):
                    await self._post_cashier(UPLOAD_WEBHOOK_PATH, {
                        "user_id": media.user_id, "media_id": media_id, "size_bytes": media.media_length,
                    })
                    return
        except Exception:
            logger.error("tc_controller: committed upload accounting failed: media_id=%s", media_id)
        finally:
            self._accounting.discard(media_id)

    async def _verified_redaction(self, event: Any) -> str | None:
        if event is None or event.type != "m.room.redaction" or not self._api.is_mine(event.sender):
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
        media_id = await self._verified_redaction(event)
        if media_id is None:
            return
        media = await self._store.get_local_media(media_id)
        if media is None or media.url_cache or media.user_id != event.sender or media.media_length is None:
            return
        entry = (event.event_id, media_id)
        # Persist the verified intent before any destructive operation.
        self._write_pending(self._pending | {entry})
        self._api._hs.run_as_background_process("tc_redaction_delete", self._delete_pending, entry)

    def _read_pending(self) -> set[tuple[str, str]]:
        try:
            lines = self._journal.read_text().splitlines()
        except FileNotFoundError:
            return set()
        pending = set()
        for line in lines:
            entry = json.loads(line)
            if (
                not isinstance(entry, list) or len(entry) != 2
                or not isinstance(entry[0], str) or not EVENT_ID.fullmatch(entry[0])
                or not _local_media_id(entry[1])
            ):
                raise ValueError("Invalid opaque-ID deletion journal entry")
            pending.add(tuple(entry))
        return pending

    def _write_pending(self, pending: set[tuple[str, str]]) -> None:
        # The parent is provisioned as durable local storage by the deployment owner.
        # Atomic replacement and fsync preserve verified intent across process crashes.
        tmp = self._journal.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as stream:
            for entry in sorted(pending):
                stream.write(json.dumps(entry, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, self._journal)
        directory = os.open(self._journal.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self._pending = pending

    async def retry_pending_deletions(self) -> None:
        for entry in list(self._pending):
            await self._delete_pending(entry)

    async def _delete_pending(self, entry: tuple[str, str]) -> None:
        if entry in self._deleting or entry not in self._pending:
            return
        self._deleting.add(entry)
        event_id, media_id = entry
        try:
            event = await self._store.get_event(
                event_id, allow_none=True, redact_behaviour=EventRedactBehaviour.as_is,
            )
            if await self._verified_redaction(event) != media_id:
                raise ValueError("Pending redaction could not be verified")
            media = await self._store.get_local_media(media_id)
            if media is not None and (media.url_cache or media.user_id != event.sender):
                raise ValueError("Pending media ownership could not be verified")
            # Stock deletion removes metadata even when thumbnail cleanup silently fails.
            # If metadata is already gone, the durable, previously verified intent and
            # persisted sender/target pair authorize finishing the physical cleanup.
            repo = self._api._hs.get_media_repository()
            root = Path(repo.primary_base_path)
            # An absent/offline media tree must not be mistaken for successful deletion.
            (root / "local_content").stat()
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
            await self._post_cashier(DELETE_WEBHOOK_PATH, {"media_id": media_id})
            self._write_pending(self._pending - {entry})
        except Exception:
            # Never log filenames, room names, senders, HTTP bodies or exception text.
            logger.error("tc_controller: deletion pending retry: media_id=%s", media_id)
        finally:
            self._deleting.discard(entry)

    async def _post_cashier(self, path: str, payload: dict[str, Any]) -> None:
        response = await self._api.http_client.request(
            "POST", self._cashier_internal_url + path,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers=Headers({
                b"Content-Type": [b"application/json"],
                b"Authorization": [b"Bearer " + self._cashier_token.encode("ascii")],
            }),
        )
        await make_deferred_yieldable(readBody(response))
        if not 200 <= response.code < 300:
            raise RuntimeError(f"Cashier notification returned HTTP {response.code}")
