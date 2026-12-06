"""Installed-wheel behavioral tests against REAL pinned stock Synapse.

Uses a real HomeServer, ModuleApi, callback dispatchers, SQLite event/media store,
MediaRepository and local HTTP Cashier fixture. Only failure injection is mocked.
Run inside the pinned upstream image; no Synapse fork or test dependency needed.
"""

import inspect
import importlib.util
import io
import json
import logging
import os
import pathlib
import shutil
import site
import sys
import tempfile
import traceback
from unittest.mock import patch

source_dir = pathlib.Path(__file__).resolve().parent
sys.path[:] = [p for p in sys.path if pathlib.Path(p or ".").resolve() != source_dir]

import synapse
import tc_controller
from synapse.api.errors import Codes, SynapseError
from synapse.app.homeserver import create_homeserver
from synapse.config.homeserver import HomeServerConfig
from synapse.config.server import parse_listener_def
from synapse.http.server import JsonResource
from synapse.http.site import SynapseSite
from synapse.rest.media.upload_resource import UploadServlet, AsyncUploadServlet
from synapse.events import make_event_from_dict
from synapse.api.room_versions import RoomVersions
from synapse.media._base import FileInfo, ThumbnailInfo
from synapse.module_api import ModuleApi, NOT_SPAM, make_deferred_yieldable
from synapse.types import UserID, create_requester
from synapse.util.duration import Duration
from twisted.internet import defer, task
from twisted.web.client import readBody
from twisted.web.resource import Resource
from twisted.web.server import Site
from twisted.web.http_headers import Headers
from tc_controller import (
    TcController, MAX_MEDIA_BYTES, MEDIA_ID_KEY, VAULT_TYPE, VAULT_STATE_KEY,
    VAULT_ENABLED, UPLOAD_WEBHOOK_PATH, DELETE_WEBHOOK_PATH,
)

assert synapse.__version__ == "1.166.0", synapse.__version__
module_path = pathlib.Path(tc_controller.__file__).resolve()
assert any(pathlib.Path(p).resolve() in module_path.parents for p in site.getsitepackages()), module_path
TOKEN = "c" * 64
OWNER = "@owner:test"
FREE = "@free:test"
QUOTA = "@quota:test"
OTHER = "@other:test"
ENCRYPTION = {"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}}
VAULT = {"type": VAULT_TYPE, "state_key": VAULT_STATE_KEY, "content": {VAULT_ENABLED: True}}


class Cashier(Resource):
    isLeaf = True

    def __init__(self):
        super().__init__()
        self.calls = []
        self.fail_delete = False

    def render_POST(self, request):
        assert request.getHeader("Authorization") == "Bearer " + TOKEN
        payload = json.loads(request.content.read())
        path = request.path.decode()
        self.calls.append((path, payload))
        request.setResponseCode(503 if self.fail_delete and path == DELETE_WEBHOOK_PATH else 204)
        return b""

    def uploads(self, media_id):
        return [p for path, p in self.calls if path == UPLOAD_WEBHOOK_PATH and p["media_id"] == media_id]

    def deletes(self, media_id):
        return [p for path, p in self.calls if path == DELETE_WEBHOOK_PATH and p["media_id"] == media_id]


class Fixture:
    def __init__(self, reactor):
        self.reactor = reactor
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="tc-stock-"))
        self.cashier = Cashier()
        self.listener = reactor.listenTCP(0, Site(self.cashier), interface="127.0.0.1")
        self.module_config = {
            "cashier_internal_url": f"http://127.0.0.1:{self.listener.getHost().port}",
            "pending_deletion_journal_path": str(self.root / "pending.jsonl"),
        }

    def start(self, retry_interval_ms=None):
        root = str(self.root)
        config = HomeServerConfig()
        data = {
            "server_name": "test", "report_stats": False, "listeners": [],
            "trusted_key_servers": [], "macaroon_secret_key": "test-only",
            "signing_key_path": root + "/signing.key",
            "database": {"name": "sqlite3", "args": {"database": root + "/test.db"}},
            "media_store_path": root + "/media", "max_upload_size": "128M",
            "rc_message": {"per_second": 0, "burst_count": 1000},
            "rc_admin_redaction": {"per_second": 0, "burst_count": 1000},
            "rc_joins": {"local": {"per_second": 0, "burst_count": 1000}},
        }
        config.generate_missing_files(data, root)
        config.parse_config_dict(data, root, root)
        self.hs = create_homeserver(config, self.reactor)
        self.hs.setup()
        self.api = self.hs.get_module_api()
        assert type(self.api) is ModuleApi
        self.store = self.hs.get_datastores().main
        with patch.dict(os.environ, {"CASHIER_SYNAPSE_TOKEN": TOKEN}, clear=True):
            if retry_interval_ms is None:
                self.module = TcController(self.module_config, self.api)
            else:
                with patch.object(tc_controller, "NIGHTLY_INTERVAL_MS", retry_interval_ms):
                    self.module = TcController(self.module_config, self.api)
        self.callbacks = self.hs.get_module_api_callbacks()
        self.repo = self.hs.get_media_repository()
        self.clock = self.hs.get_clock()

    async def wait(self, predicate, seconds=4):
        for _ in range(int(seconds / 0.05)):
            if predicate():
                return
            await self.clock.sleep(Duration(seconds=0.05))
        raise AssertionError("Timed out waiting for background operation")

    async def room(self, user=OWNER, vault=False):
        return (await self.hs.get_room_creation_handler().create_room(
            create_requester(user), {"initial_state": [ENCRYPTION] + ([VAULT] if vault else [])}, ratelimit=False,
        ))[0]

    async def send(self, room, user=OWNER, event_type="m.room.encrypted", content=None, **extra):
        return (await self.hs.get_event_creation_handler().create_and_send_nonmember_event(
            create_requester(user), {"type": event_type, "room_id": room, "sender": user,
                                     "content": content or {"ciphertext": "opaque"}, **extra}, ratelimit=False,
        ))[0]

    async def upload(self, user=OWNER):
        content = b"encrypted attachment bytes"
        mxc = await self.repo.create_or_update_content(
            "application/octet-stream", "private-name", io.BytesIO(content), len(content), UserID.from_string(user),
        )
        media_id = str(mxc).rsplit("/", 1)[-1]
        await self.wait(lambda: bool(self.cashier.uploads(media_id)) and media_id not in self.module._accounting)
        return media_id

    async def redact(self, room, target, media_id, user=OWNER):
        return await self.send(room, user, "m.room.redaction", {
            "redacts": target.event_id, MEDIA_ID_KEY: media_id,
        }, redacts=target.event_id)

    async def idle_deletions(self):
        await self.wait(lambda: not self.module._deleting)

    def thumbnail(self, media_id):
        directory = pathlib.Path(self.repo.filepaths.local_media_thumbnail_dir(media_id))
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "thumbnail").write_bytes(b"thumbnail")
        return directory


async def test_00_opaque_id_and_vault_marker_validation(f):
    for value in ("A" * 24, "abcdefghijklmnopqrstuvwx"):
        assert tc_controller._local_media_id(value)
    for value in (None, 42, "A" * 23, "A" * 25, "0" * 24, "../" + "A" * 24,
                  "A" * 24 + "\n", "2026-12-06_" + "A" * 16):
        assert not tc_controller._local_media_id(value)
    assert tc_controller._is_vault_event(VAULT)
    for event in ({**VAULT, "state_key": ""}, {**VAULT, "type": "org.matrix.msc3089.branch"},
                  {**VAULT, "content": {VAULT_ENABLED: 1}}, {**VAULT, "content": {VAULT_ENABLED: "true"}}):
        assert not tc_controller._is_vault_event(event)


async def test_01_native_registration_and_configuration(f):
    # The real methods have explicit keyword signatures: imaginary hooks raise TypeError.
    assert type(f.api) is ModuleApi
    assert importlib.util.find_spec("tier_controller") is None
    try:
        f.api.register_media_repository_callbacks(on_media_uploaded=lambda: None)
    except TypeError:
        pass
    else:
        raise AssertionError("Stock ModuleApi unexpectedly accepted a fork hook")
    for value in (None, "short", "C" * 64, "g" * 64):
        with patch.dict(os.environ, {} if value is None else {"CASHIER_SYNAPSE_TOKEN": value}, clear=True):
            try:
                TcController(f.module_config, f.api)
            except ValueError:
                pass
            else:
                raise AssertionError("Invalid credential accepted")
    for key, value in (("cashier_internal_url", "ftp://cashier"), ("pending_deletion_journal_path", "relative")):
        with patch.dict(os.environ, {"CASHIER_SYNAPSE_TOKEN": TOKEN}, clear=True):
            try:
                TcController({**f.module_config, key: value}, f.api)
            except ValueError:
                pass
            else:
                raise AssertionError("Invalid module configuration accepted")
    with patch.dict(os.environ, {"CASHIER_SYNAPSE_TOKEN": TOKEN, "CASHIER_PLAN_TOKEN": "unexpected"}, clear=True):
        try:
            TcController(f.module_config, f.api)
        except ValueError:
            pass
        else:
            raise AssertionError("Another service credential accepted")


async def test_02_native_upload_capability_size_and_rates(f):
    callback = f.callbacks.media_repository.is_user_allowed_to_upload_media_of_size
    for user in (FREE, QUOTA, "@missing:test"):
        assert not await callback(user, 1)
    assert await callback(OWNER, 0)
    assert await callback(OWNER, MAX_MEDIA_BYTES)
    for size in (-1, MAX_MEDIA_BYTES + 1, True, 1.5):
        assert not await callback(OWNER, size)
    with patch.object(f.api, "get_userinfo_by_id", side_effect=RuntimeError("lookup unavailable")):
        assert not await callback(OWNER, 1)
    rates = f.callbacks.ratelimit.get_ratelimit_override_for_user
    for user, expected in ((FREE, (0.5, 10)), (OWNER, (1.0, 20)), (QUOTA, (1.0, 20))):
        rate = await rates(user, "room_message")
        assert (rate.per_second, rate.burst_count) == expected
    assert await rates(OWNER, "registration") is None


async def test_03_real_room_creation_vault_conversion_and_e2ee(f):
    for user in (FREE, QUOTA):
        try:
            await f.room(user, vault=True)
        except SynapseError as error:
            assert error.code == 403
        else:
            raise AssertionError("Unpaid vault creation succeeded")
        room = await f.room(user)
        try:
            await f.send(room, user, VAULT_TYPE, VAULT["content"], state_key=VAULT_STATE_KEY)
        except SynapseError as error:
            assert error.code == 403
        else:
            raise AssertionError("Unpaid room conversion succeeded")
        await f.send(room, user, VAULT_TYPE, {VAULT_ENABLED: False}, state_key=VAULT_STATE_KEY)
        await f.send(room, user)
        try:
            await f.send(room, user, "m.room.message", {"body": "plaintext", "msgtype": "m.text"})
        except SynapseError as error:
            assert error.code == 403
        else:
            raise AssertionError("Plaintext message accepted")
    room = await f.room(OWNER, vault=True)
    await f.send(room, OWNER, VAULT_TYPE, VAULT["content"], state_key=VAULT_STATE_KEY)
    room = await f.room(OWNER)
    await f.send(room, OWNER, VAULT_TYPE, VAULT["content"], state_key=VAULT_STATE_KEY)
    try:
        await f.hs.get_room_creation_handler().create_room(create_requester(FREE), {}, ratelimit=False)
    except SynapseError as error:
        assert error.code == 403
    else:
        raise AssertionError("Unencrypted room creation accepted")
    # Marker alone enforces capability, regardless of optional space/power-level fields.
    assert await f.module.user_may_create_room(FREE, {"initial_state": [VAULT]}) != NOT_SPAM


async def test_04_committed_upload_and_failed_commit_are_not_confused(f):
    media_id = await f.upload()
    assert f.cashier.uploads(media_id) == [{"user_id": OWNER, "media_id": media_id, "size_bytes": 26}]
    seen = []
    original = f.store.store_local_media

    async def reject_commit(**kwargs):
        seen.append(kwargs["media_id"])
        raise RuntimeError("Injected metadata commit failure")

    with patch.object(f.store, "store_local_media", new=reject_commit):
        try:
            await f.repo.create_or_update_content("application/octet-stream", None, io.BytesIO(b"failed"), 6, UserID.from_string(OWNER))
        except RuntimeError:
            pass
        else:
            raise AssertionError("Injected commit failure not exercised")
    assert seen
    await f.wait(lambda: seen[0] not in f.module._accounting, seconds=12)
    assert not f.cashier.uploads(seen[0])
    assert await f.store.get_local_media(seen[0]) is None
    pathlib.Path(f.repo.filepaths.local_media_filepath(seen[0])).unlink(missing_ok=True)
    # Reserved async-upload IDs exist BEFORE content commit but have no media_length.
    reserved, _ = await f.repo.create_media_id(UserID.from_string(OWNER))
    reserved_id = reserved.rsplit("/", 1)[-1]
    assert await f.module.check_media_file_for_spam(None, FileInfo(None, reserved_id)) is NOT_SPAM
    await f.wait(lambda: reserved_id not in f.module._accounting, seconds=12)
    assert not f.cashier.uploads(reserved_id)
    # Finish that upload; accounting uses the actual committed length and identity.
    await f.repo.create_or_update_content("application/octet-stream", None, io.BytesIO(b"ok"), 2, UserID.from_string(OWNER), media_id=reserved_id)
    await f.wait(lambda: bool(f.cashier.uploads(reserved_id)) and reserved_id not in f.module._accounting)
    assert f.cashier.uploads(reserved_id)[0]["size_bytes"] == 2


async def test_05_spam_callback_ignores_remote_preview_and_thumbnails(f):
    before = len(f.cashier.calls)
    thumb = ThumbnailInfo(width=1, height=1, method="scale", type="image/png", length=1)
    for info in (FileInfo("remote.test", "A" * 24), FileInfo(None, "A" * 24, url_cache=True),
                 FileInfo(None, "A" * 24, thumbnail=thumb), FileInfo(None, "2026-12-06_" + "A" * 16)):
        assert await f.module.check_media_file_for_spam(None, info) is NOT_SPAM
    assert not f.module._accounting
    assert len(f.cashier.calls) == before


async def test_06_owner_redaction_physically_deletes_then_accounts(f):
    room = await f.room()
    target = await f.send(room)
    media_id = await f.upload()
    thumbnail = f.thumbnail(media_id)
    redaction = await f.redact(room, target, media_id)
    await f.wait(lambda: bool(f.cashier.deletes(media_id)))
    await f.idle_deletions()
    assert await f.store.get_event(redaction.event_id) is not None
    assert await f.store.get_local_media(media_id) is None
    assert not pathlib.Path(f.repo.filepaths.local_media_filepath(media_id)).exists()
    assert not thumbnail.exists()
    assert not f.module._pending
    # Duplicate delivery is harmless once metadata and the durable intent are gone.
    await f.module.on_new_event(redaction, {})
    assert f.cashier.deletes(media_id) == [{"media_id": media_id}]


async def test_07_admin_redaction_cannot_delete_another_upload(f):
    room = await f.room(OTHER)
    # Room owner is an admin; owner of uploaded bytes is a normal joined member.
    await f.hs.get_room_member_handler().update_membership(create_requester(OTHER), UserID.from_string(OWNER), room, "invite", ratelimit=False)
    await f.hs.get_room_member_handler().update_membership(create_requester(OWNER), UserID.from_string(OWNER), room, "join", ratelimit=False)
    target = await f.send(room, OWNER)
    media_id = await f.upload(OWNER)
    await f.redact(room, target, media_id, user=OTHER)
    # Even an admin's OWN event carrying somebody else's media ID cannot delete it.
    admin_target = await f.send(room, OTHER)
    await f.redact(room, admin_target, media_id, user=OTHER)
    await f.clock.sleep(Duration(seconds=0.1))
    assert await f.store.get_local_media(media_id) is not None
    assert pathlib.Path(f.repo.filepaths.local_media_filepath(media_id)).exists()
    assert not f.cashier.deletes(media_id)
    assert not f.module._pending


async def test_08_invalid_ids_url_previews_and_cross_room_are_rejected(f):
    room = await f.room()
    media_id = await f.upload()
    target = await f.send(room)
    for value in ("../" + media_id, media_id + "/x", media_id + "\n", "mxc://test/" + media_id, "2026-12-06_" + "A" * 16, ""):
        await f.redact(room, target, value)
    # A syntactically ordinary ID is still rejected if metadata marks it as a preview.
    preview = "P" * 24
    await f.store.store_local_media(media_id=preview, media_type="image/png", time_now_ms=f.clock.time_msec(), upload_name="private", media_length=1, user_id=UserID.from_string(OWNER), url_cache="https://private.invalid", sha256="00")
    await f.redact(room, target, preview)
    other_room = await f.room()
    # Invoke the callback with an event that targets another room; database verification
    # must independently reject it even if no native event-auth path admitted it.
    event_dict = {"type": "m.room.redaction", "room_id": other_room, "sender": OWNER,
                  "content": {"redacts": target.event_id, MEDIA_ID_KEY: media_id},
                  "auth_events": [], "prev_events": [], "depth": 1,
                  "origin_server_ts": 1, "hashes": {}, "signatures": {}}
    bogus = make_event_from_dict(event_dict, RoomVersions.V11)
    await f.module.on_new_event(bogus, {})
    remote = make_event_from_dict({**event_dict, "room_id": room, "sender": "@remote:elsewhere"}, RoomVersions.V11)
    await f.module.on_new_event(remote, {})
    assert await f.store.get_local_media(media_id) is not None
    assert await f.store.get_local_media(preview) is not None
    assert not f.cashier.deletes(media_id) and not f.cashier.deletes(preview)
    assert not f.module._pending


async def test_09_disk_failure_retains_journal_before_cashier(f):
    room = await f.room()
    media_id = await f.upload()
    target = await f.send(room)
    original = pathlib.Path(f.repo.filepaths.local_media_filepath(media_id))
    real_remove = os.remove

    def fail_original(path, *args, **kwargs):
        if pathlib.Path(path) == original:
            raise PermissionError("Injected original removal failure")
        return real_remove(path, *args, **kwargs)

    with patch("synapse.media.media_repository.os.remove", side_effect=fail_original):
        await f.redact(room, target, media_id)
        await f.wait(lambda: bool(f.module._pending))
        await f.idle_deletions()
    assert original.exists() and await f.store.get_local_media(media_id) is not None
    assert not f.cashier.deletes(media_id)
    await f.module.retry_pending_deletions()
    assert not original.exists() and not f.module._pending
    assert f.cashier.deletes(media_id)


async def test_10_thumbnail_suppression_and_cashier_outage_survive_restart(f):
    room = await f.room()
    media_id = await f.upload()
    target = await f.send(room)
    thumbnail = f.thumbnail(media_id)
    real_rmtree = shutil.rmtree

    def fail_thumbnail(path, *args, **kwargs):
        if pathlib.Path(path) == thumbnail:
            return  # Exactly the upstream ignore_errors=True outcome.
        return real_rmtree(path, *args, **kwargs)

    with patch("synapse.media.media_repository.shutil.rmtree", side_effect=fail_thumbnail):
        redaction = await f.redact(room, target, media_id)
        await f.wait(lambda: bool(f.module._pending))
        await f.idle_deletions()
    assert thumbnail.exists()
    assert await f.store.get_local_media(media_id) is None
    assert not f.cashier.deletes(media_id)
    journal = pathlib.Path(f.module_config["pending_deletion_journal_path"])
    assert json.loads(journal.read_text()) == [redaction.event_id, media_id]
    assert journal.stat().st_mode & 0o777 == 0o600
    # A missing/offline media tree must not count as physical deletion.
    content_root = pathlib.Path(f.repo.primary_base_path) / "local_content"
    content_root.rename(content_root.with_name("offline_content"))
    await f.module.retry_pending_deletions()
    assert not f.cashier.deletes(media_id) and f.module._pending
    content_root.with_name("offline_content").rename(content_root)
    f.cashier.fail_delete = True
    await f.module.retry_pending_deletions()
    assert not thumbnail.exists()
    assert f.cashier.deletes(media_id) and f.module._pending
    assert journal.read_text().strip()
    # Real HomeServer restart; no original media metadata remains. Startup recovery
    # reconstructs intent ONLY from the opaque IDs and the persisted event store.
    await f.hs.shutdown()
    f.cashier.fail_delete = False
    f.start()
    assert f.module._pending == {(redaction.event_id, media_id)}
    await f.wait(lambda: not f.module._pending, seconds=7)
    assert journal.read_text() == ""
    assert len(f.cashier.deletes(media_id)) == 2
    await f.module.retry_pending_deletions()
    assert len(f.cashier.deletes(media_id)) == 2


async def test_11_real_http_upload_gating_and_async_upload(f):
    resource = JsonResource(f.hs)
    UploadServlet(f.hs, f.repo).register(resource)
    AsyncUploadServlet(f.hs, f.repo).register(resource)
    listener = f.reactor.listenTCP(0, SynapseSite(
        logger_name="tc-test-http", site_tag="test", resource=resource,
        config=parse_listener_def(0, {"type": "http", "port": 0}),
        server_version_string="test", max_request_body_size=MAX_MEDIA_BYTES,
        reactor=f.reactor, hs=f.hs,
    ), interface="127.0.0.1")
    base = f"http://127.0.0.1:{listener.getHost().port}"
    try:
        for user in (FREE, QUOTA, OWNER):
            token = "fixture-" + user
            await f.store.add_access_token_to_user(user, token, None, None)
            response = await f.api.http_client.request(
                "POST", base + "/_matrix/media/v3/upload", data=b"bytes",
                headers=Headers({"Authorization": ["Bearer " + token]}),
            )
            body = json.loads(await make_deferred_yieldable(readBody(response)))
            if user != OWNER:
                assert response.code == 413 and body["errcode"] == "M_TOO_LARGE"
            else:
                assert response.code == 200, body
                media_id = body["content_uri"].rsplit("/", 1)[-1]
                await f.wait(lambda: bool(f.cashier.uploads(media_id)) and media_id not in f.module._accounting)
                assert f.cashier.uploads(media_id)[0]["size_bytes"] == 5
        reserved, _ = await f.repo.create_media_id(UserID.from_string(OWNER))
        reserved_id = reserved.rsplit("/", 1)[-1]
        response = await f.api.http_client.request(
            "PUT", base + "/_matrix/media/v3/upload/test/" + reserved_id, data=b"async bytes",
            headers=Headers({"Authorization": ["Bearer fixture-" + OWNER]}),
        )
        body = await make_deferred_yieldable(readBody(response))
        assert response.code == 200, body
        await f.wait(lambda: bool(f.cashier.uploads(reserved_id)) and reserved_id not in f.module._accounting)
        assert f.cashier.uploads(reserved_id)[0]["size_bytes"] == 11
    finally:
        await listener.stopListening()


async def test_12_native_nightly_loop_recovers_without_manual_sweep(f):
    room = await f.room()
    media_id = await f.upload()
    target = await f.send(room)
    f.cashier.fail_delete = True
    await f.redact(room, target, media_id)
    await f.wait(lambda: bool(f.module._pending))
    await f.idle_deletions()
    await f.hs.shutdown()
    # Compress only the interval; use the real ModuleApi scheduler and real store.
    # Completion before five seconds distinguishes this from the startup sweep.
    f.start(retry_interval_ms=500)
    assert f.module._pending
    f.cashier.fail_delete = False
    await f.wait(lambda: not f.module._pending, seconds=3)
    assert not pathlib.Path(f.repo.filepaths.local_media_filepath(media_id)).exists()
    assert pathlib.Path(f.module_config["pending_deletion_journal_path"]).read_text() == ""


async def main(reactor):
    logging.basicConfig(level=logging.ERROR)
    f = Fixture(reactor)
    failures = 0
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and inspect.iscoroutinefunction(v)]
    if not tests:
        raise RuntimeError("No behavioral tests discovered")
    try:
        f.start()
        for user, tier in ((OWNER, "paid"), (OTHER, "paid"), (FREE, "free"), (QUOTA, "paid_over_quota")):
            await f.store.register_user(user, user_type=tier)
        for test in tests:
            print("RUN " + test.__name__, flush=True)
            try:
                await test(f)
            except Exception:
                failures += 1
                traceback.print_exc()
                print("FAIL " + test.__name__, flush=True)
            else:
                print("PASS " + test.__name__, flush=True)
    finally:
        await f.hs.shutdown()
        await f.listener.stopListening()
        shutil.rmtree(f.root)
    print(f"Stock Synapse {synapse.__version__}: {len(tests) - failures}/{len(tests)} behavioral tests passed", flush=True)
    if failures:
        raise RuntimeError(f"{failures} behavioral tests failed")


if __name__ == "__main__":
    task.react(lambda reactor: defer.ensureDeferred(main(reactor)))
