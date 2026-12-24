"""Standalone-module behavioral tests against REAL pinned stock Synapse.

Uses a real HomeServer, ModuleApi, callback dispatchers, SQLite event/media store,
and MediaRepository. PostgreSQL uses a disposable database when TEST_DATABASE_URL is set.
"""

import importlib.util
import inspect
import io
import json
import logging
import os
import pathlib
import shutil
import sys
import tempfile
import traceback
from unittest.mock import patch

source_dir = pathlib.Path(__file__).resolve().parent
sys.path[:] = [p for p in sys.path if pathlib.Path(p or ".").resolve() != source_dir]

import synapse

spec = importlib.util.spec_from_file_location(
    "tc_controller", source_dir / "__init__.py", submodule_search_locations=[str(source_dir)]
)
tc_controller = importlib.util.module_from_spec(spec)
sys.modules["tc_controller"] = tc_controller
spec.loader.exec_module(tc_controller)

from synapse.api.errors import Codes, SynapseError
from synapse.app.homeserver import create_homeserver
from synapse.config.homeserver import HomeServerConfig
from synapse.config.server import parse_listener_def
from synapse.http.server import JsonResource
from synapse.http.site import SynapseSite
from synapse.module_api import ModuleApi, NOT_SPAM, make_deferred_yieldable
from synapse.rest.media.upload_resource import AsyncUploadServlet, UploadServlet
from synapse.types import UserID, create_requester
from synapse.util.duration import Duration
from twisted.internet import defer, task
from twisted.web.client import readBody
from twisted.web.http_headers import Headers

from tc_controller import (
    OWNER_MEDIA_PATH,
    PAID_TIERS,
    PlanTier,
    TEAM_ACCOUNT_DATA_TYPE,
    TcController,
    VAULT_ENABLED,
    VAULT_STATE_KEY,
    VAULT_TYPE,
)

assert synapse.__version__ == "1.166.0", synapse.__version__
module_path = pathlib.Path(tc_controller.__file__).resolve()
assert module_path == source_dir / "__init__.py", module_path

MAX_MEDIA_BYTES = 128 * 1024**2
OWNER = "@owner:test"
MEMBER1 = "@member1:test"
MEMBER2 = "@member2:test"
MEMBER3 = "@member3:test"
UNILATERAL = "@unilateral:test"
FREE = "@free:test"
LOCKED = "@locked:test"
OTHER = "@other:test"
NULL_MEMBER = "@nullmember:test"

ENCRYPTION = {"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}}
VAULT = {"type": VAULT_TYPE, "state_key": VAULT_STATE_KEY, "content": {VAULT_ENABLED: True}}


class Fixture:
    def __init__(self, reactor):
        self.reactor = reactor
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="tc-stock-"))
        self.pg_database = None
        if os.environ.get("TEST_DATABASE_URL"):
            from psycopg2 import sql

            self.pg_database = self.root.name.replace("-", "_")
            connection = self.pg_connection()
            try:
                connection.cursor().execute(
                    sql.SQL("CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C'").format(
                        sql.Identifier(self.pg_database)
                    )
                )
            finally:
                connection.close()
        self.module_config = {}

    def pg_connection(self):
        import psycopg2

        connection = psycopg2.connect(os.environ["TEST_DATABASE_URL"])
        connection.autocommit = True
        return connection

    def start(self):
        root = str(self.root)
        config = HomeServerConfig()
        data = {
            "server_name": "test",
            "report_stats": False,
            "listeners": [],
            "trusted_key_servers": [],
            "macaroon_secret_key": "test-only",
            "signing_key_path": root + "/signing.key",
            "database": {"name": "sqlite3", "args": {"database": root + "/test.db"}},
            "media_store_path": root + "/media",
            "max_upload_size": "128M",
            "rc_message": {"per_second": 0, "burst_count": 1000},
            "rc_admin_redaction": {"per_second": 0, "burst_count": 1000},
            "rc_joins": {"local": {"per_second": 0, "burst_count": 1000}},
        }
        if os.environ.get("TEST_DATABASE_URL"):
            from psycopg2.extensions import parse_dsn

            args = parse_dsn(os.environ["TEST_DATABASE_URL"])
            args.pop("dbname", None)
            data["database"] = {
                "name": "psycopg2",
                "args": {**args, "database": self.pg_database, "cp_min": 1, "cp_max": 5},
            }
        config.generate_missing_files(data, root)
        config.parse_config_dict(data, root, root)
        self.hs = create_homeserver(config, self.reactor)
        self.hs.setup()
        self.api = self.hs.get_module_api()
        assert type(self.api) is ModuleApi
        self.store = self.hs.get_datastores().main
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
        return (
            await self.hs.get_room_creation_handler().create_room(
                create_requester(user),
                {"initial_state": [ENCRYPTION] + ([VAULT] if vault else [])},
                ratelimit=False,
            )
        )[0]

    async def send(self, room, user=OWNER, event_type="m.room.encrypted", content=None, **extra):
        return (
            await self.hs.get_event_creation_handler().create_and_send_nonmember_event(
                create_requester(user),
                {
                    "type": event_type,
                    "room_id": room,
                    "sender": user,
                    "content": content or {"ciphertext": "opaque"},
                    **extra,
                },
                ratelimit=False,
            )
        )[0]

    async def upload(self, user=OWNER, content=b"encrypted attachment bytes"):
        mxc = await self.repo.create_or_update_content(
            "application/octet-stream",
            "private-name",
            io.BytesIO(content),
            len(content),
            UserID.from_string(user),
        )
        return str(mxc).rsplit("/", 1)[-1]

    def thumbnail(self, media_id):
        directory = pathlib.Path(self.repo.filepaths.local_media_thumbnail_dir(media_id))
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "thumbnail").write_bytes(b"thumbnail")
        return directory


async def test_00_opaque_id_and_vault_marker_validation(f):
    for value in ("A" * 24, "abcdefghijklmnopqrstuvwx"):
        assert tc_controller._local_media_id(value)
    for value in (
        None,
        42,
        "A" * 23,
        "A" * 25,
        "0" * 24,
        "../" + "A" * 24,
        "A" * 24 + "\n",
        "2026-12-06_" + "A" * 16,
    ):
        assert not tc_controller._local_media_id(value)
    assert tc_controller._is_vault_event(VAULT)
    for event in (
        {**VAULT, "state_key": ""},
        {**VAULT, "type": "org.matrix.msc3089.branch"},
        {**VAULT, "content": {VAULT_ENABLED: 1}},
        {**VAULT, "content": {VAULT_ENABLED: "true"}},
    ):
        assert not tc_controller._is_vault_event(event)


async def test_01_tiers_and_mutual_consent_team_seat_cap(f):
    callback = f.callbacks.media_repository.is_user_allowed_to_upload_media_of_size
    for user in (FREE, LOCKED, "@missing:test"):
        assert not await callback(user, 1)
    assert await callback(OWNER, 0)
    assert await callback(OWNER, MAX_MEDIA_BYTES)

    # Team tier has 3 seats total (owner + 2 members).
    await f.api.account_data_manager.put_global(
        OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [MEMBER1, MEMBER2, MEMBER3]}
    )
    # Unilateral: owner lists MEMBER1, but MEMBER1 has not named OWNER yet -> denied.
    assert not await callback(MEMBER1, 10)
    # Unilateral: UNILATERAL names OWNER, but OWNER does not list UNILATERAL -> denied.
    await f.api.account_data_manager.put_global(UNILATERAL, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
    assert not await callback(UNILATERAL, 10)

    # Mutual consent for MEMBER1 and MEMBER2 (within 3-seat cap) -> allowed.
    await f.api.account_data_manager.put_global(MEMBER1, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
    await f.api.account_data_manager.put_global(MEMBER2, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
    assert await callback(MEMBER1, 10)
    assert await callback(MEMBER2, 10)

    # MEMBER3 also names OWNER, but exceeds Team's 3-seat limit -> denied.
    await f.api.account_data_manager.put_global(MEMBER3, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
    assert not await callback(MEMBER3, 10)

    # Fail closed on lookup errors for both owners and mutual team members.
    with patch.object(f.api, "get_userinfo_by_id", side_effect=RuntimeError("lookup unavailable")):
        assert not await callback(OWNER, 1)
        assert not await callback(MEMBER1, 1)

    # Inactive/locked/suspended/billing_locked members must fail closed even when mutually listed in a paid team.
    orig_get_userinfo = f.api.get_userinfo_by_id
    for flag in ("is_deactivated", "locked", "suspended"):
        async def inactive_member(uid, _flag=flag):
            info = await orig_get_userinfo(uid)
            if uid == MEMBER1 and info is not None:
                attrs = {
                    "user_type": info.user_type,
                    "is_deactivated": False,
                    "locked": False,
                    "suspended": False,
                }
                attrs[_flag] = True
                return type("FakeInfo", (), attrs)()
            return info

        with patch.object(f.api, "get_userinfo_by_id", side_effect=inactive_member):
            assert not await callback(MEMBER1, 1), f"{flag} member was wrongly allowed to upload"

    # A billing_locked user listed mutually in OWNER's team must also be denied until unlocked.
    await f.api.account_data_manager.put_global(OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [LOCKED, MEMBER1]})
    await f.api.account_data_manager.put_global(LOCKED, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
    try:
        assert not await callback(LOCKED, 1)
    finally:
        await f.api.account_data_manager.put_global(
            OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [MEMBER1, MEMBER2, MEMBER3]}
        )


async def test_02_live_team_storage_quota_and_delete_recovery(f):
    callback = f.callbacks.media_repository.is_user_allowed_to_upload_media_of_size
    # Use a tight patched quota for Team (50 bytes) to verify live cross-member byte sum.
    tight = dict(PAID_TIERS)
    tight["team"] = PlanTier("team", 3, 50)
    with patch.object(tc_controller, "PAID_TIERS", tight):
        m_owner = await f.upload(OWNER, b"a" * 20)
        m_member = await f.upload(MEMBER1, b"b" * 20)
        # Team total is 40 bytes; 10 bytes fits, 11 bytes exceeds 50-byte cap for both owner & member.
        assert await callback(OWNER, 10)
        assert await callback(MEMBER1, 10)
        assert not await callback(OWNER, 11)
        assert not await callback(MEMBER1, 11)
        # Deleting member's 20-byte media immediately frees quota without any polling loop.
        await f.module._delete_media(m_member)
        assert await callback(OWNER, 30)
        assert not await callback(OWNER, 31)
        await f.module._delete_media(m_owner)

        # Active mutual team member with user_type=None (standard newly registered Synapse user)
        # MUST have its media bytes counted in the team's shared quota.
        await f.api.account_data_manager.put_global(
            OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [NULL_MEMBER, MEMBER1]}
        )
        await f.api.account_data_manager.put_global(NULL_MEMBER, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
        m_null = await f.upload(NULL_MEMBER, b"n" * 35)
        try:
            assert await callback(OWNER, 15)
            assert not await callback(OWNER, 16)
            assert await callback(MEMBER1, 15)
            assert not await callback(MEMBER1, 16)
        finally:
            await f.module._delete_media(m_null)
            await f.api.account_data_manager.put_global(
                OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [MEMBER1, MEMBER2, MEMBER3]}
            )

        # Dual-paid member (OTHER has its own business plan) still listed in OWNER's team must NOT consume OWNER's quota.
        await f.api.account_data_manager.put_global(
            OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [OTHER, MEMBER1]}
        )
        await f.api.account_data_manager.put_global(OTHER, TEAM_ACCOUNT_DATA_TYPE, {"owner": OWNER})
        m_other = await f.upload(OTHER, b"z" * 45)
        try:
            assert await callback(OWNER, 50)
            assert await callback(MEMBER1, 50)
        finally:
            await f.module._delete_media(m_other)
            await f.api.account_data_manager.put_global(
                OWNER, TEAM_ACCOUNT_DATA_TYPE, {"members": [MEMBER1, MEMBER2, MEMBER3]}
            )

        # Deactivated mutual member's remaining media bytes MUST still count toward OWNER's quota until purged,
        # while the deactivated member itself cannot upload.
        m_deact = await f.upload(MEMBER1, b"d" * 45)
        orig_get_userinfo_inner = f.api.get_userinfo_by_id

        async def deactivated_member(uid):
            info = await orig_get_userinfo_inner(uid)
            if uid == MEMBER1 and info is not None:
                return type(
                    "FakeInfo",
                    (),
                    {"user_type": info.user_type, "is_deactivated": True, "locked": False, "suspended": False},
                )()
            return info

        try:
            with patch.object(f.api, "get_userinfo_by_id", side_effect=deactivated_member):
                assert not await callback(MEMBER1, 1)
                assert await callback(OWNER, 5)
                assert not await callback(OWNER, 6)

            # A member lookup failure mid-team-resolution MUST fail closed (never undercount quota).
            async def failing_member_lookup(uid):
                if uid == MEMBER1:
                    raise RuntimeError("transient db error")
                return await orig_get_userinfo_inner(uid)

            with patch.object(f.api, "get_userinfo_by_id", side_effect=failing_member_lookup):
                assert not await callback(OWNER, 1)

            orig_get_global = f.api.account_data_manager.get_global

            async def failing_member_account_data(uid, data_type):
                if uid == MEMBER1:
                    raise RuntimeError("transient account_data error")
                return await orig_get_global(uid, data_type)

            with patch.object(f.api.account_data_manager, "get_global", side_effect=failing_member_account_data):
                assert not await callback(OWNER, 1)
        finally:
            await f.module._delete_media(m_deact)

    # Deactivated paid owner cannot upload or entitle mutual team members.
    orig_get_userinfo = f.api.get_userinfo_by_id

    async def deactivated_owner(uid):
        info = await orig_get_userinfo(uid)
        if uid == OWNER and info is not None:
            return type(
                "FakeInfo",
                (),
                {"user_type": info.user_type, "is_deactivated": True, "locked": False, "suspended": False},
            )()
        return info

    with patch.object(f.api, "get_userinfo_by_id", side_effect=deactivated_owner):
        assert not await callback(OWNER, 1)
        assert not await callback(MEMBER1, 1)


async def test_03_real_room_creation_vault_conversion_and_e2ee(f):
    for user in (FREE, LOCKED, MEMBER3):
        try:
            await f.room(user, vault=True)
        except SynapseError as error:
            assert error.code == 403 and error.errcode == Codes.FORBIDDEN
            assert "Storage vaults require" in error.error_dict(None)["error"]
            assert error.error_dict(None)["org.telecrypt.reason"] == "paid_storage_required"
        else:
            raise AssertionError(f"Unpaid/over-cap vault creation succeeded for {user}")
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
    # Both paid owner and mutual-consent member can create vaults.
    for eligible in (OWNER, MEMBER1):
        room = await f.room(eligible, vault=True)
        await f.send(room, eligible, VAULT_TYPE, VAULT["content"], state_key=VAULT_STATE_KEY)
    try:
        await f.hs.get_room_creation_handler().create_room(create_requester(FREE), {}, ratelimit=False)
    except SynapseError as error:
        assert error.code == 403
    else:
        raise AssertionError("Unencrypted room creation accepted")


async def test_04_explicit_timeline_allowlist_and_encryption_algorithm(f):
    room = await f.room(OWNER)
    for event_type in ("m.room.message", "m.sticker", "io.example.plaintext"):
        for extra in ({}, {"state_key": ""}) if event_type != "io.example.plaintext" else ({},):
            try:
                await f.send(room, OWNER, event_type, {"body": "plaintext", "msgtype": "m.text"}, **extra)
            except SynapseError as error:
                assert error.code == 403
            else:
                raise AssertionError("Plaintext event accepted")
    for event_type in tc_controller.PERMITTED_TIMELINE_EVENTS - {"m.room.redaction"}:
        await f.send(room, OWNER, event_type, {"ciphertext": "opaque"})
    for state_key in (None, ""):
        encryption = {"type": "m.room.encryption", "content": {"algorithm": "m.megolm.v1.aes-sha2"}}
        if state_key is not None:
            encryption["state_key"] = state_key
        assert await f.module.user_may_create_room(OWNER, {"initial_state": [encryption]}) == NOT_SPAM
    for algorithm in (None, "", "unsupported"):
        encryption = {**ENCRYPTION, "content": {"algorithm": algorithm}}
        assert await f.module.user_may_create_room(OWNER, {"initial_state": [encryption]}) != NOT_SPAM


async def test_11_real_http_upload_gating_and_async_upload(f):
    resource = JsonResource(f.hs)
    UploadServlet(f.hs, f.repo).register(resource)
    AsyncUploadServlet(f.hs, f.repo).register(resource)
    listener = f.reactor.listenTCP(
        0,
        SynapseSite(
            logger_name="tc-test-http",
            site_tag="test",
            resource=resource,
            config=parse_listener_def(0, {"type": "http", "port": 0}),
            server_version_string="test",
            max_request_body_size=MAX_MEDIA_BYTES + 1,
            reactor=f.reactor,
            hs=f.hs,
        ),
        interface="127.0.0.1",
    )
    base = f"http://127.0.0.1:{listener.getHost().port}"
    try:
        for user in (FREE, LOCKED, OWNER, MEMBER1):
            token = "fixture-" + user
            await f.store.add_access_token_to_user(user, token, None, None)
            response = await f.api.http_client.request(
                "POST",
                base + "/_matrix/media/v3/upload",
                data=b"bytes",
                headers=Headers({"Authorization": ["Bearer " + token]}),
            )
            body = json.loads(await make_deferred_yieldable(readBody(response)))
            if user in (FREE, LOCKED):
                assert response.code == 413 and body["errcode"] == "M_TOO_LARGE"
            else:
                assert response.code == 200, body
                media_id = body["content_uri"].rsplit("/", 1)[-1]
                assert (await f.store.get_local_media(media_id)).media_length == 5
                await f.module._delete_media(media_id)
        response = await f.api.http_client.request(
            "POST",
            base + "/_matrix/media/v3/upload",
            data=b"x" * (MAX_MEDIA_BYTES + 1),
            headers=Headers({"Authorization": ["Bearer fixture-" + OWNER]}),
        )
        await make_deferred_yieldable(readBody(response))
        assert response.code == 413, "Synapse native media maximum was not enforced"
        reserved, _ = await f.repo.create_media_id(UserID.from_string(OWNER))
        reserved_id = reserved.rsplit("/", 1)[-1]
        response = await f.api.http_client.request(
            "PUT",
            base + "/_matrix/media/v3/upload/test/" + reserved_id,
            data=b"async bytes",
            headers=Headers({"Authorization": ["Bearer fixture-" + OWNER]}),
        )
        body = await make_deferred_yieldable(readBody(response))
        assert response.code == 200, body
        assert (await f.store.get_local_media(reserved_id)).media_length == 11
        await f.module._delete_media(reserved_id)
    finally:
        await listener.stopListening()


from tc_controller.tests.owner_media import (
    test_16_owner_delete_uses_native_auth_and_ownership,
    test_17_synchronous_delete_failure_and_retry,
    test_18_media_filesystem_work_uses_threadpool,
    test_19_metadata_failure_preserves_retryable_ownership,
)


async def main(reactor):
    logging.basicConfig(level=logging.ERROR)
    f = Fixture(reactor)
    failures = 0
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and inspect.iscoroutinefunction(v)]
    if not tests:
        raise RuntimeError("No behavioral tests discovered")
    try:
        f.start()
        for user, tier in (
            (OWNER, "team"),
            (OTHER, "business"),
            (MEMBER1, "free"),
            (MEMBER2, "free"),
            (MEMBER3, "free"),
            (UNILATERAL, "free"),
            (FREE, "free"),
            (LOCKED, "billing_locked"),
            (NULL_MEMBER, None),
        ):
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
        shutil.rmtree(f.root)
        if f.pg_database:
            from psycopg2 import sql

            connection = f.pg_connection()
            try:
                connection.cursor().execute(
                    sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(f.pg_database))
                )
            finally:
                connection.close()
    print(f"Stock Synapse {synapse.__version__}: {len(tests) - failures}/{len(tests)} behavioral tests passed", flush=True)
    if failures:
        raise RuntimeError(f"{failures} behavioral tests failed")


if __name__ == "__main__":
    task.react(lambda reactor: defer.ensureDeferred(main(reactor)))
