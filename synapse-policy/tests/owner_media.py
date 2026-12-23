"""Owner deletion and bounded recovery against the real Synapse fixture."""
import pathlib
from unittest.mock import patch
from synapse.http.site import SynapseSite
from synapse.rest import ClientRestResource
from synapse.util.httpresourcetree import create_resource_tree
from twisted.web.resource import Resource
from synapse.config.server import parse_listener_def
from synapse.module_api import make_deferred_yieldable
from twisted.web.client import readBody
from twisted.web.http_headers import Headers
from tc_controller import OWNER_MEDIA_PATH, OwnerMediaResource
MAX_MEDIA_BYTES = 128 * 1024**2
OWNER = "@owner:test"
OTHER = "@other:test"

async def test_16_owner_delete_uses_native_auth_and_ownership(f):
    # Exercise the actual module registration alongside stock Synapse's leaf client router.
    resource = create_resource_tree({"/_matrix/client": ClientRestResource(f.hs),
                                     **f.hs._module_web_resources}, Resource())
    listener = f.reactor.listenTCP(0, SynapseSite(
        logger_name="tc-owner-http", site_tag="test", resource=resource,
        config=parse_listener_def(0, {"type": "http", "port": 0}),
        server_version_string="test", max_request_body_size=MAX_MEDIA_BYTES,
        reactor=f.reactor, hs=f.hs,
    ), interface="127.0.0.1")
    base = f"http://127.0.0.1:{listener.getHost().port}" + OWNER_MEDIA_PATH
    try:
        for user in (OWNER, OTHER):
            await f.store.add_access_token_to_user(user, "fixture-" + user + "-delete", None, None)
        media_id = await f.upload()
        thumbnail = f.thumbnail(media_id)
        for token, media, expected in (
            (None, media_id, 401),
            ("fixture-" + OTHER, media_id, 403),
            ("fixture-" + OWNER, "invalid-id", 400),
            ("fixture-" + OWNER, "Z" * 24, 404),
            ("fixture-" + OWNER, media_id, 200),
            ("fixture-" + OWNER, media_id, 404),
        ):
            response = await f.api.http_client.request("DELETE", base + "/" + media,
                headers=Headers({"Authorization": ["Bearer " + token + "-delete"]}) if token else None)
            body = await make_deferred_yieldable(readBody(response))
            assert response.code == expected, (response.code, expected, body)
        assert await f.store.get_local_media(media_id) is None
        assert not thumbnail.exists()
        assert not pathlib.Path(f.repo.filepaths.local_media_filepath(media_id)).exists()
    finally:
        await listener.stopListening()

async def test_17_synchronous_delete_failure_and_retry(f):
    import os
    media_id = await f.upload()
    original = pathlib.Path(f.repo.filepaths.local_media_filepath(media_id))
    thumbnail = f.thumbnail(media_id)
    real_remove = os.remove
    def fail_original(path, *args, **kwargs):
        if pathlib.Path(path) == original:
            raise PermissionError("Injected original removal failure")
        return real_remove(path, *args, **kwargs)
    with patch("synapse.media.media_repository.os.remove", side_effect=fail_original):
        try:
            await f.module._delete_media(media_id)
        except Exception as error:
            assert getattr(error, "code", None) == 503
            pass
        else:
            raise AssertionError("Physical deletion failure was acknowledged")
    assert original.exists() and await f.store.get_local_media(media_id) is not None
    real_unlink = os.unlink
    thumbnail = f.thumbnail(media_id)
    def fail_thumbnail(path, *args, **kwargs):
        if os.fsdecode(path) == "thumbnail":
            raise PermissionError("Injected thumbnail unlink failure")
        return real_unlink(path, *args, **kwargs)
    with patch("shutil.os.unlink", side_effect=fail_thumbnail):
        try:
            await f.module._delete_media(media_id)
        except Exception as error:
            assert getattr(error, "code", None) == 503
            pass
        else:
            raise AssertionError("Thumbnail failure was acknowledged")
    assert original.exists() and await f.store.get_local_media(media_id) is not None
    await f.module._delete_media(media_id)
    assert not original.exists() and not thumbnail.exists()
    assert await f.store.get_local_media(media_id) is None

async def test_18_media_filesystem_work_uses_threadpool(f):
    import os
    import shutil
    import threading
    from twisted.internet import defer, task
    media_id = await f.upload()
    f.thumbnail(media_id)
    reactor_thread = threading.get_ident()
    observed = {name: [] for name in ("stat", "rmtree", "lstat", "remove", "unlink", "rmdir", "open", "fstat", "scandir", "close")}
    entered, release = threading.Event(), threading.Event()
    originals = {name: getattr(os, name) for name in observed if name != "rmtree"}
    real_rmtree = shutil.rmtree
    def record(name, path):
        # Include descriptor-based calls and relative names inside rmtree too.
        observed[name].append(threading.get_ident())
    def wrap(name):
        def call(path, *args, **kwargs):
            record(name, path)
            return originals[name](path, *args, **kwargs)
        return call
    def rmtree(path, *args, **kwargs):
        record("rmtree", path)
        entered.set()
        if not release.wait(5):
            raise TimeoutError("Reactor did not release blocking media I/O")
        return real_rmtree(path, *args, **kwargs)
    cleanup_threads = []
    native_cleanup = f.store.delete_url_cache_media
    async def cleanup(ids):
        cleanup_threads.append(threading.get_ident())
        return await native_cleanup(ids)
    with patch("os.stat", wrap("stat")), patch("os.lstat", wrap("lstat")), patch("os.remove", wrap("remove")), patch("os.unlink", wrap("unlink")), patch("os.rmdir", wrap("rmdir")), patch("os.open", wrap("open")), patch("os.fstat", wrap("fstat")), patch("os.scandir", wrap("scandir")), patch("os.close", wrap("close")), patch("shutil.rmtree", rmtree), patch.object(f.store, "delete_url_cache_media", cleanup):
        deletion = defer.ensureDeferred(f.module._delete_media(media_id))
        try:
            for _ in range(100):
                if entered.is_set():
                    break
                await task.deferLater(f.reactor, 0.01, lambda: None)
            assert entered.is_set(), "Thumbnail work did not start"
            assert await f.store.get_local_media(media_id) is not None, "Deletion completed before physical I/O"
        finally:
            release.set()
        await deletion
    for operation, calls in observed.items():
        assert calls and all(thread != reactor_thread for thread in calls), operation
    assert cleanup_threads == [reactor_thread], "Async metadata cleanup left reactor"
    assert await f.store.get_local_media(media_id) is None

async def test_19_metadata_failure_preserves_retryable_ownership(f):
    from synapse.api.errors import SynapseError
    media_id = await f.upload()
    original = pathlib.Path(f.repo.filepaths.local_media_filepath(media_id))
    with patch.object(f.store, "delete_url_cache_media", side_effect=RuntimeError("metadata unavailable")):
        try:
            await f.module._delete_media(media_id)
        except SynapseError as error:
            assert error.code == 503 and "metadata cleanup unconfirmed" in error.msg
        else:
            raise AssertionError("Metadata failure was acknowledged")
    assert not original.exists()
    assert await f.store.get_local_media(media_id) is not None
    await f.module._delete_media(media_id)
    assert await f.store.get_local_media(media_id) is None
