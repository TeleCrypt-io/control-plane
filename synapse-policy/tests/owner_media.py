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
from tc_controller import MAX_MEDIA_BYTES, OWNER_MEDIA_PATH, OwnerMediaResource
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
        except OSError:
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
        except OSError:
            pass
        else:
            raise AssertionError("Thumbnail failure was acknowledged")
    assert original.exists() and await f.store.get_local_media(media_id) is not None
    await f.module._delete_media(media_id)
    assert not original.exists() and not thumbnail.exists()
    assert await f.store.get_local_media(media_id) is None
