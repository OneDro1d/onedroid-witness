"""The observation names the fetcher image that made it (brief FBID, trilix ask 9dfc5cd3, 4 Dec 2026).

A dev page record's `fetcher` block had id and version but no build id, so nobody could tell which fetcher image captured
it. FETCHER_IMAGE_DIGEST (`sha256:` + 64 lowercase hex, set by tools/rollout_claim.py from the same pinned reference as the
container's image) is copied into every manifest's `fetcher` block as `image`: page, post and video. Unset, the block keeps
exactly its old shape (no key). A set but malformed value stops the start, like FETCHER_RESOLVERS, so a bad deploy is loud.
Partial manifests (error answers) carry no `fetcher` block and stay as they were.
"""
import asyncio
import os

import pytest

from claim_fetcher import capture as C
from claim_fetcher import nsrun, post
from claim_fetcher import server as S
from claim_fetcher import video as V
from atp_helpers import REAL_URL
from conftest import FIXTURE_IP, FakeResolver, seam_connector
from test_acceptance_fixes import fake_worker

DIGEST = "sha256:" + "7d37e01ad116cbcb8fb405fb1204c0f2b097fddefe67de9d5ee9cec7517e08ef"
PAGE_KEYS = {"id", "version", "browser", "viewport", "user_agent", "isolation"}
PAGE_FILES = {"capture.wacz": b"w", "response.body": b"<p>hi</p>", "screenshot.png": b"p", "rendered.html": b"<p>hi</p>",
              "hidden-nodes.json": b"[]"}
BAD = ["sha256:" + "7D" * 32, "sha256:" + "7d" * 31, "7d" * 32, "sha512:" + "7d" * 32, "sha256:" + "7d" * 32 + "0",
       "IMAGE_DIGEST_PLACEHOLDER", " sha256:" + "7d" * 32, "sha256:" + "7d" * 32 + "\n", "sha256:" + "g" * 64,
       "acrpwwpoland.azurecr.io/claim-fetcher:dev-ff2a71f@" + DIGEST]


# the setting ------------------------------------------------------------------------------------------------------------

def test_unset_is_none():
    assert C.Settings().image_digest is None
    assert C.Settings.from_env({}).image_digest is None
    assert C.Settings.from_env({"FETCHER_IMAGE_DIGEST": ""}).image_digest is None


def test_a_well_formed_digest_is_kept():
    assert C.Settings.from_env({"FETCHER_IMAGE_DIGEST": DIGEST}).image_digest == DIGEST


@pytest.mark.parametrize("bad", BAD)
def test_a_malformed_digest_stops_the_start(bad):
    with pytest.raises(ValueError, match="FETCHER_IMAGE_DIGEST"):
        C.Settings.from_env({"FETCHER_IMAGE_DIGEST": bad})


def test_the_service_refuses_to_start_with_a_malformed_digest(monkeypatch):
    monkeypatch.setenv("FETCHER_IMAGE_DIGEST", "sha256:not-a-digest")
    monkeypatch.delenv("FETCHER_RESOLVERS", raising=False)
    monkeypatch.delenv("FETCHER_BLOCKED_CIDRS", raising=False)
    ran = []
    monkeypatch.setattr(S, "run_selftest", lambda settings: ran.append(1) or {"passed": True})
    assert S.main(["--selftest-only"]) == 2
    assert ran == []


# the manifest builders ------------------------------------------------------------------------------------------------

def _page_manifest(**kw):
    return C.build_manifest("http://a.test/", "http://a.test/", [], "2026-12-04T00:00:00Z", 10, 200, [FIXTURE_IP], None,
                            "allowed", "chromium 1", (1280, 900), PAGE_FILES, **kw)


def test_page_manifest_carries_the_image():
    m = _page_manifest(image=DIGEST)
    assert m["fetcher"]["image"] == DIGEST
    assert set(m["fetcher"]) == PAGE_KEYS | {"image"}


def test_page_manifest_without_an_image_keeps_the_old_shape():
    for m in (_page_manifest(), _page_manifest(image=None)):
        assert set(m["fetcher"]) == PAGE_KEYS


def _video_manifest(**kw):
    video = {"media_sha256": "ab" * 32, "media_bytes": 10, "duration_s": 5, "frame_interval_s": 10, "frames": 1,
             "transcriber": {"engine": "whisper.cpp", "model": "small-q5_1", "model_sha256": "cd" * 32}}
    return V.build_manifest("http://a.test/v", "2026-12-04T00:00:00Z", 10, [FIXTURE_IP], "allowed", "2026.10.26",
                            {"transcript.txt": b"[00:00:00] hi\n"}, video, **kw)


def test_video_manifest_carries_the_image():
    m = _video_manifest(image=DIGEST)
    assert m["fetcher"]["image"] == DIGEST
    assert set(m["fetcher"]) == PAGE_KEYS | {"image"}


def test_video_manifest_without_an_image_keeps_the_old_shape():
    for m in (_video_manifest(), _video_manifest(image=None)):
        assert set(m["fetcher"]) == PAGE_KEYS


def test_the_partial_manifest_is_unchanged():
    m = C.partial_manifest("http://a.test/", [], "2026-12-04T00:00:00Z", 1, [], "allowed")
    assert set(m) == {"requested_url", "redirects", "fetched_at", "fetch_ms", "resolved_ips", "robots", "robots_txt"}


# through the capture paths (the worker replaced; the proxy, robots.txt and the manifest are real) ---------------------

PAGE_RESULT = {"ok": True, "final_url": "http://fixture.test/page", "status": 200, "redirects": [],
               "chain": ["http://fixture.test/page"], "browser": "chromium 1", "tls": None, "user_agent": "ua",
               "mime": "text/html"}


def _page_capture(monkeypatch, site_factory, settings):
    site = site_factory({"/page": (200, {"Content-Type": "text/html"}, b"<p>hi</p>")})
    monkeypatch.setattr(nsrun, "run_worker", fake_worker([], PAGE_RESULT, write_files=True))
    conn = seam_connector({(FIXTURE_IP, 80): (site.host, site.port)})
    return C.capture_sync("http://fixture.test/page", (1280, 900), settings,
                          resolver=FakeResolver({"fixture.test": [FIXTURE_IP]}), connector=conn)


def test_page_capture_names_the_image(monkeypatch, site_factory):
    r = _page_capture(monkeypatch, site_factory, C.Settings(image_digest=DIGEST))
    assert r.manifest["fetcher"]["image"] == DIGEST


def test_page_capture_without_the_setting_keeps_the_old_shape(monkeypatch, site_factory):
    r = _page_capture(monkeypatch, site_factory, C.Settings())
    assert set(r.manifest["fetcher"]) == PAGE_KEYS


def _video_worker():
    async def run_worker(args, payload, timeout_s, python=None):
        with open(os.path.join(payload["out_dir"], "transcript.txt"), "wb") as f:
            f.write(b"[00:00:00] hi\n")
        with open(os.path.join(payload["out_dir"], "info.json"), "wb") as f:
            f.write(b"{}")
        return {"ok": True, "media_sha256": "ab" * 32, "media_bytes": 10, "duration_s": 5, "ytdlp_version": "2026.10.26"}
    return run_worker


def _video_capture(monkeypatch, site_factory, tmp_path, **kw):
    model = tmp_path / "ggml-tiny.bin"
    model.write_bytes(b"model")
    site = site_factory({"/watch": (200, {"Content-Type": "text/html"}, b"<video>")})
    monkeypatch.setattr(nsrun, "run_worker", _video_worker())
    conn = seam_connector({(FIXTURE_IP, 80): (site.host, site.port)})
    return C.capture_sync("http://fixture.test/watch", capture="video", settings=C.Settings(whisper_model=str(model), **kw),
                          resolver=FakeResolver({"fixture.test": [FIXTURE_IP]}), connector=conn)


def test_video_capture_names_the_image(monkeypatch, site_factory, tmp_path):
    r = _video_capture(monkeypatch, site_factory, tmp_path, image_digest=DIGEST)
    assert r.manifest["fetcher"]["image"] == DIGEST
    assert r.manifest["fetcher"]["browser"] == "yt-dlp 2026.10.26"


def test_video_capture_without_the_setting_keeps_the_old_shape(monkeypatch, site_factory, tmp_path):
    r = _video_capture(monkeypatch, site_factory, tmp_path)
    assert set(r.manifest["fetcher"]) == PAGE_KEYS


def test_post_capture_names_the_image(monkeypatch):
    """capture: post takes its manifest from the page capture (the real one here), so `image` reaches it too."""
    url = REAL_URL
    result = dict(PAGE_RESULT, final_url=url, chain=[url])
    monkeypatch.setattr(nsrun, "run_worker", fake_worker([], result, write_files=True))

    async def fake_platform(url, handle, settings, resolver, connector):
        return {"name": "bluesky"}, {}

    monkeypatch.setattr(post, "run_platform", fake_platform)
    monkeypatch.setattr(post, "platform_fields", lambda pj: {"name": "bluesky"})
    conn = seam_connector({})  # robots.txt cannot be read: unavailable, allowed by default
    r = asyncio.run(post.capture_post(url, None, settings=C.Settings(image_digest=DIGEST),
                                      resolver=FakeResolver({"bsky.app": [FIXTURE_IP]}), connector=conn))
    assert r.manifest["fetcher"]["image"] == DIGEST
