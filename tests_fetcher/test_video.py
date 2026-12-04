"""`capture: video` (brief witness-render-video-2026-12-04, part 4): the witness watches one public video.

Inside the same user + net + mount namespace as a page capture (no browser), yt-dlp downloads the video; its ONLY route out is
the namespace's loopback bridge to the capture's own EgressProxy (the same address rules as a page). ffprobe checks the one
local file, ffmpeg makes a 16 kHz mono wav and the frames (every N s, `frame-000010.jpg` = second 10), whisper-cli writes the
transcript (`[hh:mm:ss] text`, one line per segment). The manifest carries `video {media_sha256, media_bytes, duration_s,
frame_interval_s, frames, transcriber {engine, model, model_sha256}}`; the media file itself is not kept.

The real binaries are proven separately (tools/e2e_video_capture.py). Here every binary is a small stub script the test writes
(FETCHER_YTDLP_BIN, FETCHER_FFMPEG_BIN, FETCHER_FFPROBE_BIN, FETCHER_WHISPER_BIN, FETCHER_WHISPER_MODEL), so no test skips in
CI for want of yt-dlp, ffmpeg, whisper or a model. The stub yt-dlp makes its requests through the --proxy it is given, so the
namespace, bridge, proxy and its address rules are all real.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

from claim_fetcher import capture as C
from claim_fetcher import nsrun
from conftest import FIXTURE_IP, FakeResolver, seam_connector

try:
    from claim_fetcher import video as V
except ImportError:  # before the module exists (the RED commit) every test fails on its own, none is skipped
    V = None

# unit -----------------------------------------------------------------------------------------------------------------


def test_video_settings_defaults():
    s = C.Settings()
    assert s.video_timeout_s == 240
    assert s.video_max_bytes == 200 * 1024 * 1024
    assert s.video_max_duration_s == 900
    assert s.frame_interval_s == 10
    assert (s.ytdlp_bin, s.ffmpeg_bin, s.ffprobe_bin, s.whisper_bin) == ("yt-dlp", "ffmpeg", "ffprobe", "whisper-cli")
    assert s.whisper_model == "/opt/whisper-models/ggml-small-q5_1.bin"
    assert s.timeout_s == 15.0, "the page bound is unchanged"


def test_video_settings_from_env():
    s = C.Settings.from_env({"FETCHER_VIDEO_TIMEOUT_S": "120", "FETCHER_VIDEO_MAX_BYTES": "1000000",
                             "FETCHER_VIDEO_MAX_DURATION_S": "60", "FETCHER_VIDEO_FRAME_INTERVAL_S": "30",
                             "FETCHER_YTDLP_BIN": "/x/yt-dlp", "FETCHER_FFMPEG_BIN": "/x/ffmpeg",
                             "FETCHER_FFPROBE_BIN": "/x/ffprobe", "FETCHER_WHISPER_BIN": "/x/whisper-cli",
                             "FETCHER_WHISPER_MODEL": "/m/ggml-base.bin", "FETCHER_WHISPER_THREADS": "2"})
    assert (s.video_timeout_s, s.video_max_bytes, s.video_max_duration_s, s.frame_interval_s) == (120, 1000000, 60, 30)
    assert (s.ytdlp_bin, s.ffmpeg_bin, s.ffprobe_bin, s.whisper_bin) == ("/x/yt-dlp", "/x/ffmpeg", "/x/ffprobe",
                                                                         "/x/whisper-cli")
    assert (s.whisper_model, s.whisper_threads) == ("/m/ggml-base.bin", 2)


@pytest.mark.parametrize("bad", ["0", "31", "-5"])
def test_frame_interval_is_one_to_thirty_seconds(bad):
    with pytest.raises(ValueError):
        C.Settings.from_env({"FETCHER_VIDEO_FRAME_INTERVAL_S": bad})


def test_ytdlp_flags_are_the_allow_list():
    common = V.ytdlp_common_args("http://127.0.0.1:4321")
    for flag in ("--ignore-config", "--no-plugin-dirs", "--no-cache-dir", "--no-exec", "--no-playlist", "--no-mtime"):
        assert flag in common
    assert common[common.index("--proxy") + 1] == "http://127.0.0.1:4321"
    assert common[common.index("--playlist-items") + 1] == "1:1"
    info = V.ytdlp_info_args("http://127.0.0.1:4321", "https://v.test/watch?x=1")
    assert "--dump-single-json" in info and "--skip-download" in info
    assert info[-2:] == ["--", "https://v.test/watch?x=1"], "the URL comes after --, never read as an option"
    dl = V.ytdlp_download_args("http://127.0.0.1:4321", "/w/info.json", "/w", 5000, 900)
    assert dl[dl.index("--load-info-json") + 1] == "/w/info.json", "the download is the item that was checked"
    assert dl[dl.index("-f") + 1] == V.FORMAT
    assert dl[dl.index("--max-filesize") + 1] == "5000"
    assert "duration <=? 900" in dl[dl.index("--match-filters") + 1]
    assert "!is_live" in dl[dl.index("--match-filters") + 1]
    assert dl[dl.index("-o") + 1] == "/w/media.%(ext)s"


def test_format_is_the_lowest_with_audio_and_video_at_480p_then_audio_only():
    alts = V.FORMAT.split("/")
    assert alts[0].startswith("w") and "[height<=?480]" in alts[0]
    assert "[vcodec!=?none]" in alts[0] and "[acodec!=?none]" in alts[0]
    assert any(a in ("wa", "worstaudio", "ba", "bestaudio") for a in alts), "audio-only when there is no video"


def test_ffmpeg_and_ffprobe_read_the_one_local_file_only():
    probe = V.probe_args("/w/media.mp4")
    assert probe[probe.index("-protocol_whitelist") + 1] == "file" and probe[-1] == "/w/media.mp4"
    wav = V.wav_args("/w/media.mp4", "/w/audio.wav", 900)
    assert wav[wav.index("-protocol_whitelist") + 1] == "file"
    assert wav[wav.index("-i") + 1] == "/w/media.mp4"
    for k, v in (("-ar", "16000"), ("-ac", "1"), ("-t", "900"), ("-c:a", "pcm_s16le")):
        assert wav[wav.index(k) + 1] == v
    assert "-nostdin" in wav and wav[-1] == "/w/audio.wav"
    fr = V.frame_args("/w/media.mp4", "/w/f/%06d.jpg", 10, 900)
    assert fr[fr.index("-protocol_whitelist") + 1] == "file"
    assert "fps=1/10" in fr[fr.index("-vf") + 1]
    assert fr[fr.index("-t") + 1] == "900" and fr[fr.index("-start_number") + 1] == "0"
    assert "-an" in fr and fr[-1] == "/w/f/%06d.jpg"


def test_probe_check():
    ok = json.dumps({"format": {"format_name": "mov,mp4,m4a,3gp,3g2,mj2", "duration": "37.4"},
                     "streams": [{"codec_type": "video"}, {"codec_type": "audio"}]})
    assert V.check_probe(ok) == {"duration": 37.4, "video": True, "audio": True}
    audio = json.dumps({"format": {"format_name": "ogg"}, "streams": [{"codec_type": "audio"}]})
    assert V.check_probe(audio) == {"duration": None, "video": False, "audio": True}
    for bad in ({"format": {"format_name": "hls"}, "streams": [{"codec_type": "audio"}]},
                {"format": {"format_name": "concat"}, "streams": [{"codec_type": "audio"}]},
                {"format": {}, "streams": []}, {"format": {"format_name": "mp4"}, "streams": []}):
        with pytest.raises(ValueError):
            V.check_probe(json.dumps(bad))
    with pytest.raises(ValueError):
        V.check_probe("not json")


def test_whisper_flags_mirror_social_transcribe():
    args = V.whisper_args("/m/ggml-small-q5_1.bin", "/w/audio.wav", "/w/audio.whisper", 4)
    assert args == ["-m", "/m/ggml-small-q5_1.bin", "-f", "/w/audio.wav", "-t", "4", "-l", "auto", "-oj", "-of",
                    "/w/audio.whisper", "-pp"]


def test_whisper_json_segments():
    raw = json.dumps({"result": {"language": "en"}, "transcription": [
        {"offsets": {"from": 0, "to": 4200}, "text": " Hello,  world."},
        {"offsets": {"from": 4200, "to": 5000}, "text": " [MUSIC]"},
        {"offsets": {"from": 3725000, "to": 3730000}, "text": " An hour later."},
        {"offsets": {"from": 3730000, "to": 3731000}, "text": "   "}]})
    assert V.parse_whisper_json(raw) == [(0.0, 4.2, "Hello, world."), (3725.0, 3730.0, "An hour later.")]
    assert V.parse_whisper_json(json.dumps({"transcription": []})) == [], "no speech is an empty transcript, not an error"


def test_transcript_lines():
    assert V.hms(0) == "00:00:00" and V.hms(65.9) == "00:01:05" and V.hms(3725) == "01:02:05"
    text = V.transcript_text([(0.0, 4.2, "Hello, world."), (3725.0, 3730.0, "An hour later.")])
    assert text == b"[00:00:00] Hello, world.\n[01:02:05] An hour later.\n"
    assert V.transcript_text([]) == b""


def test_frame_names_are_seconds_zero_padded_to_six():
    assert V.frame_name(0) == "frame-000000.jpg"
    assert V.frame_name(10) == "frame-000010.jpg"
    assert V.frame_name(890) == "frame-000890.jpg"


def test_info_json_is_trimmed():
    info = {"title": "A talk", "uploader": "Someone", "upload_date": "20240102", "duration": 37.4,
            "webpage_url": "https://v.test/watch", "formats": [{"url": "https://cdn.test/x"}], "http_headers": {"A": "b"},
            "description": "long text", "_version": {"version": "2026.10.26"}}
    assert V.trim_info(info) == {"title": "A talk", "uploader": "Someone", "upload_date": "20240102", "duration": 37.4,
                                 "webpage_url": "https://v.test/watch"}
    assert V.trim_info({"title": "x", "uploader": None}) == {"title": "x"}


def test_model_name():
    assert V.model_name("/opt/whisper-models/ggml-small-q5_1.bin") == "small-q5_1"
    assert V.model_name("/m/ggml-large-v3-turbo-q5_0.bin") == "large-v3-turbo-q5_0"


@pytest.mark.parametrize("url", ["https://youtube.com/watch?v=abc", "https://www.youtube.com/watch?v=abc",
                                 "https://m.youtube.com/watch?v=abc", "https://music.youtube.com/watch?v=abc",
                                 "https://youtu.be/abc", "http://WWW.YouTube.com/shorts/abc",
                                 # trilix's review of #35: every host yt-dlp's YouTube extractor takes, by suffix
                                 "https://www.youtube-nocookie.com/embed/x", "https://youtube-nocookie.com/embed/x",
                                 "https://gaming.youtube.com/watch?v=x",
                                 # trilix's review of #38: hosts yt-dlp's YouTube extractor also takes
                                 "https://www.youtubekids.com/watch?v=x", "https://youtubekids.com/watch?v=x",
                                 "https://youtube.googleapis.com/v/x"])
def test_youtube_urls(url):
    assert V.is_youtube(url)


@pytest.mark.parametrize("url", ["https://commons.wikimedia.org/wiki/File:x.webm", "https://notyoutube.com/x",
                                 "https://youtube.com.evil.test/x", "https://vimeo.com/1", "https://evilyoutube.com/x",
                                 "https://youtube-nocookie.com.evil.test/x", "https://notyoutu.be/x",
                                 "https://notyoutubekids.com/x", "https://storage.googleapis.com/x",
                                 "https://googleapis.com/x", "https://youtube.googleapis.com.evil.test/x"])
def test_not_youtube(url):
    assert not V.is_youtube(url)


def test_youtube_is_refused_before_any_request(monkeypatch):
    monkeypatch.setattr(nsrun, "run_worker", lambda *a, **k: pytest.fail("no worker for youtube"))
    r = FakeResolver({})
    with pytest.raises(C.CaptureError) as e:
        C.capture_sync("https://www.youtube.com/watch?v=abc", capture="video", resolver=r, connector=seam_connector({}))
    assert e.value.code == "bad-request" and V.YOUTUBE_NOTE in e.value.detail
    assert r.calls == [], "not even DNS"
    assert V.YOUTUBE_NOTE == "youtube-needs-witness-apify-key"


def test_bad_video_targets_refused_before_the_worker(monkeypatch):
    monkeypatch.setattr(nsrun, "run_worker", lambda *a, **k: pytest.fail("the worker must not start"))
    r = FakeResolver({"priv.test": ["10.0.0.1"]})
    for url, code in (("ftp://x.test/v.mp4", "scheme"), ("http://x.test:8080/v.mp4", "port"),
                      ("http://priv.test/v.mp4", "blocked")):
        with pytest.raises(C.CaptureError) as e:
            C.capture_sync(url, capture="video", resolver=r, connector=seam_connector({}))
        assert e.value.code == code, url


# integration: stub binaries ---------------------------------------------------------------------------------------------

YTDLP = r'''#!{python}
import json, os, sys, time, urllib.request
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "cfg.json")))
args = sys.argv[1:]
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"bin": "yt-dlp", "args": args, "env": sorted(os.environ)}) + "\n")
proxy = args[args.index("--proxy") + 1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
time.sleep(cfg.get("sleep", 0))
try:
    if "--dump-single-json" in args:
        if cfg.get("info_error"):
            sys.stderr.write("ERROR: " + cfg["info_error"] + "\n")
            sys.exit(1)
        opener.open(args[-1], timeout=10).read()   # the page, through the proxy, as the real extractor does
        print(json.dumps(cfg["info"]))
        sys.exit(0)
    info = json.load(open(args[args.index("--load-info-json") + 1]))
    data = opener.open(info["url"], timeout=10).read()
    limit = int(args[args.index("--max-filesize") + 1])
    if len(data) > limit:
        print("[download] File is larger than max-filesize (%d bytes > %d bytes). Aborting." % (len(data), limit))
        sys.exit(0)
    out = args[args.index("-o") + 1].replace("%(ext)s", info.get("ext", "mp4"))
    open(out, "wb").write(data)
except Exception as e:
    sys.stderr.write("ERROR: %s: %s\n" % (type(e).__name__, e))
    sys.exit(1)
'''

FFPROBE = r'''#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "cfg.json")))
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"bin": "ffprobe", "args": sys.argv[1:]}) + "\n")
print(json.dumps(cfg["probe"]))
'''

FFMPEG = r'''#!{python}
import hashlib, json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "cfg.json")))
args = sys.argv[1:]
src = args[args.index("-i") + 1]
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"bin": "ffmpeg", "args": args, "input_sha256": hashlib.sha256(open(src, "rb").read()).hexdigest()}) + "\n")
out = args[-1]
if out.endswith(".wav"):
    open(out, "wb").write(b"RIFF" + b"\0" * 4000)
else:
    start = int(args[args.index("-start_number") + 1])
    for i in range(cfg["frames"]):
        open(out % (start + i), "wb").write(b"\xff\xd8\xff\xe0 frame %d" % i)
'''

WHISPER = r'''#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "cfg.json")))
args = sys.argv[1:]
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"bin": "whisper-cli", "args": args}) + "\n")
assert os.path.isfile(args[args.index("-m") + 1]) and os.path.isfile(args[args.index("-f") + 1])
json.dump({"result": {"language": "en"}, "transcription": cfg["segments"]}, open(args[args.index("-of") + 1] + ".json", "w"))
'''

MEDIA = b"\x00\x00\x00\x18ftypmp42" + bytes(range(256)) * 20
SEGMENTS = [{"offsets": {"from": 0, "to": 4000}, "text": " Welcome to the fixture video."},
            {"offsets": {"from": 4000, "to": 9000}, "text": " The widget ships with a two-year warranty."},
            {"offsets": {"from": 61000, "to": 65000}, "text": " Thank you for watching."}]
PROBE_AV = {"format": {"format_name": "mov,mp4,m4a,3gp,3g2,mj2", "duration": "65.2"},
            "streams": [{"codec_type": "video"}, {"codec_type": "audio"}]}


def need_namespace():
    exe = shutil.which("unshare")
    if not exe:
        pytest.skip("unshare not installed")
    out = subprocess.run([exe, "--user", "--net", "--map-root-user", "true"], capture_output=True, timeout=10)
    if out.returncode != 0:
        pytest.skip("unshare cannot create a user+net namespace: " + out.stderr.decode(errors="replace").strip())


@pytest.fixture
def stubs(tmp_path):
    d = tmp_path / "bin"
    d.mkdir()
    for name, src in (("yt-dlp", YTDLP), ("ffprobe", FFPROBE), ("ffmpeg", FFMPEG), ("whisper-cli", WHISPER)):
        p = d / name
        p.write_text(src.replace("{python}", sys.executable))
        p.chmod(0o755)
    model = tmp_path / "ggml-tiny-stub.bin"
    model.write_bytes(b"ggml stub model for the tests")

    class Stubs:
        dir = d
        model_path = str(model)
        model_sha256 = hashlib.sha256(model.read_bytes()).hexdigest()

        def configure(self, **cfg):
            base = {"info": {"_type": "video", "id": "fixture", "title": "Fixture talk", "uploader": "Fixture Channel",
                             "upload_date": "20261201", "duration": 65.2, "webpage_url": "http://fixture.test/watch",
                             "url": "http://fixture.test/media.mp4", "ext": "mp4",
                             "_version": {"version": "2026.10.26"}},
                    "probe": PROBE_AV, "frames": 7, "segments": SEGMENTS}
            base.update(cfg)
            (d / "cfg.json").write_text(json.dumps(base))

        def calls(self, binary=None):
            p = d / "calls.jsonl"
            rows = [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []
            return [r for r in rows if binary is None or r["bin"] == binary]

        def settings(self, **kw):
            s = C.Settings(ytdlp_bin=str(d / "yt-dlp"), ffmpeg_bin=str(d / "ffmpeg"), ffprobe_bin=str(d / "ffprobe"),
                           whisper_bin=str(d / "whisper-cli"), whisper_model=str(model))
            for k, v in kw.items():
                setattr(s, k, v)
            return s

    s = Stubs()
    s.configure()
    return s


def site_routes(media=MEDIA, robots=None):
    routes = {"/watch": (200, {"Content-Type": "text/html"}, b"<html><body><video src='/media.mp4'></video></body></html>"),
              "/media.mp4": (200, {"Content-Type": "video/mp4"}, media)}
    if robots is not None:
        routes["/robots.txt"] = (200, {"Content-Type": "text/plain"}, robots)
    return routes


def video_capture(site, settings, path="/watch", extra_hosts=None):
    hosts = {"fixture.test": [FIXTURE_IP]}
    hosts.update(extra_hosts or {})
    conn = seam_connector({(FIXTURE_IP, 80): (site.host, site.port)})
    return C.capture_sync(f"http://fixture.test{path}", capture="video", settings=settings, resolver=FakeResolver(hosts),
                          connector=conn)


@pytest.mark.integration
def test_video_capture_end_to_end(site_factory, stubs):
    need_namespace()
    site = site_factory(site_routes())
    # the page bound (timeout_s) is not the video's: a video capture has its own FETCHER_VIDEO_TIMEOUT_S
    res = video_capture(site, stubs.settings(timeout_s=0.5))
    m = res.manifest
    assert m["video"] == {"media_sha256": hashlib.sha256(MEDIA).hexdigest(), "media_bytes": len(MEDIA), "duration_s": 65,
                          "frame_interval_s": 10, "frames": 7,
                          "transcriber": {"engine": "whisper.cpp", "model": "ggml-tiny-stub".replace("ggml-", ""),
                                          "model_sha256": stubs.model_sha256}}
    names = [f["name"] for f in m["files"]]
    frames = [f"frame-{s:06d}.jpg" for s in range(0, 70, 10)]
    assert names == ["transcript.txt", "info.json"] + frames
    assert set(res.files) == set(names), "the media file itself is not kept"
    for absent in ("rendered.html", "screenshot.png", "capture.wacz", "response.body", "hidden-nodes.json"):
        assert absent not in res.files
    media_types = {f["name"]: f.get("media_type") for f in m["files"]}
    assert media_types["transcript.txt"] == "text/plain; charset=utf-8"
    assert media_types["info.json"] == "application/json" and media_types["frame-000010.jpg"] == "image/jpeg"
    for f in m["files"]:
        assert f["sha256"] == hashlib.sha256(res.files[f["name"]]).hexdigest() and f["size"] == len(res.files[f["name"]])
    assert res.files["transcript.txt"] == (b"[00:00:00] Welcome to the fixture video.\n"
                                           b"[00:00:04] The widget ships with a two-year warranty.\n"
                                           b"[00:01:01] Thank you for watching.\n")
    assert json.loads(res.files["info.json"]) == {"title": "Fixture talk", "uploader": "Fixture Channel",
                                                  "upload_date": "20261201", "duration": 65.2,
                                                  "webpage_url": "http://fixture.test/watch"}
    assert (m["requested_url"], m["final_url"], m["status"], m["robots"]) == ("http://fixture.test/watch",
                                                                               "http://fixture.test/watch", 200, "allowed")
    assert m["resolved_ips"] == [FIXTURE_IP] and m["tls"] is None and m["redirects"] == []
    assert m["fetcher"]["browser"] == "yt-dlp 2026.10.26"
    assert "render" not in m
    # every request went out through the bridge and the proxy: the site saw the page and the media
    hit = [p for p, _ in site.hits]
    assert "/watch" in hit and "/media.mp4" in hit and "/robots.txt" in hit
    yt = stubs.calls("yt-dlp")
    assert len(yt) == 2
    for call in yt:
        proxy = call["args"][call["args"].index("--proxy") + 1]
        assert proxy.startswith("http://127.0.0.1:"), proxy
        assert "FETCHER_SECRET_FILE" not in call["env"]
    ff = stubs.calls("ffmpeg")
    assert {c["input_sha256"] for c in ff} == {hashlib.sha256(MEDIA).hexdigest()}
    assert len(ff) == 2 and len(stubs.calls("whisper-cli")) == 1 and len(stubs.calls("ffprobe")) == 1


@pytest.mark.integration
def test_audio_only_source_has_a_transcript_and_no_frames(site_factory, stubs):
    need_namespace()
    stubs.configure(probe={"format": {"format_name": "ogg", "duration": "12.0"}, "streams": [{"codec_type": "audio"}]})
    site = site_factory(site_routes())
    res = video_capture(site, stubs.settings())
    assert res.manifest["video"]["frames"] == 0
    assert [f["name"] for f in res.manifest["files"]] == ["transcript.txt", "info.json"]
    assert len(stubs.calls("ffmpeg")) == 1, "the wav only, no frame pass"


@pytest.mark.integration
def test_duration_over_the_cap_is_refused_before_download(site_factory, stubs):
    need_namespace()
    stubs.configure(info=dict(json.loads((stubs.dir / "cfg.json").read_text())["info"], duration=1000))
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert e.value.code == "too-large" and "duration" in e.value.detail
    assert "/media.mp4" not in [p for p, _ in site.hits]
    assert stubs.calls("ffmpeg") == [] and len(stubs.calls("yt-dlp")) == 1


@pytest.mark.integration
def test_unknown_duration_is_cut_at_the_cap(site_factory, stubs):
    need_namespace()
    info = dict(json.loads((stubs.dir / "cfg.json").read_text())["info"])
    del info["duration"]
    stubs.configure(info=info, probe={"format": {"format_name": "webm", "duration": "1200.0"},
                                      "streams": [{"codec_type": "video"}, {"codec_type": "audio"}]}, frames=4)
    site = site_factory(site_routes())
    res = video_capture(site, stubs.settings(video_max_duration_s=30))
    assert res.manifest["video"]["duration_s"] == 30
    for call in stubs.calls("ffmpeg"):
        assert call["args"][call["args"].index("-t") + 1] == "30"


@pytest.mark.integration
def test_byte_cap_is_too_large(site_factory, stubs):
    need_namespace()
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings(video_max_bytes=1000))
    assert e.value.code == "too-large"
    assert stubs.calls("ffmpeg") == []


@pytest.mark.integration
def test_media_on_a_private_address_is_blocked(site_factory, stubs):
    need_namespace()
    info = dict(json.loads((stubs.dir / "cfg.json").read_text())["info"], url="http://inside.test/media.mp4")
    stubs.configure(info=info)
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings(), extra_hosts={"inside.test": ["10.0.0.7"]})
    assert e.value.code == "blocked", e.value
    assert stubs.calls("ffmpeg") == []


@pytest.mark.integration
def test_robots_disallowed_means_no_download(site_factory, stubs):
    need_namespace()
    site = site_factory(site_routes(robots=b"User-agent: *\nDisallow: /watch\n"))
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert e.value.code == "robots-disallowed"
    assert stubs.calls() == []


@pytest.mark.integration
def test_extractor_failure_is_unreachable(site_factory, stubs):
    need_namespace()
    stubs.configure(info_error="Unsupported URL: http://fixture.test/watch")
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert e.value.code == "unreachable" and "Unsupported URL" in e.value.detail
    assert e.value.manifest is not None and e.value.manifest["robots"] == "allowed"


@pytest.mark.integration
def test_video_time_bound_is_its_own(site_factory, stubs):
    need_namespace()
    stubs.configure(sleep=20)
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings(video_timeout_s=3))
    assert e.value.code == "timeout"


@pytest.mark.integration
def test_missing_model_is_refused_before_any_request(site_factory, stubs):
    need_namespace()
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings(whisper_model=os.path.join(str(stubs.dir), "nope.bin")))
    assert e.value.code == "internal"
    assert site.hits == [] and stubs.calls() == []


# the API -----------------------------------------------------------------------------------------------------------------

def _server(calls):
    import threading
    from claim_fetcher import server as S

    def capture_fn(url, viewport, kind="page", handle=None):
        calls.append((url, kind, handle))
        files = {"transcript.txt": b"[00:00:00] Hello.\n", "frame-000000.jpg": b"\xff\xd8jpg"}
        manifest = {"requested_url": url, "final_url": url, "redirects": [], "fetched_at": "2026-12-04T00:00:00Z",
                    "fetch_ms": 10, "status": 200, "resolved_ips": [], "tls": None, "robots": "allowed",
                    "fetcher": {"id": "onedroid-fetcher", "version": "1.0.0", "browser": "yt-dlp 1", "viewport": []},
                    "files": C.file_entries(files)}
        return manifest, files

    srv = S.make_server("127.0.0.1", 0, b"s3cret", capture_fn, selftest={"passed": True})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _post(srv, body):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
    conn.request("POST", "/v1/capture", body=json.dumps(body).encode(),
                 headers={"Content-Type": "application/json", "X-Fetcher-Secret": "s3cret"})
    resp = conn.getresponse()
    return resp.status, resp.read()


def test_api_takes_capture_video():
    calls = []
    srv = _server(calls)
    try:
        status, _ = _post(srv, {"url": "https://v.test/talk.webm", "capture": "video"})
        assert status == 200
        assert calls == [("https://v.test/talk.webm", "video", None)]
        for body in ({"url": "https://v.test/x.webm", "capture": "video", "handle": "a.test"},
                     {"url": "https://v.test/x.webm", "capture": "movie"}):
            status, out = _post(srv, body)
            assert status == 400 and json.loads(out)["error"] == "bad-request", body
        status, out = _post(srv, {"url": "https://youtu.be/abc", "capture": "video"})
        assert status == 400 and V.YOUTUBE_NOTE in json.loads(out)["detail"]
        assert len(calls) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_video_file_entries_put_the_transcript_first():
    files = {"frame-000010.jpg": b"b", "frame-000000.jpg": b"a", "info.json": b"{}", "transcript.txt": b"t"}
    names = [e["name"] for e in V.file_entries(files)]
    assert names == ["transcript.txt", "info.json", "frame-000000.jpg", "frame-000010.jpg"]


# trilix's review of #35 ----------------------------------------------------------------------------------------------------

def _info(stubs, **kw):
    return dict(json.loads((stubs.dir / "cfg.json").read_text())["info"], **kw)


@pytest.mark.integration
@pytest.mark.parametrize("extractor", [{"extractor_key": "Youtube", "extractor": "youtube"},
                                       {"extractor_key": "YoutubeTab"}, {"extractor": "youtube:tab"}])
def test_a_url_that_resolves_to_youtube_is_refused_before_any_media(site_factory, stubs, extractor):
    """A page that embeds a YouTube player, or a short link that redirects to YouTube, reaches yt-dlp's YouTube extractor
    through the generic one: the typed host is not YouTube, so only what yt-dlp resolved can tell. It is refused after the
    metadata call with the same note as a typed YouTube URL, and nothing is downloaded."""
    need_namespace()
    stubs.configure(info=_info(stubs, **extractor))
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert e.value.code == "bad-request", e.value.code
    assert e.value.detail.startswith(V.YOUTUBE_NOTE), e.value.detail
    assert "/media.mp4" not in [p for p, _ in site.hits] and len(stubs.calls("yt-dlp")) == 1


def test_youtube_extractor_names():
    for info in ({"extractor_key": "Youtube"}, {"extractor_key": "YoutubeTab"}, {"extractor": "youtube:tab"},
                 {"extractor": "YouTube"}, {"extractor_key": "YoutubeClip", "extractor": "generic"}):
        assert V.resolved_to_youtube(info), info
    for info in ({}, {"extractor_key": "Generic", "extractor": "generic"}, {"extractor_key": "WikimediaCommons"},
                 {"extractor_key": 7}, {"extractor": None}):
        assert not V.resolved_to_youtube(info), info


def test_worker_refuses_when_lo_is_not_the_only_interface(monkeypatch, tmp_path):
    import asyncio
    from claim_fetcher import sandbox
    monkeypatch.setattr(sandbox, "hide_paths", lambda paths: [])
    monkeypatch.setattr(sandbox, "lo_up", lambda: None)
    monkeypatch.setattr(sandbox, "read_interfaces", lambda: ["eth0", "lo"])

    async def no_bridge(_sock):
        pytest.fail("no bridge, no binary may start when another interface exists")
    monkeypatch.setattr(sandbox, "start_bridge", no_bridge)
    req = {"budget_ms": 5000, "hide_paths": [], "require_hidden": False, "work_dir": str(tmp_path), "out_dir": str(tmp_path),
           "max_duration_s": 900, "frame_interval_s": 10, "proxy_socket": str(tmp_path / "s"), "url": "http://x.test/v"}
    res = asyncio.run(V.worker(req))
    assert res["ok"] is False and res["code"] == "isolation" and "eth0" in res["detail"]


@pytest.mark.integration
def test_a_playlist_is_refused_before_any_media(site_factory, stubs):
    need_namespace()
    stubs.configure(info=_info(stubs, _type="playlist"))
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert "playlist" in e.value.detail
    assert "/media.mp4" not in [p for p, _ in site.hits] and len(stubs.calls("yt-dlp")) == 1


@pytest.mark.integration
def test_a_live_stream_is_refused_before_any_media(site_factory, stubs):
    need_namespace()
    stubs.configure(info=_info(stubs, is_live=True))
    site = site_factory(site_routes())
    with pytest.raises(C.CaptureError) as e:
        video_capture(site, stubs.settings())
    assert "live" in e.value.detail
    assert "/media.mp4" not in [p for p, _ in site.hits] and len(stubs.calls("yt-dlp")) == 1


@pytest.mark.integration
def test_frames_past_the_duration_cap_are_dropped(site_factory, stubs):
    need_namespace()
    info = _info(stubs)
    del info["duration"]
    stubs.configure(info=info, probe={"format": {"format_name": "webm", "duration": "1200.0"},
                                      "streams": [{"codec_type": "video"}, {"codec_type": "audio"}]}, frames=6)
    site = site_factory(site_routes())
    res = video_capture(site, stubs.settings(video_max_duration_s=30))
    names = [f["name"] for f in res.manifest["files"] if f["name"].startswith("frame-")]
    assert names == ["frame-000000.jpg", "frame-000010.jpg", "frame-000020.jpg", "frame-000030.jpg"]
    assert res.manifest["video"]["frames"] == 4


# no request at all to YouTube's hosts (trilix's review of #35, after a real yt-dlp run sent 2 metadata requests) -----------

def test_video_egress_denies_youtube_hosts():
    assert V.YOUTUBE_EGRESS_ROOTS == ("youtube.com", "youtube-nocookie.com", "youtu.be", "youtubekids.com",
                                  "youtube.googleapis.com", "googlevideo.com", "ytimg.com")


@pytest.mark.integration
@pytest.mark.parametrize("media_host", ["rr3---sn-a.googlevideo.com", "www.youtube-nocookie.com", "i.ytimg.com"])
def test_a_request_to_a_youtube_host_is_never_sent(site_factory, stubs, media_host):
    """The page is not YouTube and yt-dlp's extractor is generic, but the media it reaches for is on a YouTube host: the
    capture's egress proxy refuses that name before any lookup, and the capture is refused with the YouTube note, so
    YouTube sees no request from the witness at all."""
    need_namespace()
    stubs.configure(info=_info(stubs, url=f"http://{media_host}/videoplayback"))
    site = site_factory(dict(site_routes(), **{"/videoplayback": (200, {"Content-Type": "video/mp4"}, MEDIA)}))
    resolver = FakeResolver({"fixture.test": [FIXTURE_IP], media_host: [FIXTURE_IP]})
    conn = seam_connector({(FIXTURE_IP, 80): (site.host, site.port)})
    with pytest.raises(C.CaptureError) as e:
        C.capture_sync("http://fixture.test/watch", capture="video", settings=stubs.settings(), resolver=resolver,
                       connector=conn)
    assert e.value.code == "bad-request", (e.value.code, e.value.detail)
    assert e.value.detail.startswith(V.YOUTUBE_NOTE), e.value.detail
    assert media_host not in resolver.calls
    assert "/videoplayback" not in [p for p, _ in site.hits]
    assert stubs.calls("ffmpeg") == [] and stubs.calls("whisper-cli") == []
