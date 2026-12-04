"""`capture: video` (brief witness-render-video-2026-12-04, part 4): one public video, watched in the sandbox.

capture_video(url) runs in the service: the URL and its host are checked as for a page (a YouTube URL is refused first: it
needs a witness-owned Apify key, which is a spend item that is not built), the whisper model is located and hashed, a fresh
EgressProxy is started for this capture alone (its byte budget is FETCHER_VIDEO_MAX_BYTES), robots.txt is read through it, and
the worker runs in the same user + net + mount namespace as a page capture (nsrun), bounded by FETCHER_VIDEO_TIMEOUT_S (240 s),
not the page's 15 s.

worker(req) runs INSIDE the namespace (`python -m claim_fetcher.sandbox video`). No browser: it covers the hidden paths, brings
up `lo`, opens the loopback bridge to the proxy, and runs the binaries social-transcribe runs (trilix-social-mcp at 746e02d,
internal/connectors/transcribe), with the same flags:
1. yt-dlp --dump-single-json --skip-download through --proxy (the bridge, the only route out of the namespace): one item only
   (a playlist, a live stream, or a known duration over FETCHER_VIDEO_MAX_DURATION_S is refused before any media is fetched);
2. yt-dlp --load-info-json (the very item that was checked) -f FORMAT --max-filesize -o media.%(ext)s;
3. ffprobe -protocol_whitelist file on that one file: a plain audio/video container with a stream;
4. ffmpeg -> 16 kHz mono wav (cut at the duration cap) -> whisper-cli -oj -> transcript.txt, `[hh:mm:ss] text` per segment;
5. ffmpeg fps=1/N -> frame-<second, 6 digits>.jpg (none when the source has no video);
6. the media's sha256 and size; then the media and the wav are deleted (never sent, never kept).
"""
import asyncio
import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import urllib.parse

from . import FETCHER_ID, VERSION, addr, dnsclient, nsrun, robots

YOUTUBE_NOTE = "youtube-needs-witness-apify-key"
# a host is YouTube when it is one of these or ends with "." + one of them (www., m., music., gaming., youtube-nocookie.com)
YOUTUBE_ROOTS = ("youtube.com", "youtube-nocookie.com", "youtu.be", "youtubekids.com",
                 "youtube.googleapis.com")  # the last two: yt-dlp's YouTube extractor takes them too (trilix, #38)
# the video capture's egress proxy refuses these names (and their subdomains) before any lookup: a page that embeds a YouTube
# player, or a short link to it, reaches YouTube through yt-dlp's generic extractor, and its metadata step would otherwise
# send requests to YouTube before the resolved-extractor refusal (trilix, real yt-dlp run, review of #35)
YOUTUBE_EGRESS_ROOTS = YOUTUBE_ROOTS + ("googlevideo.com", "ytimg.com")
# the lowest format with both audio and video at <= 480p; else the lowest with both; else audio only (no frames)
FORMAT = "w[vcodec!=?none][acodec!=?none][height<=?480]/w[vcodec!=?none][acodec!=?none]/wa/w"
ALLOWED_CONTAINERS = frozenset({
    "mov", "mp4", "m4a", "3gp", "3g2", "mj2", "matroska", "webm", "mp3", "ogg", "wav", "flac", "aac", "mpegts", "mpeg",
    "avi", "asf", "aiff", "ac3", "eac3", "flv", "amr", "caf", "w64", "wv", "ape", "dts", "tta", "tak", "opus"})
INFO_FIELDS = ("title", "uploader", "upload_date", "duration", "webpage_url")
MEDIA_TYPES = {"transcript.txt": "text/plain; charset=utf-8", "info.json": "application/json"}
FRAME_RE = re.compile(r"^frame-\d{6}\.jpg$")
MAX_FRAME_INTERVAL_S = 30
ROBOTS_TIMEOUT_S = 15.0  # robots.txt of a video URL, inside the video's own time bound
ISOLATION = "userns+netns(lo only)+mountns, unix-socket egress proxy"
SPACES = re.compile(r"\s+")


def is_youtube(url):
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except (ValueError, AttributeError):
        return False
    return any(host == r or host.endswith("." + r) for r in YOUTUBE_ROOTS)


def resolved_to_youtube(info):
    """True when yt-dlp's metadata says its YouTube extractor took the URL (extractor_key or extractor starting with
    "youtube", any case): a page that embeds a YouTube player, or a short link that redirects to YouTube, gets there through
    the generic extractor, so the typed host alone cannot tell."""
    return any(isinstance(info.get(k), str) and info[k].lower().startswith("youtube") for k in ("extractor_key", "extractor"))


# command lines (pinned by the tests) ----------------------------------------------------------------------------------

def ytdlp_common_args(proxy):
    """social-transcribe's YtDlp.CommonArgs: no config, plugins, cache or --exec; one item; the proxy is the only route."""
    return ["--ignore-config", "--no-plugin-dirs", "--no-cache-dir", "--no-exec", "--no-playlist", "--playlist-items", "1:1",
            "--flat-playlist", "--proxy", proxy, "--socket-timeout", "30", "--retries", "3", "--fragment-retries", "3",
            "--no-mtime", "--color", "no_color"]


def ytdlp_info_args(proxy, url):
    return ytdlp_common_args(proxy) + ["--dump-single-json", "--skip-download", "--no-warnings", "--", url]


def ytdlp_download_args(proxy, info_path, out_dir, max_bytes, max_duration_s):
    return ytdlp_common_args(proxy) + [
        "--load-info-json", info_path, "-f", FORMAT, "--max-filesize", str(int(max_bytes)),
        "--match-filters", f"!is_live & duration <=? {int(max_duration_s)}", "--no-part", "--newline",
        "-o", os.path.join(out_dir, "media.%(ext)s")]


def probe_args(path):
    return ["-v", "error", "-protocol_whitelist", "file", "-show_entries", "format=format_name,duration:stream=codec_type",
            "-of", "json", path]


def wav_args(src, dst, max_s):
    return ["-nostdin", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "file", "-i", src,
            "-vn", "-sn", "-dn", "-map", "0:a:0", "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le", "-t", str(int(max_s)),
            "-y", dst]


def frame_args(src, pattern, interval_s, max_s):
    return ["-nostdin", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "file", "-i", src,
            "-an", "-sn", "-dn", "-vf", f"fps=1/{int(interval_s)},scale=-2:'min(480,ih)'", "-q:v", "3",
            "-t", str(int(max_s)), "-start_number", "0", "-y", pattern]


def whisper_args(model, wav, prefix, threads):
    return ["-m", model, "-f", wav, "-t", str(int(threads) if threads and int(threads) > 0 else 4), "-l", "auto",
            "-oj", "-of", prefix, "-pp"]


# parsing ----------------------------------------------------------------------------------------------------------------

def check_probe(raw):
    """{duration (float or None), video, audio} from ffprobe's JSON. ValueError unless every format name is a plain audio or
    video container and there is an audio or video stream (a text file posing as a playlist never gets this far)."""
    try:
        p = json.loads(raw)
    except (TypeError, ValueError):
        raise ValueError("ffprobe output is not JSON") from None
    fmt = (p.get("format") or {}) if isinstance(p, dict) else {}
    name = fmt.get("format_name") or ""
    if not name:
        raise ValueError("not a supported audio or video container")
    for n in name.split(","):
        if n.strip() not in ALLOWED_CONTAINERS:
            raise ValueError(f"not a supported audio or video container ({name})"[:200])
    kinds = {s.get("codec_type") for s in p.get("streams") or [] if isinstance(s, dict)}
    if not kinds & {"audio", "video"}:
        raise ValueError("no audio or video stream")
    try:
        duration = float(fmt["duration"]) if fmt.get("duration") not in (None, "", "N/A") else None
    except (TypeError, ValueError):
        duration = None
    return {"duration": duration, "video": "video" in kinds, "audio": "audio" in kinds}


def _non_speech(t):
    return len(t) >= 3 and ((t[0], t[-1]) in (("[", "]"), ("(", ")"), ("*", "*")))


def parse_whisper_json(raw):
    """[(start_s, end_s, text)] from whisper-cli -oj (offsets in ms). Whitespace collapsed; a segment that is only a sound tag
    ([MUSIC], (applause)) or empty is dropped. No speech is an empty list, not an error."""
    doc = json.loads(raw)
    out = []
    for s in doc.get("transcription") or []:
        text = SPACES.sub(" ", str(s.get("text") or "")).strip()
        if not text or _non_speech(text):
            continue
        off = s.get("offsets") or {}
        out.append((int(off.get("from") or 0) / 1000, int(off.get("to") or 0) / 1000, text))
    return out


def hms(seconds):
    s = int(seconds)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def transcript_text(segments):
    return "".join(f"[{hms(start)}] {text}\n" for start, _end, text in segments).encode("utf-8")


def frame_name(seconds):
    return f"frame-{int(seconds):06d}.jpg"


def trim_info(info):
    return {k: info[k] for k in INFO_FIELDS
            if isinstance(info, dict) and isinstance(info.get(k), (str, int, float)) and not isinstance(info.get(k), bool)}


def model_name(path):
    b = os.path.basename(path)
    b = b[:-4] if b.endswith(".bin") else b
    return b[5:] if b.startswith("ggml-") else b


def file_entries(files):
    """transcript.txt, info.json, then the frames in time order; each {name, sha256, size, media_type}."""
    order = [n for n in ("transcript.txt", "info.json") if n in files] + sorted(n for n in files if FRAME_RE.match(n))
    order += sorted(n for n in files if n not in order)
    return [{"name": n, "sha256": hashlib.sha256(files[n]).hexdigest(), "size": len(files[n]),
             "media_type": MEDIA_TYPES.get(n, "image/jpeg" if FRAME_RE.match(n) else "application/octet-stream")}
            for n in order]


_MODEL_SHA = {}


def model_sha256(path):
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_size, st.st_mtime_ns)
    if key not in _MODEL_SHA:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        _MODEL_SHA[key] = h.hexdigest()
    return _MODEL_SHA[key]


def build_manifest(requested_url, fetched_at, fetch_ms, resolved_ips, robots_decision, ytdlp_version, files, video,
                   image=None):
    """A video capture's manifest: the page manifest's fields (redirects empty, tls null, status 200: the media was fetched),
    fetcher.browser naming the downloader, viewport empty, and `video`. `image`: the running image's digest
    (Settings.image_digest), fetcher.image; None leaves the key out."""
    out = {"requested_url": requested_url, "final_url": requested_url, "redirects": [], "fetched_at": fetched_at,
           "fetch_ms": int(fetch_ms), "status": 200, "resolved_ips": list(resolved_ips), "tls": None,
           "robots": robots_decision,
           "fetcher": {"id": FETCHER_ID, "version": VERSION,
                       "browser": f"yt-dlp {ytdlp_version}" if ytdlp_version else "yt-dlp", "viewport": [],
                       "user_agent": None, "isolation": ISOLATION},
           "files": file_entries(files), "video": video}
    if image is not None:
        out["fetcher"]["image"] = image
    return out


# the service side ---------------------------------------------------------------------------------------------------------

def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


async def capture_video(url, settings=None, resolver=None, connector=None):
    from .capture import CaptureError, Result, Settings, _chain_ips, partial_manifest
    from .proxy import EgressProxy
    settings = settings or Settings()
    if is_youtube(url):
        raise CaptureError("bad-request", f"{YOUTUBE_NOTE}: YouTube is not downloaded without a witness-owned Apify key")
    t0 = time.monotonic()
    deadline = t0 + settings.video_timeout_s
    fetched_at = _now_iso()
    loop = asyncio.get_running_loop()
    resolver = resolver or dnsclient.PublicResolver(settings.resolvers, extra=settings.blocked_cidrs)
    try:
        _, host, _port, ips = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: addr.check_target(url, resolver=resolver, extra=settings.blocked_cidrs)), 5)
    except addr.Refused as e:
        raise CaptureError(e.code, e.detail) from None
    except asyncio.TimeoutError:
        raise CaptureError("unreachable", "resolve-timeout") from None
    model = settings.whisper_model
    if not model or not os.path.isfile(model):
        raise CaptureError("internal", f"whisper model not found: {os.path.basename(model or '')}")
    model_sha = await loop.run_in_executor(None, model_sha256, model)
    tmp = tempfile.mkdtemp(prefix="claim-video-", dir=settings.work_dir)
    os.chmod(tmp, 0o700)
    out_dir, work_dir = os.path.join(tmp, "out"), os.path.join(tmp, "work")
    os.mkdir(out_dir, 0o700)
    os.mkdir(work_dir, 0o700)
    proxy = EgressProxy(os.path.join(tmp, "egress.sock"), resolver=resolver, connector=connector,
                        extra_cidrs=settings.blocked_cidrs, max_response_bytes=settings.video_max_bytes,
                        max_total_bytes=settings.video_max_bytes, connect_timeout=settings.connect_timeout_s,
                        deny_hosts=YOUTUBE_EGRESS_ROOTS)
    state = {"robots": None, "robots_txt": None}
    await proxy.start()
    try:
        try:
            got = await asyncio.wait_for(robots.fetch_info(proxy.socket_path, url,
                                                           settings.user_agent or robots.user_agent_for()),
                                         max(0.1, min(ROBOTS_TIMEOUT_S, deadline - time.monotonic())))
        except asyncio.TimeoutError:
            raise CaptureError("timeout", "robots.txt", proxy.log) from None
        status, body = got["status"], got["body"]
        if status is not None:
            state["robots_txt"] = {"url": got["url"], "status": status, "sha256": hashlib.sha256(body or b"").hexdigest()}
        decision = robots.decide(status, body, robots.target_of(url))
        state["robots"] = decision
        if decision == "disallowed":
            raise CaptureError("robots-disallowed", robots.target_of(url), proxy.log)
        if decision == "unavailable" and settings.robots_unavailable == "deny":
            raise CaptureError("robots-disallowed", "robots.txt unavailable", proxy.log)
        remaining = deadline - time.monotonic()
        if remaining < 2:
            raise CaptureError("timeout", "no time left after robots.txt", proxy.log)
        payload = {"url": url, "proxy_socket": proxy.socket_path, "out_dir": out_dir, "work_dir": work_dir,
                   "budget_ms": int((remaining - 0.5) * 1000), "max_bytes": settings.video_max_bytes,
                   "max_duration_s": settings.video_max_duration_s, "frame_interval_s": settings.frame_interval_s,
                   "ytdlp_bin": settings.ytdlp_bin, "ffmpeg_bin": settings.ffmpeg_bin, "ffprobe_bin": settings.ffprobe_bin,
                   "whisper_bin": settings.whisper_bin, "whisper_model": model, "whisper_threads": settings.whisper_threads,
                   "hide_paths": list(settings.hide_paths), "require_hidden": settings.require_hidden,
                   "pass_env": {k: os.environ[k] for k in ("SSL_CERT_FILE", "SSL_CERT_DIR") if os.environ.get(k)}}
        try:
            res = await nsrun.run_worker(["video"], payload, remaining, python=settings.python)
        except asyncio.TimeoutError:
            raise CaptureError("timeout", f"{settings.video_timeout_s:g} s (video)", proxy.log) from None
        except nsrun.WorkerError as e:
            raise CaptureError("internal", str(e), proxy.log) from None
        if not res.get("ok"):
            code, detail = res.get("code"), str(res.get("detail") or "")[:300]
            denied = [e for e in proxy.log if e.get("result") == "denied-host"]
            if denied:  # yt-dlp reached for a YouTube host; the proxy refused it before any lookup
                raise CaptureError("bad-request", f"{YOUTUBE_NOTE}: this video is served from YouTube "
                                   f"({denied[0].get('host')}), which is not reached without a witness-owned Apify key",
                                   proxy.log)
            if code == "too-large" or proxy.too_large:
                raise CaptureError("too-large", detail or "the video byte budget", proxy.log)
            for entry in proxy.log:
                if entry.get("result") in ("blocked", "port", "scheme"):
                    raise CaptureError(entry["result"], f"{entry['result']} {entry.get('host')}: {entry.get('detail', '')}"
                                       .strip(), proxy.log)
            if code == "timeout" or any(e.get("result") == "timeout" for e in proxy.log):
                raise CaptureError("timeout", detail, proxy.log)
            if code in ("isolation", "internal"):
                raise CaptureError("internal", detail, proxy.log)
            if code == "bad-request" and detail.startswith(YOUTUBE_NOTE):
                raise CaptureError("bad-request", detail, proxy.log)
            raise CaptureError("unreachable", detail, proxy.log)
        files = {}
        for name in sorted(os.listdir(out_dir)):
            if name in ("transcript.txt", "info.json") or FRAME_RE.match(name):
                with open(os.path.join(out_dir, name), "rb") as f:
                    files[name] = f.read()
        video = {"media_sha256": res["media_sha256"], "media_bytes": int(res["media_bytes"]),
                 "duration_s": int(res["duration_s"]), "frame_interval_s": int(settings.frame_interval_s),
                 "frames": sum(1 for n in files if FRAME_RE.match(n)),
                 "transcriber": {"engine": "whisper.cpp", "model": model_name(model), "model_sha256": model_sha}}
        manifest = build_manifest(url, fetched_at, (time.monotonic() - t0) * 1000, proxy.resolved.get(host) or ips,
                                  decision, res.get("ytdlp_version"), files, video, image=settings.image_digest)
        return Result(manifest, files, list(proxy.log))
    except CaptureError as e:
        if e.manifest is None:
            e.manifest = partial_manifest(requested_url=url, redirects=[], fetched_at=fetched_at,
                                          fetch_ms=(time.monotonic() - t0) * 1000,
                                          resolved_ips=_chain_ips(proxy, [url], host, ips), robots=state["robots"],
                                          robots_txt=state["robots_txt"])
        raise
    finally:
        await proxy.close()
        shutil.rmtree(tmp, ignore_errors=True)


# the worker, inside the namespace -----------------------------------------------------------------------------------------

def _fail(code, detail):
    return {"ok": False, "code": code, "detail": str(detail)[:300]}


def _ytdlp_error(stderr):
    text = stderr.decode("utf-8", "replace")
    errors = re.findall(r"(?m)^ERROR:\s*(.+)$", text)
    if errors:
        return errors[-1].strip()[:300]
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return ("yt-dlp failed: " + lines[-1])[:300] if lines else "yt-dlp failed"


async def _run(argv, deadline, env, cwd):
    """(returncode, stdout, stderr), or None when the deadline came first (the process is killed)."""
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, env=env, cwd=cwd)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), left)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), 5)
        return None
    return proc.returncode, out, err


def _sha256_file(path):
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


async def worker(req):
    from . import sandbox
    t0 = time.monotonic()
    deadline = t0 + req["budget_ms"] / 1000.0
    masked = sandbox.hide_paths(req.get("hide_paths"))
    bad = [h for h in masked if not sandbox.hide_ok(h, bool(req.get("require_hidden")))]
    if bad:
        return _fail("isolation", f"paths not hidden {bad}")
    sandbox.lo_up()
    ifs = sandbox.read_interfaces()
    if ifs != ["lo"]:
        return _fail("isolation", f"interfaces {ifs}")
    work, out = req["work_dir"], req["out_dir"]
    home = os.path.join(work, "home")
    os.makedirs(home, mode=0o700, exist_ok=True)
    path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    # no proxy variables: --proxy (the bridge) is the only route, and it is ours
    yt_env = {"HOME": home, "XDG_CACHE_HOME": os.path.join(home, ".cache"), "XDG_CONFIG_HOME": os.path.join(home, ".config"),
              "PATH": path, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    yt_env.update({k: v for k, v in (req.get("pass_env") or {}).items() if k in ("SSL_CERT_FILE", "SSL_CERT_DIR")})
    tool_env = {"PATH": path, "LANG": "C.UTF-8"}
    max_dur, interval = int(req["max_duration_s"]), int(req["frame_interval_s"])
    server, port = await sandbox.start_bridge(req["proxy_socket"])
    proxy = f"http://127.0.0.1:{port}"
    media = None
    try:
        got = await _run([req["ytdlp_bin"]] + ytdlp_info_args(proxy, req["url"]), deadline, yt_env, work)
        if got is None:
            return _fail("timeout", "yt-dlp metadata")
        rc, so, se = got
        if rc != 0:
            return _fail("unreachable", _ytdlp_error(se))
        try:
            info = json.loads(so)
            if not isinstance(info, dict):
                raise ValueError
        except ValueError:
            return _fail("unreachable", "yt-dlp metadata is not JSON")
        if resolved_to_youtube(info):  # trilix's review of #35: an embed or a redirect to YouTube, refused before any download
            return _fail("bad-request", f"{YOUTUBE_NOTE}: yt-dlp resolved this URL to YouTube "
                                        f"(extractor {info.get('extractor_key') or info.get('extractor')})")
        if info.get("_type") in ("playlist", "multi_video"):
            return _fail("unreachable", "playlist: one video only")
        if info.get("is_live") or info.get("live_status") in ("is_live", "is_upcoming"):
            return _fail("unreachable", "live-stream")
        known = info.get("duration") if isinstance(info.get("duration"), (int, float)) and not isinstance(
            info.get("duration"), bool) else None
        if known is not None and known > max_dur:
            return _fail("too-large", f"duration {known:g} s over the {max_dur} s cap")
        version = (info.get("_version") or {}).get("version") if isinstance(info.get("_version"), dict) else None
        info_path = os.path.join(work, "item.info.json")
        with open(info_path, "w") as f:
            json.dump(info, f)
        got = await _run([req["ytdlp_bin"]] + ytdlp_download_args(proxy, info_path, work, req["max_bytes"], max_dur),
                         deadline, yt_env, work)
        if got is None:
            return _fail("timeout", "yt-dlp download")
        rc, so, se = got
        found = sorted(n for n in os.listdir(work) if n.startswith("media.")
                       and not n.endswith((".part", ".ytdl", ".temp", ".json")))
        if not found:
            said = (so + se).decode("utf-8", "replace")
            if "max-filesize" in said:
                return _fail("too-large", f"the media is over {req['max_bytes']} bytes")
            if "does not pass filter" in said:
                return _fail("too-large", f"duration over the {max_dur} s cap, or a live stream")
            if rc != 0:
                return _fail("unreachable", _ytdlp_error(se))
            return _fail("unreachable", "yt-dlp downloaded nothing")
        media = os.path.join(work, found[0])
        media_sha, media_bytes = _sha256_file(media)
        if media_bytes > int(req["max_bytes"]):
            return _fail("too-large", f"the media is over {req['max_bytes']} bytes")
        got = await _run([req["ffprobe_bin"]] + probe_args(media), deadline, tool_env, work)
        if got is None:
            return _fail("timeout", "ffprobe")
        rc, so, se = got
        if rc != 0:
            return _fail("unreachable", "the downloaded file could not be read as media: "
                         + se.decode("utf-8", "replace").strip()[:200])
        try:
            probe = check_probe(so)
        except ValueError as e:
            return _fail("unreachable", f"no-media: {e}")
        length = probe["duration"] if probe["duration"] is not None else known
        segments, wav = [], os.path.join(work, "audio.wav")
        if probe["audio"]:
            got = await _run([req["ffmpeg_bin"]] + wav_args(media, wav, max_dur), deadline, tool_env, work)
            if got is None:
                return _fail("timeout", "audio conversion")
            if got[0] != 0 or not os.path.isfile(wav):
                return _fail("internal", "audio conversion failed: " + got[2].decode("utf-8", "replace").strip()[:200])
            if length is None:
                length = max(0, os.path.getsize(wav) - 44) / 32000.0
            prefix = os.path.join(work, "audio.whisper")
            got = await _run([req["whisper_bin"]] + whisper_args(req["whisper_model"], wav, prefix,
                                                                 req.get("whisper_threads")), deadline, tool_env, work)
            if got is None:
                return _fail("timeout", "transcription")
            if got[0] != 0:
                tail = (got[1] + got[2]).decode("utf-8", "replace").strip().splitlines()[-3:]
                return _fail("internal", "whisper failed: " + " | ".join(tail))
            try:
                with open(prefix + ".json", "rb") as f:
                    segments = parse_whisper_json(f.read())
            except (OSError, ValueError) as e:
                return _fail("internal", f"whisper wrote no readable output: {type(e).__name__}")
        with open(os.path.join(out, "transcript.txt"), "wb") as f:
            f.write(transcript_text(segments))
        if probe["video"]:
            fdir = os.path.join(work, "frames")
            os.mkdir(fdir, 0o700)
            got = await _run([req["ffmpeg_bin"]] + frame_args(media, os.path.join(fdir, "%06d.jpg"), interval, max_dur),
                             deadline, tool_env, work)
            if got is None:
                return _fail("timeout", "frames")
            if got[0] != 0:
                return _fail("internal", "frames failed: " + got[2].decode("utf-8", "replace").strip()[:200])
            for name in sorted(os.listdir(fdir)):
                stem = name[:-4] if name.endswith(".jpg") else ""
                if stem.isdigit() and int(stem) * interval <= max_dur:
                    os.replace(os.path.join(fdir, name), os.path.join(out, frame_name(int(stem) * interval)))
        trimmed = trim_info(info)
        if trimmed:
            with open(os.path.join(out, "info.json"), "wb") as f:
                f.write(json.dumps(trimmed, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8"))
        duration_s = int(round(min(length, max_dur))) if length is not None else 0
        return {"ok": True, "media_sha256": media_sha, "media_bytes": media_bytes, "duration_s": duration_s,
                "ytdlp_version": version, "has_video": probe["video"], "has_audio": probe["audio"],
                "segments": len(segments)}
    finally:
        server.close()
        for p in (media, os.path.join(work, "audio.wav")):
            if p:
                with contextlib.suppress(OSError):
                    os.unlink(p)
