"""The witness's client for claim_fetcher (README_FETCHER.md on branch v1/claim-fetcher): POST {FETCHER_URL}/v1/capture with
X-Fetcher-Secret (read from FETCHER_SECRET_FILE), answered by a tar whose first member is manifest.json, or by 4xx JSON
{error, detail, manifest?}. The optional manifest of an error answer is the fetcher's partial manifest (requested_url,
redirects so far, fetched_at, fetch_ms, resolved_ips, robots).

Every failure becomes FetchFailed with one of the SPEC reasons the methods may give (§2.4): blocked, unreachable, timeout,
too-large, robots-disallowed. The fetcher's own failures (busy after retries, unauthorized, internal, no answer, an answer
that does not check out) are `unreachable` with code `fetcher-unavailable`, so a fetch failure is a signed CANNOT_WITNESS,
never a 5xx to the caller.
"""
import hashlib
import http.client
import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

REASONS = {"blocked": "blocked", "scheme": "blocked", "port": "blocked", "bad-request": "blocked",
           "robots-disallowed": "robots-disallowed", "timeout": "timeout", "too-large": "too-large", "unreachable": "unreachable",
           "download-not-text": "unreadable"}  # D143: the fetcher code stays in the failure next to the reason
UNAVAILABLE = "fetcher-unavailable"
MAX_ANSWER = 64 << 20
NXDOMAIN_PREFIX = "host-not-found"
# capture: video (brief witness-render-video-2026-12-04 part 4): the fetcher's own bound is FETCHER_VIDEO_TIMEOUT_S (240 s);
# the witness waits that long plus this much for the answer to arrive
VIDEO_TIMEOUT_S = 240
VIDEO_TIMEOUT_SLACK_S = 30
# YouTube blocks server downloads: it needs a witness-owned Apify key (a spend item, not built). Until then the witness answers a
# YouTube video URL method-not-applicable without calling the fetcher.
YOUTUBE_NOTE = "youtube-needs-witness-apify-key"
# a host is YouTube when it is one of these or ends with "." + one of them (www., m., music., gaming., youtube-nocookie.com)
YOUTUBE_HOSTS = ("youtube.com", "youtube-nocookie.com", "youtu.be", "youtubekids.com",
                 "youtube.googleapis.com")  # the last two: yt-dlp's YouTube extractor takes them too (trilix, #38)


def needs_witness_apify_key(url):
    """True for a YouTube URL: the host is one of YOUTUBE_HOSTS (youtube.com, youtube-nocookie.com, youtu.be,
    youtubekids.com, youtube.googleapis.com), or a subdomain of one of them."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except (ValueError, AttributeError):
        return False
    return any(host == h or host.endswith("." + h) for h in YOUTUBE_HOSTS)


def resolved_to_youtube(failure):
    """True when the fetcher refused a video because yt-dlp resolved the URL to YouTube (an embed, a short link): its
    bad-request detail starts with the YouTube note (trilix's review of #35)."""
    return getattr(failure, "code", None) == "bad-request" and str(getattr(failure, "detail", "")).startswith(YOUTUBE_NOTE)


class Capture:
    __slots__ = ("manifest", "files")

    def __init__(self, manifest, files):
        self.manifest, self.files = manifest, files


class FetchFailed(Exception):
    """reason: the SPEC reason; code: the fetcher's error code (or fetcher-unavailable); detail: the fetcher's text, never
    signed; partial: the partial manifest when the fetcher sent one, else None."""

    def __init__(self, reason, code, detail="", partial=None):
        super().__init__(f"{reason} ({code}): {detail}")
        self.reason, self.code, self.detail = reason, code, str(detail or "")[:300]
        self.partial = partial if isinstance(partial, dict) else None

    @property
    def nxdomain(self):
        return self.code == "unreachable" and self.detail.startswith(NXDOMAIN_PREFIX)


class FetcherClient:
    def __init__(self, url, secret, timeout=45, busy_retries=2, busy_delay_s=1.0, sleep=time.sleep,
                 video_timeout=VIDEO_TIMEOUT_S + VIDEO_TIMEOUT_SLACK_S):
        self.url = url.rstrip("/")
        self.video_timeout = video_timeout  # capture: video, FETCHER_VIDEO_TIMEOUT_S + VIDEO_TIMEOUT_SLACK_S
        self.secret = secret.decode("utf-8") if isinstance(secret, bytes) else str(secret)
        self.timeout, self.busy_retries, self.busy_delay_s, self.sleep = timeout, int(busy_retries), float(busy_delay_s), sleep

    @classmethod
    def from_env(cls, env):
        """None when FETCHER_URL is unset (url evidence is then refused 503); SystemExit when the secret file is missing."""
        url = (env.get("FETCHER_URL") or "").strip()
        if not url:
            return None
        path = (env.get("FETCHER_SECRET_FILE") or "").strip()
        if not path:
            raise SystemExit("FETCHER_URL is set: FETCHER_SECRET_FILE is required too")
        with open(path, "rb") as f:
            secret = f.read().strip()
        if not secret:
            raise SystemExit("FETCHER_SECRET_FILE: the file is empty")
        video_s = float(env.get("FETCHER_VIDEO_TIMEOUT_S") or VIDEO_TIMEOUT_S)
        return cls(url, secret, timeout=int(env.get("FETCHER_CLIENT_TIMEOUT_S") or 45),
                   video_timeout=video_s + VIDEO_TIMEOUT_SLACK_S)

    def _post(self, url, capture, handle=None):
        req = {"url": url, "capture": capture}
        if capture == "post" and handle is not None:  # B5a: the handle the fetcher resolves both ways
            req["handle"] = handle
        body = json.dumps(req).encode("utf-8")
        req = urllib.request.Request(self.url + "/v1/capture", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "X-Fetcher-Secret": self.secret})
        try:
            timeout = self.video_timeout if capture == "video" else self.timeout
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read(MAX_ANSWER + 1)
        except urllib.error.HTTPError as e:
            with e:  # closes the error's open response body (Python 3.14 warns when the collector has to)
                try:
                    data = e.read(1 << 20)
                except (OSError, http.client.HTTPException):
                    data = b""
            return e.code, e.headers.get("Content-Type", "") if e.headers else "", data
        except TimeoutError:
            raise FetchFailed("timeout", "fetcher-timeout", "the fetcher did not answer in time") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise FetchFailed("unreachable", UNAVAILABLE, f"the fetcher does not answer: {type(e).__name__}") from None

    def capture(self, url, capture="page", handle=None):
        """A Capture, or FetchFailed. capture "post" (B5a) may carry the claimed handle; capture "video" waits video_timeout."""
        for attempt in range(self.busy_retries + 1):
            status, ctype, data = self._post(url, capture, handle)
            if status == 503 and attempt < self.busy_retries:
                self.sleep(self.busy_delay_s * (attempt + 1))
                continue
            break
        if status == 200:
            return _read_tar(data)
        try:
            err = json.loads(data.decode("utf-8")) if data else {}
        except (UnicodeDecodeError, ValueError):
            err = {}
        code = err.get("error") if isinstance(err, dict) else None
        detail = err.get("detail", "") if isinstance(err, dict) else ""
        partial = err.get("manifest") if isinstance(err, dict) else None
        if code in REASONS:
            raise FetchFailed(REASONS[code], code, detail, partial)
        raise FetchFailed("unreachable", UNAVAILABLE, f"fetcher answered {status} {code or ''}".strip(), partial)


def _read_tar(data):
    if len(data) > MAX_ANSWER:
        raise FetchFailed("too-large", "too-large", "the capture is larger than the witness accepts")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            members = tf.getmembers()
            if not members or members[0].name != "manifest.json":
                raise ValueError("manifest.json is not the first member")
            blobs = {}
            for m in members:
                if not m.isfile() or "/" in m.name or m.name.startswith(".") or m.name in blobs:
                    raise ValueError(f"unexpected member {m.name!r}")
                blobs[m.name] = tf.extractfile(m).read()
        manifest = json.loads(blobs.pop("manifest.json").decode("utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
            raise ValueError("manifest without files")
        listed = {}
        for e in manifest["files"]:
            name, sha = e.get("name"), e.get("sha256")
            if name not in blobs or hashlib.sha256(blobs[name]).hexdigest() != sha:
                raise ValueError(f"file {name!r} does not match the manifest")
            listed[name] = blobs[name]
        if set(listed) != set(blobs):
            raise ValueError("the tar holds files the manifest does not list")
        for k in ("requested_url", "final_url", "fetched_at", "status"):
            if k not in manifest:
                raise ValueError(f"manifest without {k}")
    except (tarfile.TarError, ValueError, UnicodeDecodeError, AttributeError, TypeError) as e:
        raise FetchFailed("unreachable", UNAVAILABLE, f"the fetcher's answer does not check out: {e}") from None
    return Capture(manifest, listed)
