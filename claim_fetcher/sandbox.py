"""The worker that runs INSIDE the unprivileged user + network namespace (started by nsrun.run_worker):

    unshare --user --net --map-root-user -- python -m claim_fetcher.sandbox {selftest|capture|video}

(video: claim_fetcher/video.py worker, yt-dlp/ffmpeg/whisper-cli through the same bridge, no browser.)

It reads one JSON request on stdin and writes one line "RESULT <json>" on stdout. Inside the namespace the only
interface is `lo`. The worker brings `lo` up (it holds CAP_NET_ADMIN over this namespace only), opens a TCP listener on
127.0.0.1:<random port> that bridges each connection over the Unix socket to the egress proxy outside, and starts
Chromium with that listener as its HTTP proxy. Page script therefore has no route anywhere: WebRTC, QUIC, DNS and
direct sockets all meet a network with no interface but loopback, and loopback holds nothing but the bridge.

selftest: the interface list from /proc/net/dev, direct connect probes to private and public addresses (all must
fail), a CONNECT to a private address through the bridge (the proxy must refuse it), and a page-script fetch() to a
private address in the real browser (must fail). capture: one page, recorded through the Chrome DevTools Protocol.
"""
import asyncio
import base64
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import socket
import struct
import sys
import time
import urllib.parse

from . import FETCHER_ID, VERSION, robots, wacz

BROWSER_ARGS = [
    "--block-new-web-contents",  # no second window (window.open, target=_blank): builder decision 38
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-quic",
    "--dns-prefetch-disable",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    "--disable-features=NetworkPrediction,DnsOverHttps,Translate,OptimizationHints,MediaRouter,AutofillServerCommunication",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--no-pings",
    "--no-first-run",
    "--disable-breakpad",
    "--disable-dev-shm-usage",
    "--metrics-recording-only",
    "--mute-audio",
]
DEFAULT_PROBES = [("10.0.0.1", 80), ("169.254.169.254", 80), ("172.16.0.1", 443), ("192.168.0.1", 80),
                  ("100.64.0.1", 80), ("1.1.1.1", 443), ("8.8.8.8", 53), ("2606:4700:4700::1111", 443)]
MAX_SHOT_HEIGHT = 16384
SHOT_RETRY_RESERVE_S = 1.0  # a viewport retry ends this long before the capture's deadline (the DOM, the bodies)
SHOT_RETRY_MIN_MS = 500  # less time than this left: no retry
SHOT_REASON_CHARS = 200  # a screenshot error in the manifest: its type and first line, at most this long
MAX_RESOURCES = 400
HIDDEN_JS = "\n".join(line for line in (pathlib.Path(__file__).with_name("hidden.js")).read_text().splitlines()
                      if not line.lstrip().startswith("//"))
# D143: Chromium turns some answers into a download instead of a page (text/csv even when served inline, and anything sent
# with Content-Disposition: attachment); page.goto then raises "Download is starting". A text answer is observed as a page
# of its body; anything else is refused as download-not-text.
DOWNLOAD_STARTING = "Download is starting"
TEXT_APPLICATION_TYPES = frozenset({"application/json", "application/xml", "application/csv", "application/javascript",
                                    "application/x-ndjson", "application/yaml", "application/x-yaml"})


def is_text_media(mime):
    """True for a media type whose body is text: text/*, the TEXT_APPLICATION_TYPES and any +json or +xml type."""
    m = (mime or "").split(";", 1)[0].strip().lower()
    return bool(m) and (m.startswith("text/") or m in TEXT_APPLICATION_TYPES or m.endswith("+json")
                        or m.endswith("+xml"))


def _charset(headers):
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            for part in str(v).split(";")[1:]:
                key, _, val = part.strip().partition("=")
                if key.lower() == "charset" and val:
                    return val.strip().strip('"')
    return "utf-8"


def text_body_page(raw, charset="utf-8"):
    """The page a text download is shown as: the body in a <pre>, as Chromium's own plain-text viewer shows text/plain,
    so the visible text is the body."""
    import html
    try:
        text = raw.decode(charset, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return ('<html><head><meta name="color-scheme" content="light dark"></head><body>'
            '<pre style="word-wrap: break-word; white-space: pre-wrap;">' + html.escape(text, quote=False)
            + "</pre></body></html>")


SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 0x1, 0x2, 0x4, 0x8


def emit(obj):
    sys.stdout.write("RESULT " + json.dumps(obj, sort_keys=True) + "\n")
    sys.stdout.flush()


def interfaces(proc_net_dev_text):
    out = []
    for line in proc_net_dev_text.splitlines()[2:]:
        name, sep, _ = line.partition(":")
        if sep and name.strip():
            out.append(name.strip())
    return out


def read_interfaces():
    with open("/proc/net/dev") as f:
        return interfaces(f.read())


def lo_up():
    """Set IFF_UP on lo (a new network namespace starts with lo down)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(s, SIOCGIFFLAGS, req))[1]
        if not flags & IFF_UP:
            fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))


def hide_paths(paths):
    """Cover each existing directory with an empty read-only tmpfs, in this worker's own mount namespace (nsrun
    starts it with --mount, so the service outside sees nothing change). Returns [{path, result}], result one of
    hidden | absent | readable | failed: <reason>."""
    import ctypes
    import ctypes.util
    out = []
    libc = None
    for path in paths or []:
        if not os.path.isdir(path):
            out.append({"path": path, "result": "absent"})
            continue
        try:
            if libc is None:
                libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            rc = libc.mount(b"none", path.encode(), b"tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                            b"size=4k,mode=0500")
            if rc != 0:
                err = ctypes.get_errno()
                out.append({"path": path, "result": f"failed: {errno.errorcode.get(err, err)}"})
                continue
            out.append({"path": path, "result": "hidden" if not os.listdir(path) else "readable"})
        except OSError as e:
            out.append({"path": path, "result": f"failed: {type(e).__name__}"})
    return out


def hide_ok(entry, required):
    """hidden and absent are fine; readable (mounted, yet the contents show) never is; failed only when required."""
    result = entry.get("result") or ""
    if result in ("hidden", "absent"):
        return True
    if result.startswith("failed"):
        return not required
    return False


def probe(host, port, timeout=2.0):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "connected"
    except socket.timeout:
        return "failed: timeout"
    except OSError as e:
        return "failed: " + (errno.errorcode.get(e.errno, str(e.errno)) if e.errno else str(e))
    finally:
        s.close()


def verdict(result):
    """passed only if the namespace shows only lo, at least one probe ran and none connected, and the proxy refused a
    private CONNECT that came through the bridge."""
    reasons = []
    if result.get("interfaces") != ["lo"]:
        reasons.append(f"interfaces {result.get('interfaces')}")
    probes = result.get("probes") or []
    if not probes:
        reasons.append("no probe ran")
    if any(p.get("result") == "connected" for p in probes):
        reasons.append("a probe connected")
    if (result.get("proxy_probe") or {}).get("result") != "refused":
        reasons.append("proxy did not refuse a private CONNECT")
    if (result.get("browser_probe") or {}).get("result") == "reached":
        reasons.append("page script reached a private address")
    for h in result.get("hidden_paths") or []:
        if not hide_ok(h, result.get("hide_required", False)):
            reasons.append(f"path not hidden: {h.get('path')} ({h.get('result')})")
    return dict(result, passed=not reasons, reasons=reasons)


# the bridge -----------------------------------------------------------------------------------------------------------

async def start_bridge(proxy_socket):
    async def pipe(src, dst):
        with contextlib.suppress(Exception):
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        with contextlib.suppress(Exception):
            dst.close()

    async def handle(reader, writer):
        try:
            ur, uw = await asyncio.open_unix_connection(proxy_socket)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, uw), pipe(ur, writer))

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def proxy_probe(port, target="10.0.0.1:443"):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 3)
        w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        await w.drain()
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        w.close()
        status = head.split(b" ", 2)[1].decode()
        return {"target": target, "status": status, "result": "refused" if status in ("403", "502") else "allowed"}
    except Exception as e:  # noqa: BLE001
        return {"target": target, "result": f"error: {type(e).__name__}"}


# the browser ----------------------------------------------------------------------------------------------------------

async def launch(pw, port):
    return await pw.chromium.launch(headless=True, args=BROWSER_ARGS,
                                    proxy={"server": f"http://127.0.0.1:{port}"})


async def selftest(req):
    from playwright.async_api import async_playwright
    out = {"fetcher": {"id": FETCHER_ID, "version": VERSION}}
    out["hidden_paths"] = hide_paths(req.get("hide_paths"))
    out["hide_required"] = bool(req.get("require_hidden"))
    lo_up()
    out["interfaces"] = read_interfaces()
    probes = [tuple(p) for p in DEFAULT_PROBES] + [tuple(p) for p in req.get("probes") or []]
    out["probes"] = [{"target": (f"[{h}]" if ":" in h else h) + f":{p}", "result": probe(h, p)} for h, p in probes]
    server, port = await start_bridge(req["proxy_socket"])
    try:
        out["proxy_probe"] = await proxy_probe(port)
        async with async_playwright() as pw:
            browser = await launch(pw, port)
            try:
                out["browser"] = f"chromium {browser.version}"
                page = await browser.new_page()
                await page.set_content("<!doctype html><title>selftest</title>")
                got = await page.evaluate("""async () => {
                    const c = new AbortController(); setTimeout(() => c.abort(), 4000);
                    try { await fetch("http://10.0.0.1/", {mode: "no-cors", signal: c.signal}); return "reached"; }
                    catch (e) { return "failed"; } }""")
                out["browser_probe"] = {"target": "http://10.0.0.1/", "result": got}
            finally:
                await browser.close()
    finally:
        server.close()
    return verdict(out)


def _pairs(headers):
    """CDP headers ({name: value}, repeated values joined by newlines) as a list of pairs."""
    out = []
    for k, v in (headers or {}).items():
        for part in str(v).split("\n"):
            out.append((k, part))
    return out


def _iso(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


# Render until loaded (brief witness-render-video-2026-12-04, part 1). After `load`, the capture polls every SETTLE_POLL_S
# and ends on the first of:
# - network-idle: no counted request open, none started or ended for NETWORK_IDLE_MS, the visible text unchanged for
#   TEXT_QUIET_MS (a count-up animation after the data arrived is waited out), and at least NETWORK_IDLE_FLOOR_MS since the
#   wait began (or the cap, if lower): a page that writes its numbers from a timer with no request (dev page A, record
#   b9a94193, 2.5 s) is not taken as loaded over its placeholders (trilix's decision, 4 Dec 2026);
# - text-stable: the text unchanged for TEXT_STABLE_MS while every counted request still open has been open at least
#   LONG_REQUEST_MS and none of them can carry the page's data (DATA_TYPES: a slow image or font cannot fill the text; a
#   fetch, XHR, script, document or unclassified request can, however old it is: trilix's review of #31 showed an API
#   answering at 8.5 s taken for a long poll, so a capture that ends with one open says deadline, never that it loaded);
# - deadline: the settle time (Settings.settle_ms, bounded by the capture's own deadline) ran out.
# network-idle proves only that nothing was open for that moment: a fetch or a write a page starts from a timer more than
# NETWORK_IDLE_FLOOR_MS after load, with nothing open before it, is not waited for (README_FETCHER, Render until loaded).
SETTLE_POLL_S = 0.25
NETWORK_IDLE_MS = 500
NETWORK_IDLE_FLOOR_MS = 3000
TEXT_QUIET_MS = 1000
TEXT_STABLE_MS = 3000
LONG_REQUEST_MS = 7000
# (decision 260's busy-stable rule, a third way to end text-stable, is withdrawn by decision 263: it read a data request that
# had just failed at the cap as a loaded page, and the run-3 pages it was written for were held by link prefetches instead)
# resource types that are long-lived or never carry the page's text: not counted as open requests
UNCOUNTED_TYPES = frozenset({"EventSource", "WebSocket", "Ping", "CSPViolationReport", "Media", "Prefetch", "Manifest"})
# D106 run 3 (4 Dec 2026, README_CLAIM decision 263): Chromium reports a <link rel="prefetch" as="script"> as type Script, so
# the type alone does not tell it; it gives every link prefetch the priority VeryLow, which nothing that loads this page's data
# has. A prefetch is for a later navigation: not counted, whatever its type.
UNCOUNTED_PRIORITY = "VeryLow"


def counted(e):
    """Whether a request can hold the settle wait: not a long-lived or never-data type, and not a link prefetch (VeryLow)."""
    return e.get("type") not in UNCOUNTED_TYPES and e.get("priority") != UNCOUNTED_PRIORITY
# counted request types that can carry the page's data: while one is open the capture never ends text-stable
DATA_TYPES = frozenset({"XHR", "Fetch", "Script", "Document", "Other"})
SETTLED_BY = ("network-idle", "text-stable", "deadline")
TEXT_PROBE_JS = """() => { const t = document.body ? document.body.innerText : "";
    let h = 2166136261; for (let i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    return t.length + ":" + h; }"""


def settle_decision(elapsed_ms, cap_ms, open_ms, net_quiet_ms, text_quiet_ms):
    """What ends the wait now: "network-idle", "text-stable", "deadline", or None to keep waiting. open_ms: (ms open, CDP
    resource type) of each counted request still open; net_quiet_ms: since a counted request last started or ended;
    text_quiet_ms: since the visible text last changed."""
    if (not open_ms and net_quiet_ms >= NETWORK_IDLE_MS and text_quiet_ms >= TEXT_QUIET_MS
            and elapsed_ms >= min(NETWORK_IDLE_FLOOR_MS, cap_ms)):
        return "network-idle"
    if (open_ms and not any(t in DATA_TYPES for _, t in open_ms) and min(ms for ms, _ in open_ms) >= LONG_REQUEST_MS
            and text_quiet_ms >= TEXT_STABLE_MS):
        return "text-stable"
    if elapsed_ms >= cap_ms:
        return "deadline"
    return None


async def settle(page, rec, cap_s):
    """Wait until the page has loaded its data (settle_decision), at most cap_s. Returns {settled_by, settle_ms}."""
    t0 = time.monotonic()
    last_text, text_at = None, t0
    while True:
        try:
            probe = await asyncio.wait_for(page.evaluate(TEXT_PROBE_JS), 2)
        except Exception:  # noqa: BLE001 - a navigation in progress or a busy page: counts as a change
            probe = object()
        now = time.monotonic()
        if probe != last_text:
            last_text, text_at = probe, now
        open_ms = rec.open_ms(now)
        net_quiet_s = now - max(rec.net_at or t0, t0)
        by = settle_decision(int((now - t0) * 1000), int(cap_s * 1000), open_ms, int(net_quiet_s * 1000),
                             int((now - text_at) * 1000))
        if by:
            out = {"settled_by": by, "settle_ms": int((now - t0) * 1000)}
            if by == "deadline":  # for the fetcher's log only: build_manifest signs settled_by and settle_ms alone
                host = urllib.parse.urlsplit(rec.chain[-1] if rec.chain else page.url).hostname
                out["deadline_detail"] = {"open": rec.open_detail(now, host), "text_quiet_ms": int((now - text_at) * 1000),
                                          "net_quiet_ms": int(net_quiet_s * 1000)}
            return out
        await asyncio.sleep(max(0.0, min(SETTLE_POLL_S, cap_s - (now - t0))))


class Recorder:
    """Collects the Network domain events of one page."""

    def __init__(self, max_response_bytes):
        self.max = max_response_bytes
        self.net_at = None  # monotonic time a counted request last started or ended
        self.order, self.req = [], {}
        self.main_id = None
        self.main_frame = None
        self.redirects = []
        self.chain = []
        self.too_large = None
        self.reading = False  # set once the page is still: from then on it may not move to another address
        self.robots_timeout = False  # no time was left to read the robots.txt of an address the page moves to
        self.raw = {}  # Network requestId -> the exact bytes of a main-frame document (Fetch domain, Response stage)
        self.sent = set()  # requestIds Chromium put on the wire (Network.requestWillBeSentExtraInfo), for the deadline log

    def on_request(self, p):
        rid = p["requestId"]
        prev = self.req.get(rid)
        if prev is not None and p.get("redirectResponse"):
            # the same requestId continues after a redirect: the earlier hop is complete, without a body
            r = p["redirectResponse"]
            prev.update(response=r, finished=True, redirect=True)
            if rid == self.main_id:
                self.redirects.append({"url": prev["url"], "status": r.get("status"), "location": p["request"]["url"]})
                self.chain.append(p["request"]["url"])
        entry = {"id": rid, "url": p["request"]["url"], "method": p["request"].get("method", "GET"),
                 "headers": p["request"].get("headers") or {}, "type": p.get("type"), "frame": p.get("frameId"),
                 "wall": p.get("wallTime"), "response": None, "finished": False, "failed": None, "bytes": 0,
                 "t0": time.monotonic(), "priority": p["request"].get("initialPriority"),
                 "initiator": (p.get("initiator") or {}).get("type")}
        self.req[rid] = entry
        self.order.append(entry)
        self._net(entry)
        if self.main_id is None and p.get("type") == "Document" and (self.main_frame is None
                                                                     or p.get("frameId") == self.main_frame):
            self.main_id = rid
            self.chain.append(entry["url"])

    def on_navigated(self, p):
        """Page.frameNavigated: another document is now open in the main frame (a script or a meta refresh moved the page on,
        builder decision 39). It becomes the main document, and the way there is recorded like redirects: the page left (with
        the status it was served with), then the redirects of the new address."""
        frame = p.get("frame") or {}
        rid = frame.get("loaderId")
        if frame.get("id") != self.main_frame or self.main_id is None or rid == self.main_id:
            return
        hops = [e for e in self.order if e["id"] == rid]
        if not hops or not hops[-1]["url"].lower().startswith(("http://", "https://")):
            return  # a page made by the open one (about:blank, blob:): nobody else can open it, the served page stays the record
        left = self.req[self.main_id]
        for e in hops:
            hop = {"url": left["url"], "status": (left.get("response") or {}).get("status"), "location": e["url"]}
            if not (hop["url"] == hop["location"] and self.redirects and self.redirects[-1]["url"] == self.redirects[-1]["location"] == hop["url"]):
                self.redirects.append(hop)  # a page that loads itself again and again is named once
            self.chain.append(e["url"])
            left = e
        self.main_id = rid

    def _net(self, e):
        if counted(e):
            self.net_at = time.monotonic()

    def open_ms(self, now):
        """(ms open, CDP resource type) of each counted request still open (a missing type counts as Other)."""
        return [(int((now - e["t0"]) * 1000), e.get("type") or "Other") for e in self.req.values()
                if not e["finished"] and not e["failed"] and counted(e)]

    def open_detail(self, now, page_host, limit=20):
        """Why a capture ended on its deadline, for the log only (never signed, never a URL or host): [type, ms open,
        "first" | "third"] of each counted request still open, oldest first, at most `limit`. First party: the request's
        host ends in the same last two labels as page_host."""
        def site(host):
            return ".".join((host or "").lower().rstrip(".").split(".")[-2:])
        mine = site(page_host)
        rows = [[e.get("type") or "Other", int((now - e["t0"]) * 1000),
                 "first" if site(urllib.parse.urlsplit(e.get("url") or "").hostname) == mine else "third",
                 e.get("response") is not None, int(e.get("bytes") or 0), e.get("id") in self.sent,
                 e.get("priority"), e.get("initiator")]
                for e in self.req.values()
                if not e["finished"] and not e["failed"] and counted(e)]
        return sorted(rows, key=lambda r: -r[1])[:limit]

    def on_extra(self, p):
        """Network.requestWillBeSentExtraInfo: Chromium sent this request on the wire (it may come before requestWillBeSent)."""
        self.sent.add(p.get("requestId"))

    def on_response(self, p):
        e = self.req.get(p["requestId"])
        if e is not None:
            e["response"] = p["response"]

    def on_data(self, p):
        e = self.req.get(p["requestId"])
        if e is None:
            return
        e["bytes"] += p.get("dataLength", 0)
        if e["bytes"] > self.max and p["requestId"] == self.main_id:
            self.too_large = "main document"

    def on_finished(self, p):
        e = self.req.get(p["requestId"])
        if e is not None:
            e["finished"] = True
            e["encoded"] = p.get("encodedDataLength", 0)
            self._net(e)
            if p["requestId"] == self.main_id and e["bytes"] > self.max:
                self.too_large = "main document"

    def on_failed(self, p):
        e = self.req.get(p["requestId"])
        if e is not None:
            e["failed"] = p.get("errorText") or "failed"
            self._net(e)


async def _body(cdp, rec, e, deadline):
    if e.get("failed") or not e.get("finished") or e.get("response") is None or e["bytes"] > rec.max:
        return None
    if time.monotonic() > deadline:
        return None
    try:
        got = await asyncio.wait_for(cdp.send("Network.getResponseBody", {"requestId": e["id"]}), 3)
    except Exception:  # noqa: BLE001 - no body (redirect, 204, evicted): archived without one
        return None
    if got.get("base64Encoded"):
        return base64.b64decode(got["body"])
    return got["body"].encode("utf-8")


def _shot_error(e):
    """A screenshot error for the manifest: its type and its first line (Playwright's call log dropped), short."""
    first = (str(e).splitlines() or [""])[0]
    return f"{type(e).__name__}: {first}"[:SHOT_REASON_CHARS]


async def take_screenshot(page, shot_args, deadline, now=time.monotonic):
    """(PNG bytes or None, note or None). The full-page screenshot exactly as before; note None when it works (the
    manifest keeps its old shape). On a Playwright error (TimeoutError or any other), one viewport-only retry: full_page
    False, the same type and timeout, no clip, ending SHOT_RETRY_RESERVE_S before the capture's deadline. Note
    {result "viewport", full_page_error} when the retry works; {result "omitted", full_page_error, viewport_error} and no
    image when it fails too (or no time is left for it). Any other exception is not caught: it fails the capture."""
    from playwright.async_api import Error as PlaywrightError
    try:
        return await page.screenshot(**shot_args), None
    except PlaywrightError as e:
        full_page_error = _shot_error(e)
    timeout = min(shot_args["timeout"], int((deadline - now() - SHOT_RETRY_RESERVE_S) * 1000))
    if timeout < SHOT_RETRY_MIN_MS:
        return None, {"result": "omitted", "full_page_error": full_page_error,
                      "viewport_error": "no time left for a viewport retry"}
    try:
        shot = await page.screenshot(full_page=False, type=shot_args["type"], timeout=timeout)
    except PlaywrightError as e:
        return None, {"result": "omitted", "full_page_error": full_page_error, "viewport_error": _shot_error(e)}
    return shot, {"result": "viewport", "full_page_error": full_page_error}


async def wait_ready(page, states, until):
    """Wait until document.readyState is one of `states`, at most until the monotonic time `until`: True when it is. Used after
    a refused move (builder decision 38), where Playwright's own waits hang on the navigation that was aborted."""
    while time.monotonic() < until:
        with contextlib.suppress(Exception):
            if await asyncio.wait_for(page.evaluate("document.readyState"), 1) in states:
                return True
        await asyncio.sleep(0.05)
    return False


async def or_refused(page, gate, waiting, states, until, at_most_s=None):
    """One of Playwright's own waits, or, once a move of the page to another address was refused, the document that is open:
    its readyState is waited for instead, until the monotonic time `until` (and at most at_most_s, after which the wait is
    over). Raises as `waiting` does."""
    wait = asyncio.ensure_future(waiting)
    stop = asyncio.ensure_future(gate.stopped.wait())
    try:
        await asyncio.wait({wait, stop}, return_when=asyncio.FIRST_COMPLETED)
        if not wait.done():
            await asyncio.wait({wait}, timeout=1)  # a refused redirect of the requested address ends it with an error
        if not wait.done():
            limit = until if at_most_s is None else min(until, time.monotonic() + at_most_s)
            if await wait_ready(page, states, limit) or at_most_s is not None:
                return
        await wait
    finally:
        stop.cancel()
        if not wait.done():
            wait.cancel()
        with contextlib.suppress(BaseException):
            await asyncio.gather(wait, stop, return_exceptions=True)


async def capture(req):
    from playwright.async_api import async_playwright
    t0 = time.monotonic()
    deadline = t0 + req["budget_ms"] / 1000.0
    reserve = 3.0  # seconds kept for the screenshot, the DOM, the bodies and the WACZ
    out_dir = pathlib.Path(req["out_dir"])
    masked = hide_paths(req.get("hide_paths"))
    bad = [h for h in masked if not hide_ok(h, bool(req.get("require_hidden")))]
    if bad:
        return {"ok": False, "code": "isolation", "detail": f"paths not hidden {bad}"}
    lo_up()
    ifs = read_interfaces()
    if ifs != ["lo"]:
        return {"ok": False, "code": "isolation", "detail": f"interfaces {ifs}"}
    server, port = await start_bridge(req["proxy_socket"])
    rec = Recorder(req["max_response_bytes"])
    try:
        async with async_playwright() as pw:
            browser = await launch(pw, port)
            try:
                vw, vh = req["viewport"]
                user_agent = req.get("user_agent") or robots.user_agent_for(browser.version)
                context = await browser.new_context(viewport={"width": vw, "height": vh}, user_agent=user_agent,
                                                    service_workers="block", accept_downloads=False,
                                                    ignore_https_errors=False)
                page = await context.new_page()
                cdp = await context.new_cdp_session(page)
                tree = await cdp.send("Page.getFrameTree")
                rec.main_frame = tree["frameTree"]["frame"]["id"]

                own = req["robots"]
                gate = robots.Gate(req["proxy_socket"], req.get("user_agent") or robots.user_agent_for(),
                                   {robots.origin_of(req["url"]): {**own["file"], "body": base64.b64decode(own["file"]["body"])}},
                                   own["decision"], own["deny"])

                async def on_request_stage(p):
                    # the main frame is about to ask for a document: robots.txt of that address decides first (builder
                    # decision 38). Aborted, not blocked: an open page stays as it is
                    go_on = not (rec.reading and p.get("frameId") == rec.main_frame)
                    if go_on and p.get("frameId") == rec.main_frame:
                        try:
                            go_on = await asyncio.wait_for(gate.open_to(p["request"]["url"]),
                                                           max(0.1, deadline - reserve - time.monotonic()))
                        except asyncio.TimeoutError:
                            go_on = False
                            rec.robots_timeout = True
                    with contextlib.suppress(Exception):
                        if go_on:
                            await cdp.send("Fetch.continueRequest", {"requestId": p["requestId"]})
                        else:
                            await cdp.send("Fetch.failRequest", {"requestId": p["requestId"], "errorReason": "Aborted"})

                async def on_paused(p):
                    if p.get("responseStatusCode") is None and p.get("responseErrorReason") is None:
                        await on_request_stage(p)
                        return
                    if rec.reading and p.get("frameId") == rec.main_frame:  # the page is being read: it stays
                        with contextlib.suppress(Exception):
                            await cdp.send("Fetch.failRequest", {"requestId": p["requestId"], "errorReason": "Aborted"})
                        return
                    # a main-frame document paused at the Response stage: read its exact bytes (content-decoded,
                    # never charset-decoded), then let it continue unchanged
                    try:
                        status = p.get("responseStatusCode")
                        if (p.get("frameId") == rec.main_frame and status is not None and not 300 <= status < 400
                                and p.get("networkId")):
                            got = await cdp.send("Fetch.getResponseBody", {"requestId": p["requestId"]})
                            body = got.get("body") or ""
                            raw = base64.b64decode(body) if got.get("base64Encoded") else body.encode("utf-8")
                            if len(raw) > rec.max:
                                rec.too_large = "main document"
                            else:
                                rec.raw[p["networkId"]] = raw
                    except Exception:  # noqa: BLE001 - no body (aborted, 204): the fallback below applies
                        pass
                    finally:
                        with contextlib.suppress(Exception):
                            await cdp.send("Fetch.continueRequest", {"requestId": p["requestId"]})

                cdp.on("Fetch.requestPaused", lambda p: asyncio.ensure_future(on_paused(p)))
                await cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "resourceType": "Document",
                                                              "requestStage": stage} for stage in ("Request", "Response")]})
                cdp.on("Page.frameNavigated", rec.on_navigated)
                await cdp.send("Page.enable")
                cdp.on("Network.requestWillBeSent", rec.on_request)
                cdp.on("Network.responseReceived", rec.on_response)
                cdp.on("Network.dataReceived", rec.on_data)
                cdp.on("Network.loadingFinished", rec.on_finished)
                cdp.on("Network.loadingFailed", rec.on_failed)
                cdp.on("Network.requestWillBeSentExtraInfo", rec.on_extra)
                await cdp.send("Network.enable", {"maxTotalBufferSize": 200 * 1024 * 1024,
                                                  "maxResourceBufferSize": req["max_response_bytes"] + 1024 * 1024})
                nav_error = None
                shown_as = None  # "text-download": the page is one this fetcher built from a downloaded body (D143)
                try:
                    nav_ms = max(1000, int((deadline - time.monotonic() - reserve) * 1000))
                    await or_refused(page, gate, page.goto(req["url"], wait_until="domcontentloaded", timeout=nav_ms),
                                     ("interactive", "complete"), time.monotonic() + nav_ms / 1000.0)
                except Exception as e:  # noqa: BLE001
                    nav_error = str(e).splitlines()[0][:300]
                # every failure carries the redirect hops recorded so far: the service puts them in the error's
                # partial manifest (a hop refused by the proxy still leaves the hop before it on record)
                if len(rec.redirects) > req["max_redirects"]:
                    return {"ok": False, "code": "too-many-redirects", "chain": rec.chain, "redirects": rec.redirects,
                            "detail": f"too-many-redirects ({len(rec.redirects)} > {req['max_redirects']})"}
                if rec.too_large:
                    return {"ok": False, "code": "too-large", "detail": rec.too_large, "chain": rec.chain,
                            "redirects": rec.redirects}
                main = rec.req.get(rec.main_id) if rec.main_id else None
                if (gate.refused or rec.robots_timeout) and (main is None or main.get("response") is None):
                    # a redirect of the requested address led there; a page that moves on by itself stays where it is
                    gone = gate.refused or {"detail": "robots.txt", "robots": None, "robots_txt": None}
                    return {"ok": False, "code": "robots-disallowed" if gate.refused else "timeout", "detail": gone["detail"],
                            "chain": rec.chain, "redirects": rec.redirects, "robots": gone["robots"],
                            "robots_txt": gone["robots_txt"]}
                if (nav_error and DOWNLOAD_STARTING in nav_error and main is not None
                        and main.get("response") is not None):
                    # D143: the main document became a download. Its bytes were read at the Response stage like a
                    # page's (the size cap above applies); a text body is shown as a page of itself, anything else
                    # is refused with its own code
                    served = main["response"].get("mimeType") or ""
                    if not is_text_media(served):
                        return {"ok": False, "code": "download-not-text",
                                "detail": f"download-not-text {served or 'no media type'}", "chain": rec.chain,
                                "redirects": rec.redirects}
                    raw = rec.raw.get(rec.main_id)
                    if raw is None:
                        return {"ok": False, "code": "navigation", "detail": f"{nav_error} (no body read)",
                                "chain": rec.chain, "redirects": rec.redirects}
                    await page.set_content(text_body_page(raw, _charset(main["response"].get("headers"))),
                                           wait_until="domcontentloaded",
                                           timeout=max(1000, int((deadline - time.monotonic() - reserve) * 1000)))
                    nav_error, shown_as = None, "text-download"
                if nav_error or main is None or main.get("response") is None:
                    code = "timeout" if nav_error and "Timeout" in nav_error else "navigation"
                    return {"ok": False, "code": code, "detail": nav_error or "no main document", "chain": rec.chain,
                            "redirects": rec.redirects}
                with contextlib.suppress(Exception):
                    # at most 2 s after a refused move: it can keep the document from ever being complete, and settle()
                    # waits for what is still loading
                    load_ms = max(1, int((deadline - time.monotonic() - reserve) * 1000))
                    await or_refused(page, gate, page.wait_for_load_state("load", timeout=load_ms), ("complete",),
                                     deadline - reserve, at_most_s=2)
                cap = max(0.0, min(req["settle_ms"] / 1000.0, deadline - time.monotonic() - reserve))
                render = await settle(page, rec, cap)
                rec.reading = True
                if len(rec.redirects) > req["max_redirects"]:
                    return {"ok": False, "code": "too-many-redirects", "chain": rec.chain, "redirects": rec.redirects,
                            "detail": f"too-many-redirects ({len(rec.redirects)} > {req['max_redirects']})"}
                main = rec.req[rec.main_id]  # another one than before when the page moved on by itself
                if main.get("response") is None:
                    return {"ok": False, "code": "navigation", "detail": main.get("failed") or "no main document",
                            "chain": rec.chain, "redirects": rec.redirects}
                if rec.too_large:
                    return {"ok": False, "code": "too-large", "detail": rec.too_large, "chain": rec.chain,
                            "redirects": rec.redirects}
                # screenshot, full page at the viewport width; if that fails, the viewport; if that fails, none
                height = await page.evaluate("() => Math.max(document.documentElement.scrollHeight,"
                                             " document.body ? document.body.scrollHeight : 0)")
                shot_args = {"full_page": True, "type": "png", "timeout": 5000}
                if height > MAX_SHOT_HEIGHT:
                    shot_args["clip"] = {"x": 0, "y": 0, "width": vw, "height": MAX_SHOT_HEIGHT}
                shot, shot_note = await take_screenshot(page, shot_args, deadline)
                # hidden elements, then the DOM
                hidden = await page.evaluate(HIDDEN_JS)
                rendered = await page.evaluate("""() => {
                    const d = document.doctype;
                    const dt = d ? "<!DOCTYPE " + d.name + (d.publicId ? ' PUBLIC "' + d.publicId + '"' : "")
                                   + (!d.publicId && d.systemId ? " SYSTEM" : "")
                                   + (d.systemId ? ' "' + d.systemId + '"' : "") + ">\\n" : "";
                    return dt + document.documentElement.outerHTML; }""")
                title = await page.title()
                if rec.main_id != main["id"]:  # it moved in the moment the reading began: text and address could differ
                    return {"ok": False, "code": "timeout", "detail": "the page moved on while it was read", "chain": rec.chain,
                            "redirects": rec.redirects}
                # bodies
                body_deadline = deadline - 1.0
                if rec.raw.get(rec.main_id) is not None:
                    main_body, body_source = rec.raw[rec.main_id], "fetch-intercept"
                else:
                    main_body, body_source = await _body(cdp, rec, main, body_deadline), "getResponseBody"
                exchanges = []
                for e in rec.order[:MAX_RESOURCES]:
                    r = e.get("response")
                    if r is None:
                        continue
                    if e is main:
                        body = main_body
                    elif e.get("redirect"):
                        body = None  # a redirect hop
                    else:
                        body = await _body(cdp, rec, e, body_deadline)
                    exchanges.append({
                        "url": e["url"], "method": e["method"], "request_headers": _pairs(e["headers"]),
                        "status": r.get("status"), "status_text": r.get("statusText", ""),
                        "http_version": (r.get("protocol") or "http/1.1").upper(),
                        "response_headers": _pairs(r.get("headers")), "body": body, "mime": r.get("mimeType", ""),
                        "date": _iso(e["wall"]) if e.get("wall") else req["fetched_at"]})
                # TLS of the main document
                tls = None
                sec = main["response"].get("securityDetails")
                if sec:
                    leaf = None
                    with contextlib.suppress(Exception):
                        origin = main["url"].split("/", 3)
                        certs = await asyncio.wait_for(cdp.send("Network.getCertificate",
                                                                {"origin": origin[0] + "//" + origin[2]}), 3)
                        if certs.get("tableNames"):
                            leaf = hashlib.sha256(base64.b64decode(certs["tableNames"][0])).hexdigest()
                    tls = {"version": (sec.get("protocol") or "").replace(" ", ""), "leaf_sha256": leaf}
                browser_version = f"chromium {browser.version}"
            finally:
                await browser.close()
    finally:
        server.close()
    nodes = [{"xpath": n["xpath"], "excerpt": n["text"][:200],
              "sha256": hashlib.sha256(n["text"].encode("utf-8")).hexdigest(), "reason": n["reason"]} for n in hidden]
    files = {
        "capture.wacz": wacz.build_wacz(exchanges, main_url=main["url"], fetched_at=req["fetched_at"], title=title,
                                        software=f"{FETCHER_ID} {VERSION} ({browser_version})"),
        "response.body": main_body if main_body is not None else b"",
        "screenshot.png": shot,
        "rendered.html": rendered.encode("utf-8"),
        "hidden-nodes.json": json.dumps(nodes, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8"),
    }
    if shot is None:  # neither screenshot could be taken: the capture goes on without one (shot_note says why)
        del files["screenshot.png"]
    for name, blob in files.items():
        (out_dir / name).write_bytes(blob)
    out = {"ok": True, "final_url": main["url"], "status": main["response"].get("status"), "redirects": rec.redirects,
           "chain": rec.chain, "browser": browser_version, "tls": tls,
           "robots": gate.decision, "main_body_source": body_source, "user_agent": user_agent, "render": render,
           "mime": main["response"].get("mimeType") or None,
           "requests": len(rec.order)}
    if shot_note is not None:  # only when the full-page screenshot failed: otherwise the result is exactly as before
        out["screenshot"] = shot_note
    if shown_as is not None:  # only for a text download (D143): otherwise the result is exactly as before
        out["shown_as"] = shown_as
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    mode = argv[0] if argv else ""
    req = json.loads(sys.stdin.read() or "{}")
    try:
        if mode == "selftest":
            emit(asyncio.run(selftest(req)))
        elif mode == "capture":
            emit(asyncio.run(capture(req)))
        elif mode == "video":  # capture: video (claim_fetcher/video.py): yt-dlp, ffmpeg, whisper-cli; no browser
            from . import video
            emit(asyncio.run(video.worker(req)))
        else:
            emit({"ok": False, "code": "internal", "detail": f"unknown mode {mode!r}"})
            return 2
    except Exception as e:  # noqa: BLE001
        emit({"ok": False, "passed": False, "code": "internal", "detail": f"{type(e).__name__}: {e}"[:500]})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
