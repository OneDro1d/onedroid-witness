"""Render until loaded (brief witness-render-video-2026-12-04, part 1).

A page capture waits for the page's data instead of a fixed 5 s: it ends when the network is idle and the visible text has
stopped changing (`network-idle`), when the text has been unchanged for a while and the only requests still open are
long-lived ones (`text-stable`), or when its settle time runs out (`deadline`). The manifest records which one, and how long
the wait took, as `render: {settled_by, settle_ms}`.

The decision itself is a pure function (unit tests first); the integration tests run the real namespace and browser against a
local site, including a page that builds its numbers in the browser from a slow API (the D106 case).
"""
import json
import time

import pytest

from claim_fetcher import capture as C
from claim_fetcher import sandbox
from conftest import need_sandbox
from test_isolation import fixture_capture, page

# unit: the decision ---------------------------------------------------------------------------------------------------


def decide(**kw):
    # elapsed 3000 ms: past the network-idle floor, so each test below checks only its own rule (the floor has its own tests)
    args = {"elapsed_ms": 3000, "cap_ms": 10000, "open_ms": [], "net_quiet_ms": 0, "text_quiet_ms": 0}
    args.update(kw)
    return sandbox.settle_decision(**args)


# the network-idle floor (trilix's decision on the dev evidence, 4 Dec 2026: page A, numbers written by a 2.5 s timer with no
# request, settled network-idle at 1019 ms over the zeros and was judged contradicted)

def test_network_idle_waits_for_the_floor():
    assert sandbox.NETWORK_IDLE_FLOOR_MS == 3000
    quiet = {"open_ms": [], "net_quiet_ms": 1500, "text_quiet_ms": 1500}
    assert decide(elapsed_ms=1500, **quiet) is None
    assert decide(elapsed_ms=2999, **dict(quiet, net_quiet_ms=2999, text_quiet_ms=2999)) is None
    assert decide(elapsed_ms=3000, **quiet) == "network-idle"


def test_the_floor_never_outlasts_the_cap():
    # a cap set below the floor (FETCHER_SETTLE_MS=2000) must not turn every quiet page into a deadline (page-not-loaded)
    assert decide(elapsed_ms=2000, cap_ms=2000, open_ms=[], net_quiet_ms=2000, text_quiet_ms=2000) == "network-idle"


def test_the_floor_does_not_touch_text_stable_or_deadline():
    assert decide(elapsed_ms=8000, open_ms=[(sandbox.LONG_REQUEST_MS + 100, "Image")], net_quiet_ms=8000,
                  text_quiet_ms=sandbox.TEXT_STABLE_MS + 100) == "text-stable"
    assert decide(elapsed_ms=2000, cap_ms=2000, open_ms=[(2000, "Fetch")], net_quiet_ms=2000,
                  text_quiet_ms=2000) == "deadline"


def test_idle_network_and_quiet_text_is_network_idle():
    assert decide(open_ms=[], net_quiet_ms=600, text_quiet_ms=sandbox.TEXT_QUIET_MS) == "network-idle"


def test_text_quiet_window_is_a_second():
    # a page that writes after a short timer with no request (a deferred render) is waited out up to this long
    assert sandbox.TEXT_QUIET_MS == 1000 and sandbox.NETWORK_IDLE_MS == 500
    assert decide(open_ms=[], net_quiet_ms=900, text_quiet_ms=900) is None


def test_idle_network_but_text_still_changing_waits():
    # a count-up animation after the data arrived: not settled yet
    assert decide(open_ms=[], net_quiet_ms=2000, text_quiet_ms=100) is None


def test_network_just_went_quiet_waits():
    assert decide(open_ms=[], net_quiet_ms=200, text_quiet_ms=5000) is None


def test_a_slow_data_request_holds_the_capture_even_when_the_text_is_stable():
    # the D106 case: placeholder zeros on screen, the data request still open after 6 s
    assert decide(elapsed_ms=6000, open_ms=[(6000, "Fetch")], net_quiet_ms=6000, text_quiet_ms=6000) is None


def test_a_data_request_older_than_the_long_request_window_is_never_text_stable():
    # trilix's holdout on #31: an API answering at 8.5 s (or never) looked like a long poll and the capture said text-stable
    # over the zeros. A fetch, XHR, script, document or unclassified request still open keeps the capture going to its cap.
    for t in sorted(sandbox.DATA_TYPES):
        assert decide(elapsed_ms=9000, open_ms=[(sandbox.LONG_REQUEST_MS + 2000, t)], net_quiet_ms=9000,
                      text_quiet_ms=9000) is None, t
        assert decide(elapsed_ms=10000, cap_ms=10000, open_ms=[(10000, t)], net_quiet_ms=10000,
                      text_quiet_ms=10000) == "deadline", t


def test_only_long_open_non_data_requests_and_stable_text_is_text_stable():
    # an image or font that never finishes cannot fill the page's text: once it is long-lived and the text has not moved
    assert decide(elapsed_ms=8000, open_ms=[(sandbox.LONG_REQUEST_MS + 100, "Image")], net_quiet_ms=8000,
                  text_quiet_ms=sandbox.TEXT_STABLE_MS + 100) == "text-stable"


def test_a_data_request_beside_a_long_image_still_holds():
    assert decide(elapsed_ms=9000, open_ms=[(9000, "Image"), (8500, "XHR")], net_quiet_ms=8500,
                  text_quiet_ms=9000) is None


def test_long_lived_request_but_text_moving_waits():
    assert decide(elapsed_ms=8000, open_ms=[(9000, "Image")], net_quiet_ms=8000, text_quiet_ms=500) is None


def test_mixed_open_requests_wait_for_the_young_one():
    assert decide(elapsed_ms=8000, open_ms=[(9000, "Image"), (1500, "Image")], net_quiet_ms=1500, text_quiet_ms=8000) is None


def test_a_request_without_a_type_counts_as_a_data_request():
    # trilix's mutant on #31 (c0c3b6f): Recorder.open_ms without the `or "Other"` fallback survived every test. CDP's `type`
    # on requestWillBeSent is optional, and an untyped data request must still hold the capture (test from trilix 338a132e).
    rec = sandbox.Recorder(1 << 20)
    rec.on_request({"requestId": "1", "request": {"url": "https://example.test/api"}})
    (ms, t), = rec.open_ms(time.monotonic() + 8)
    assert t == "Other" and t in sandbox.DATA_TYPES
    assert sandbox.settle_decision(elapsed_ms=8000, cap_ms=10000, open_ms=[(ms, t)], net_quiet_ms=8000,
                                   text_quiet_ms=8000) is None


# D106 run 3 (trilix a89d9aec, 4 Dec): two loaded pages (9,039 and 14,947 visible characters, text unchanged from load on)
# kept a short first-party request of type Other coming and going all the time (a heartbeat or beacon, open 0-45 ms at every
# sample), so the network was never quiet for 500 ms, text-stable never applied (Other can carry data) and every capture ended
# `deadline`: judge.supports held both back as page-not-loaded. Text unchanged for BUSY_STABLE_MS while only short requests
# are open ends the wait as text-stable. A request open SHORT_REQUEST_MS or longer (a slow data API, a long poll) still holds.

def test_short_requests_coming_and_going_with_long_unchanged_text_is_text_stable():
    assert (sandbox.SHORT_REQUEST_MS, sandbox.BUSY_STABLE_MS) == (1000, 6000)
    for t in sorted(sandbox.DATA_TYPES):
        assert decide(elapsed_ms=6000, open_ms=[(30, t)], net_quiet_ms=0, text_quiet_ms=6000) == "text-stable", t
    assert decide(elapsed_ms=6000, open_ms=[], net_quiet_ms=100, text_quiet_ms=6000) == "text-stable"
    assert decide(elapsed_ms=7000, open_ms=[(999, "Other"), (10, "Fetch")], net_quiet_ms=0, text_quiet_ms=6500) == "text-stable"


def test_busy_but_stable_needs_the_full_window():
    assert decide(elapsed_ms=6000, open_ms=[(30, "Other")], net_quiet_ms=0, text_quiet_ms=5999) is None


def test_a_request_open_a_second_or_more_still_holds_a_busy_page():
    for ms in (sandbox.SHORT_REQUEST_MS, 6000):
        assert decide(elapsed_ms=9000, open_ms=[(ms, "Fetch")], net_quiet_ms=0, text_quiet_ms=9000) is None, ms
        assert decide(elapsed_ms=9000, open_ms=[(30, "Other"), (ms, "XHR")], net_quiet_ms=0, text_quiet_ms=9000) is None, ms


def test_busy_stable_waits_for_the_floor():
    # a cap below the floor keeps its own rule (test_the_floor_never_outlasts_the_cap); here the floor is what holds
    assert decide(elapsed_ms=2999, open_ms=[(30, "Other")], net_quiet_ms=0, text_quiet_ms=6000) is None


def test_a_data_request_that_just_failed_does_not_make_the_page_loaded():
    """CI runs 47406401046 (#55) and a local run, 4 Dec: a capture whose data request hangs 14 s ended text-stable at 10003 ms.
    The egress proxy gives up on a response head after 10 s (head_timeout), the request fails just before the settle cap,
    nothing is open any more, and decision 260's busy-stable rule took "text unchanged, nothing open" as loaded, over the
    zeros. A request that has just ended (the network not yet quiet) must leave the decision to network-idle or the cap."""
    assert decide(elapsed_ms=9990, open_ms=[], net_quiet_ms=0, text_quiet_ms=9000) is None
    assert decide(elapsed_ms=9990, open_ms=[], net_quiet_ms=499, text_quiet_ms=9000) is None
    assert decide(elapsed_ms=10003, open_ms=[], net_quiet_ms=13, text_quiet_ms=9000) == "deadline"


def test_data_types():
    assert sandbox.DATA_TYPES == frozenset({"XHR", "Fetch", "Script", "Document", "Other"})


def test_the_cap_is_deadline():
    assert decide(elapsed_ms=10000, cap_ms=10000, open_ms=[(3000, "Image")], text_quiet_ms=100) == "deadline"


def test_settled_beats_deadline_on_the_same_tick():
    assert decide(elapsed_ms=10000, cap_ms=10000, open_ms=[], net_quiet_ms=900, text_quiet_ms=1100) == "network-idle"


def test_settle_default_cap_is_ten_seconds_and_env_sets_it():
    assert C.Settings().settle_ms == 10000
    assert C.Settings.from_env({"FETCHER_SETTLE_MS": "2500"}).settle_ms == 2500


def test_build_manifest_carries_render():
    m = C.build_manifest("http://a.test/", "http://a.test/", [], "2026-12-04T00:00:00Z", 10, 200, [], None, "allowed",
                         "chromium 1", (1280, 900), {}, render={"settled_by": "network-idle", "settle_ms": 812})
    assert m["render"] == {"settled_by": "network-idle", "settle_ms": 812}


def test_long_lived_resource_types_are_not_counted():
    for t in ("EventSource", "WebSocket", "Ping", "CSPViolationReport", "Media", "Prefetch", "Manifest"):
        assert t in sandbox.UNCOUNTED_TYPES
    for t in ("Document", "Script", "XHR", "Fetch", "Stylesheet", "Image", "Font"):
        assert t not in sandbox.UNCOUNTED_TYPES


# integration ----------------------------------------------------------------------------------------------------------

BROWSER_BUILT = """
<h1>Downloads</h1><p>Total downloads: <span id="n">0</span></p><p>Stars: <span id="s">0</span></p>
<script>
fetch('/api/stats').then(r => r.json()).then(d => {
  document.getElementById('n').textContent = d.downloads;
  document.getElementById('s').textContent = d.stars;
});
</script>
"""


def slow_json(delay_s, payload):
    def body(_handler):
        time.sleep(delay_s)
        return json.dumps(payload).encode()
    return body


def hang(seconds):
    def body(_handler):
        time.sleep(seconds)
        return b"late"
    return body


@pytest.mark.integration
def test_browser_built_page_waits_for_its_data(site_factory):
    """The D106 case: the numbers come from an API that answers after 6 s. A fixed 5 s settle captures the zeros."""
    need_sandbox()
    site = site_factory({"/": page(BROWSER_BUILT),
                         "/api/stats": (200, {"Content-Type": "application/json"},
                                        slow_json(6.0, {"downloads": 48213, "stars": 977}))})
    res = fixture_capture(site, "/")
    html = res.files["rendered.html"].decode()
    assert "48213" in html and "977" in html, "the capture ended before the page's data arrived"
    render = res.manifest["render"]
    assert render["settled_by"] == "network-idle", render
    assert render["settle_ms"] >= 5000, render


@pytest.mark.integration
def test_a_slow_image_after_load_with_stable_text_is_text_stable(site_factory):
    """An image that never finishes (started after load, so it does not hold `load`) cannot fill the page's text: once it
    is long-lived and the text has not moved, text-stable."""
    need_sandbox()
    body = ("<h1>Live</h1><p>Visitors today: 314</p><script>window.addEventListener('load', () => {"
            " const i = new Image(); i.src = '/slow.png'; document.body.appendChild(i); });</script>")
    site = site_factory({"/": page(body), "/slow.png": (200, {"Content-Type": "image/png"}, hang(14))})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "text-stable", render
    assert "314" in res.files["rendered.html"].decode()


@pytest.mark.integration
def test_an_api_answering_at_8_5_s_is_waited_for(site_factory):
    """trilix's holdout on #31: an API answering at 8.5 s (after LONG_REQUEST_MS, 7 s) ended the capture as text-stable at
    ~7 s over the zeros. Inside the settle cap the capture waits for it and ends network-idle with the numbers."""
    need_sandbox()
    site = site_factory({"/": page(BROWSER_BUILT),
                         "/api/stats": (200, {"Content-Type": "application/json"},
                                        slow_json(8.5, {"downloads": 48213, "stars": 977}))})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    html = res.files["rendered.html"].decode()
    assert render["settled_by"] == "network-idle", render
    assert "48213" in html and "977" in html


@pytest.mark.integration
def test_an_api_slower_than_the_long_request_window_ends_on_deadline_not_text_stable(site_factory):
    """trilix's holdout on #31: the data API answers at 8.5 s, after LONG_REQUEST_MS (7 s) and after the settle cap left
    once `load` and the capture's reserve are taken. The capture must not say the page loaded: deadline, with the zeros
    (which judge.supports 1.7.0 then holds back as page-not-loaded)."""
    need_sandbox()
    site = site_factory({"/": page(BROWSER_BUILT),
                         "/api/stats": (200, {"Content-Type": "application/json"},
                                        slow_json(14.0, {"downloads": 48213, "stars": 977}))})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "deadline", render
    assert "48213" not in res.files["rendered.html"].decode()


@pytest.mark.integration
def test_open_data_fetch_past_the_cap_reaches_judge_supports_as_page_not_loaded(site_factory):
    """trilix's ask on #32: the whole chain for the D106 case, end to end. The page builds its numbers from a data fetch that
    is still open when the settle cap runs out, so the capture ends on `deadline` over the zeros; the witness turns that
    capture into an observation (observation.from_capture: text.canonical.txt and the signed `render`), and judge.supports
    1.7.0 holds it back as page-not-loaded ("settle-deadline"). The zeros alone read as a loaded page: the label decides."""
    from claim_witness import observation
    from claim_witness.methods import judge_supports as js
    need_sandbox()
    site = site_factory({"/": page(BROWSER_BUILT),
                         "/api/stats": (200, {"Content-Type": "application/json"},
                                        slow_json(14.0, {"downloads": 48213, "stars": 977}))})
    res = fixture_capture(site, "/")
    pred, files = observation.from_capture(res.manifest, res.files, "public")
    assert pred["render"]["settled_by"] == "deadline", pred.get("render")
    text = files[observation.TEXT_FILE]
    assert b"Total downloads: 0" in text and b"48213" not in text, text
    item = js.item_from_observation(text, files.get("hidden-nodes.json"), manifest=pred)
    assert item["not_loaded"] == "settle-deadline", item
    assert js.prepare("The widget has 48213 downloads.", True, [item])["stop"] == js.PAGE_NOT_LOADED
    # the same text under a network-idle label is judged: only the deadline holds it back
    assert js.page_not_loaded({"render": {"settled_by": "network-idle", "settle_ms": 900}}, item["visible"]) is None


@pytest.mark.integration
def test_a_fetch_long_poll_ends_on_deadline(site_factory):
    """A fetch that never answers looks exactly like a slow data request, so it is treated as one: deadline, never
    text-stable (an EventSource or WebSocket stream is not counted at all)."""
    need_sandbox()
    body = "<h1>Live</h1><p>Visitors today: 314</p><script>fetch('/poll').catch(() => {});</script>"
    site = site_factory({"/": page(body), "/poll": (200, {"Content-Type": "text/plain"}, hang(14))})
    res = fixture_capture(site, "/")
    assert res.manifest["render"]["settled_by"] == "deadline", res.manifest["render"]


TIMER_BUILT = """
<h1>Downloads</h1><p>Total downloads: <span id="n">0</span></p>
<script>setTimeout(() => { document.getElementById('n').textContent = '48213'; }, 2500);</script>
"""


@pytest.mark.integration
def test_numbers_written_by_a_timer_with_no_request_are_waited_for(site_factory):
    """Page A of the dev evidence (record b9a94193 on evidence-dev): no request, the numbers written 2.5 s after load. The
    network-idle floor holds the capture until they are on the page."""
    need_sandbox()
    site = site_factory({"/": page(TIMER_BUILT)})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "network-idle", render
    assert render["settle_ms"] >= sandbox.NETWORK_IDLE_FLOOR_MS, render
    assert "48213" in res.files["rendered.html"].decode()


@pytest.mark.integration
def test_a_static_page_settles_just_after_the_floor(site_factory):
    """What the floor costs: a page with nothing to wait for settles at the floor, not before and not much after."""
    need_sandbox()
    site = site_factory({"/": page("<h1>Static</h1><p>Nothing here loads later.</p>")})
    t0 = time.monotonic()
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "network-idle", render
    assert 3000 <= render["settle_ms"] < 4000, render
    assert time.monotonic() - t0 < 10, "a static page still never waits the whole settle cap"


@pytest.mark.integration
def test_a_link_prefetch_that_never_answers_does_not_hold_the_capture(site_factory):
    """D106 run 3's real cause (dev, 4 Dec, the deadline log): the page declares <link rel="prefetch" as="script"> (208 of them).
    Chromium reports such a prefetch as type Script at priority VeryLow, initiator other, so it counted as a request that can
    carry the page's data, and the ones that never answered held the capture to its cap. A prefetch is for a later navigation,
    never this page's data: the page settles as a static page does."""
    need_sandbox()
    body = ('<link rel="prefetch" as="script" fetchpriority="low" href="/later.js">'
            '<h1>Release notes</h1><p>Version 4.2 adds a plotting backend.</p>')
    site = site_factory({"/": page(body), "/later.js": (200, {"Content-Type": "text/javascript"}, hang(14.0))})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "network-idle", render
    assert render["settle_ms"] < 5000, render


def test_a_very_low_priority_request_is_not_counted():
    """What Chromium gives VeryLow (link prefetch, whatever its `as`) never carries this page's data: not an open request,
    and its start or end does not reset the network-quiet clock."""
    rec = sandbox.Recorder(1 << 20)
    rec.on_request({"requestId": "p", "type": "Script", "request": {"url": "https://a.test/later.js",
                                                                      "initialPriority": "VeryLow"},
                    "initiator": {"type": "other"}})
    assert rec.open_ms(time.monotonic()) == []
    assert rec.net_at is None
    assert rec.open_detail(time.monotonic(), "a.test") == []
    rec.on_request({"requestId": "d", "type": "Fetch", "request": {"url": "https://a.test/api", "initialPriority": "High"},
                    "initiator": {"type": "script"}})
    assert [t for _, t in rec.open_ms(time.monotonic())] == ["Fetch"]


@pytest.mark.integration
def test_a_loaded_page_with_a_heartbeat_settles_text_stable(site_factory):
    """D106 run 3's two pages, synthetic: static text and a short request every 200 ms that never ends (a heartbeat). The
    network is never quiet for 500 ms, yet the page has loaded: text-stable once the text has been unchanged for
    BUSY_STABLE_MS, well before the 10 s cap, never deadline (which judge.supports holds back as page-not-loaded)."""
    need_sandbox()
    body = ("<h1>Pricing</h1><p>Plans start at 9 per month.</p>"
            "<script>setInterval(() => { fetch('/beat').catch(() => {}); }, 200);</script>")
    site = site_factory({"/": page(body), "/beat": (200, {"Content-Type": "text/plain"}, b"ok")})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "text-stable", render
    assert sandbox.BUSY_STABLE_MS <= render["settle_ms"] < 9000, render
    assert "Plans start at 9 per month." in res.files["rendered.html"].decode()


@pytest.mark.integration
def test_page_that_never_settles_ends_on_deadline(site_factory):
    """Text that keeps changing and a data request still open: the settle time runs out, and the manifest says so."""
    need_sandbox()
    body = ("<p id='t'>0</p><script>let i = 0; setInterval(() => { document.getElementById('t').textContent = ++i; }, 150);"
            "fetch('/slow').catch(() => {});</script>")
    site = site_factory({"/": page(body), "/slow": (200, {"Content-Type": "text/plain"}, hang(14))})
    res = fixture_capture(site, "/", settings=C.Settings(settle_ms=2000))
    render = res.manifest["render"]
    assert render["settled_by"] == "deadline", render
    assert 1800 <= render["settle_ms"] <= 3500, render


# why a capture ended on the deadline (D106 run 3, PR #53: the two real pages still end `deadline` on dev, while the same
# pages drain their requests by 4-5 s outside the sandbox). The fetcher logs what was still open, never signs it: type, age
# and first/third party of each counted request, no URL or host.

def _entry(url, rtype, age_s, now, finished=False, failed=None, response=None, nbytes=0):
    return {"url": url, "type": rtype, "finished": finished, "failed": failed, "t0": now - age_s, "response": response,
            "bytes": nbytes}


def test_open_detail_names_type_age_and_party_never_the_url():
    rec = sandbox.Recorder(1 << 20)
    now = time.monotonic()
    rec.req = {"a": _entry("https://shop.example.com/api/x?token=1", "Fetch", 2.5, now),
               "b": _entry("https://cdn.other.net/beat", None, 0.2, now),
               "c": _entry("https://shop.example.com/img.png", "Image", 5.0, now, finished=True),
               "d": _entry("https://shop.example.com/gone", "XHR", 4.0, now, failed="net::ERR_FAILED"),
               "e": _entry("wss://shop.example.com/ws", "WebSocket", 9.0, now)}
    got = rec.open_detail(now, "www.example.com")
    assert [(r[0], r[2]) for r in got] == [("Fetch", "first"), ("Other", "third")]
    assert 2400 <= got[0][1] <= 2600 and 100 <= got[1][1] <= 300
    assert [r[3:5] for r in got] == [[False, 0], [False, 0]]  # no headers yet, no bytes
    assert "example" not in json.dumps(got) and "other.net" not in json.dumps(got)


def test_open_detail_tells_a_body_that_stalled_from_a_request_never_answered():
    """The dev pages' scripts stay open past the cap only inside the sandbox: headers received with a stalled body points at
    the fetcher's own bridge or proxy, no headers at a connection that never answered."""
    rec = sandbox.Recorder(1 << 20)
    now = time.monotonic()
    rec.req = {"a": _entry("https://a.test/x.js", "Script", 9.0, now, response={"status": 200}, nbytes=65536),
               "b": _entry("https://a.test/y.js", "Script", 8.0, now)}
    assert [r[3:5] for r in rec.open_detail(now, "a.test")] == [[True, 65536], [False, 0]]


def test_open_detail_says_whether_chromium_sent_the_request_with_its_priority_and_initiator():
    """D106 run 3 on dev: four scripts open ~11 s with no headers and 0 bytes while every proxy tunnel was ok. Whether Chromium
    ever put each on the wire (Network.requestWillBeSentExtraInfo, which also comes before requestWillBeSent at times), at what
    priority and from what initiator, tells a request held in the browser from one lost on the way."""
    rec = sandbox.Recorder(1 << 20)
    rec.on_extra({"requestId": "b"})  # ExtraInfo first: kept until its request arrives
    rec.on_request({"requestId": "a", "type": "Script", "request": {"url": "https://a.test/x.js", "initialPriority": "Low"},
                    "initiator": {"type": "parser"}})
    rec.on_request({"requestId": "b", "type": "Script", "request": {"url": "https://a.test/y.js", "initialPriority": "High"},
                    "initiator": {"type": "script"}})
    rows = rec.open_detail(time.monotonic(), "a.test")
    assert sorted(r[5:] for r in rows) == [[False, "Low", "parser"], [True, "High", "script"]]
    rec.on_extra({"requestId": "a"})
    assert sorted(r[5:] for r in rec.open_detail(time.monotonic(), "a.test")) == [[True, "High", "script"],
                                                                                  [True, "Low", "parser"]]


def test_open_detail_keeps_the_twenty_oldest():
    rec = sandbox.Recorder(1 << 20)
    now = time.monotonic()
    rec.req = {str(i): _entry(f"https://a.test/{i}", "Fetch", i / 10, now) for i in range(25)}
    got = rec.open_detail(now, "a.test")
    assert len(got) == 20
    assert got[0][1] >= got[-1][1] and got[-1][1] >= 400  # the five youngest (0-0.4 s) are left out


def test_build_manifest_keeps_the_deadline_detail_out_of_the_record():
    detail = {"open": [["Fetch", 9000, "first"]], "text_quiet_ms": 9000, "net_quiet_ms": 100}
    m = C.build_manifest("http://a.test/", "http://a.test/", [], "2026-12-04T00:00:00Z", 10, 200, [], None, "allowed",
                         "chromium 1", (1280, 900), {},
                         render={"settled_by": "deadline", "settle_ms": 10002, "deadline_detail": detail})
    assert m["render"] == {"settled_by": "deadline", "settle_ms": 10002}


def test_a_deadline_capture_logs_why_without_a_url(site_factory, caplog):
    """The slow data API of the test above, end to end: the capture ends `deadline` and logs one settle-deadline event whose
    open list holds the API's request (a first-party data request open a second or more), and no URL or path."""
    need_sandbox()
    site = site_factory({"/": page(BROWSER_BUILT),
                         "/api/stats": (200, {"Content-Type": "application/json"},
                                        slow_json(14.0, {"downloads": 48213, "stars": 977}))})
    caplog.set_level("INFO", logger="claim_fetcher")
    res = fixture_capture(site, "/")
    assert res.manifest["render"]["settled_by"] == "deadline"
    events = [json.loads(r.getMessage()) for r in caplog.records
              if r.name == "claim_fetcher" and r.getMessage().startswith("{") and "settle-deadline" in r.getMessage()]
    assert len(events) == 1, events
    ev = events[0]
    assert set(ev) == {"event", "open", "text_quiet_ms", "net_quiet_ms", "settle_ms", "proxy"}
    # the egress proxy's view of the same capture, no host or IP: [kind, first|third, port, result | "pending", bytes down]
    assert ev["proxy"] and all(len(p) == 5 and p[0] in ("connect", "http", "origin-form") and p[1] in ("first", "third")
                               and isinstance(p[2], (int, type(None))) and isinstance(p[4], int) for p in ev["proxy"]), ev
    assert any(p[3] == "ok" and p[1] == "first" for p in ev["proxy"]), ev
    assert any(r[0] in sandbox.DATA_TYPES and r[1] >= 1000 and r[2] == "first" for r in ev["open"]), ev
    assert all(len(r) == 8 and isinstance(r[3], bool) and isinstance(r[4], int) for r in ev["open"]), ev
    text = json.dumps(ev)
    assert "/api/stats" not in text and "fixture.test" not in text and "://" not in text
