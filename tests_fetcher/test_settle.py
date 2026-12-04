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
    args = {"elapsed_ms": 1000, "cap_ms": 10000, "open_ms": [], "net_quiet_ms": 0, "text_quiet_ms": 0}
    args.update(kw)
    return sandbox.settle_decision(**args)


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
    assert decide(elapsed_ms=6000, open_ms=[6000], net_quiet_ms=6000, text_quiet_ms=6000) is None


def test_only_long_lived_requests_open_and_stable_text_is_text_stable():
    # a long-poll or stream that never ends: once every open request is long-lived and the text has not moved, it is done
    assert decide(elapsed_ms=8000, open_ms=[sandbox.LONG_REQUEST_MS + 100], net_quiet_ms=8000,
                  text_quiet_ms=sandbox.TEXT_STABLE_MS + 100) == "text-stable"


def test_long_lived_request_but_text_moving_waits():
    assert decide(elapsed_ms=8000, open_ms=[9000], net_quiet_ms=8000, text_quiet_ms=500) is None


def test_mixed_open_requests_wait_for_the_young_one():
    assert decide(elapsed_ms=8000, open_ms=[9000, 1500], net_quiet_ms=1500, text_quiet_ms=8000) is None


def test_the_cap_is_deadline():
    assert decide(elapsed_ms=10000, cap_ms=10000, open_ms=[3000], text_quiet_ms=100) == "deadline"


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
def test_static_page_settles_fast(site_factory):
    need_sandbox()
    site = site_factory({"/": page("<h1>Static</h1><p>Nothing loads later.</p>")})
    t0 = time.monotonic()
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "network-idle", render
    assert render["settle_ms"] < 2500, render
    assert time.monotonic() - t0 < 10, "a static page no longer waits a fixed 5 s"


@pytest.mark.integration
def test_long_poll_page_is_text_stable(site_factory):
    """A request that never answers within the capture (a long poll) and text that does not move: text-stable."""
    need_sandbox()
    body = "<h1>Live</h1><p>Visitors today: 314</p><script>fetch('/poll').catch(() => {});</script>"
    site = site_factory({"/": page(body), "/poll": (200, {"Content-Type": "text/plain"}, hang(14))})
    res = fixture_capture(site, "/")
    render = res.manifest["render"]
    assert render["settled_by"] == "text-stable", render
    assert "314" in res.files["rendered.html"].decode()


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
