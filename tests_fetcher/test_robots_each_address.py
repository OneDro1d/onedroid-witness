"""robots.txt decides for every address the page itself moves to (builder decision 38), not only for the requested one.

Local test sites only: here.test and there.test get public addresses from the fake resolver, the connector carries them to
servers on this machine.
"""
import time

import pytest

from claim_fetcher import capture as C
from conftest import FIXTURE_IP, FakeResolver, seam_connector
from test_isolation import need_sandbox

OTHER_IP = "93.184.215.15"
CLOSED = b"User-agent: OneDroidWitness\nDisallow: /private\n"
TEXT = {"Content-Type": "text/plain"}
HTML = {"Content-Type": "text/html"}
PAGE = (200, HTML, b"<html><body><p>a page</p></body></html>")

pytestmark = pytest.mark.integration


def to(location):
    return (302, {"Location": location}, b"")


def paths(site):
    return [h[0] for h in site.hits if h[0] != "/favicon.ico"]


def run(site_factory, start, here, there=None, settings=None):
    """(manifest or CaptureError, site here, site there)"""
    need_sandbox()
    a, b = site_factory(here), site_factory(there or {})
    conn = seam_connector({(FIXTURE_IP, 80): (a.host, a.port), (OTHER_IP, 80): (b.host, b.port)})
    try:
        got = C.capture_sync(start, (1280, 900), settings or C.Settings(), connector=conn,
                             resolver=FakeResolver({"here.test": [FIXTURE_IP], "there.test": [OTHER_IP]})).manifest
    except C.CaptureError as e:
        got = e
    return got, a, b


def refused(got, target):
    assert isinstance(got, C.CaptureError), got
    assert (got.code, got.detail) == ("robots-disallowed", target)
    return got.manifest


def test_a_redirect_to_a_closed_page_of_the_same_site_is_refused(site_factory):
    got, a, _ = run(site_factory, "http://here.test/go",
                    {"/robots.txt": (200, TEXT, CLOSED), "/go": to("/private/x?a=1"), "/private/x": PAGE})
    m = refused(got, "/private/x?a=1")
    assert paths(a) == ["/robots.txt", "/go"]  # the closed page is not asked for, robots.txt is read once
    assert m["robots"] == "disallowed"
    assert m["robots_txt"]["url"] == "http://here.test/robots.txt" and m["robots_txt"]["status"] == 200
    assert m["redirects"] == [{"url": "http://here.test/go", "status": 302, "location": "http://here.test/private/x?a=1"}]


def test_a_redirect_to_a_closed_page_of_another_site_is_refused(site_factory):
    got, a, b = run(site_factory, "http://here.test/go", {"/go": to("http://there.test/private/x")},
                    {"/robots.txt": (200, TEXT, CLOSED), "/private/x": PAGE})
    m = refused(got, "/private/x")
    assert paths(a) == ["/robots.txt", "/go"] and paths(b) == ["/robots.txt"]
    assert m["robots"] == "disallowed" and m["robots_txt"]["url"] == "http://there.test/robots.txt"


def test_a_closed_address_in_the_middle_of_the_way_is_refused(site_factory):
    got, a, _ = run(site_factory, "http://here.test/go",
                    {"/robots.txt": (200, TEXT, CLOSED), "/go": to("/private/hop"), "/private/hop": to("/open"), "/open": PAGE})
    refused(got, "/private/hop")
    assert paths(a) == ["/robots.txt", "/go"]


def test_a_closed_address_at_the_end_of_several_redirects_is_refused(site_factory):
    got, a, b = run(site_factory, "http://here.test/go",
                    {"/go": to("/on"), "/on": to("http://there.test/a")},
                    {"/robots.txt": (200, TEXT, CLOSED), "/a": to("/private/end"), "/private/end": PAGE})
    m = refused(got, "/private/end")
    assert paths(a) == ["/robots.txt", "/go", "/on"] and paths(b) == ["/robots.txt", "/a"]
    assert len(m["redirects"]) == 3 and m["robots"] == "disallowed"


def slow(seconds, body):
    def answer(_handler):
        time.sleep(seconds)
        return body
    return (200, TEXT, answer)


def test_a_second_robots_txt_that_answers_slowly_is_waited_for(site_factory):
    got, _, b = run(site_factory, "http://here.test/go", {"/go": to("http://there.test/a")},
                    {"/robots.txt": slow(3, CLOSED), "/a": PAGE})
    assert got["robots"] == "allowed" and got["final_url"] == "http://there.test/a" and paths(b) == ["/robots.txt", "/a"]


def test_a_second_robots_txt_that_never_answers_is_never_recorded_as_allowed(site_factory):
    """As for the requested site (builder decision 3): the proxy gives up after 10 s, the page is opened and the manifest says
    unavailable. On a slow machine no time is left for the page: then it is a timeout and the page was not asked for."""
    t0 = time.monotonic()
    got, _, b = run(site_factory, "http://here.test/go", {"/go": to("http://there.test/a")},
                    {"/robots.txt": slow(20, CLOSED), "/a": PAGE})
    if isinstance(got, C.CaptureError):
        assert got.code == "timeout", got
    else:
        assert got["robots"] == "unavailable" and paths(b) == ["/robots.txt", "/a"]
    assert time.monotonic() - t0 < 17


def test_an_open_redirect_is_captured_and_each_site_is_asked_once(site_factory):
    got, a, b = run(site_factory, "http://here.test/go",
                    {"/robots.txt": (200, TEXT, CLOSED), "/go": to("/on"), "/on": to("http://there.test/a")},
                    {"/robots.txt": (200, TEXT, CLOSED), "/a": to("/b"), "/b": PAGE})
    assert got["final_url"] == "http://there.test/b" and got["robots"] == "allowed" and got["status"] == 200
    assert len(got["redirects"]) == 3
    assert paths(a) == ["/robots.txt", "/go", "/on"] and paths(b) == ["/robots.txt", "/a", "/b"]


def test_a_target_whose_rules_cannot_be_read_is_opened_and_recorded(site_factory):
    here, there = {"/go": to("http://there.test/a")}, {"/robots.txt": (503, TEXT, b"down"), "/a": PAGE}
    got, _, b = run(site_factory, "http://here.test/go", here, there)
    assert got["robots"] == "unavailable" and got["final_url"] == "http://there.test/a"
    assert paths(b) == ["/robots.txt", "/a"]


def test_with_deny_a_target_whose_rules_cannot_be_read_is_refused(site_factory):
    here, there = {"/go": to("http://there.test/a")}, {"/robots.txt": (503, TEXT, b"down"), "/a": PAGE}
    got, _, b = run(site_factory, "http://here.test/go", here, there, C.Settings(robots_unavailable="deny"))
    assert isinstance(got, C.CaptureError) and got.code == "robots-disallowed"
    assert got.manifest["robots"] == "unavailable" and paths(b) == ["/robots.txt"]


@pytest.mark.parametrize("move", [b"<script>location.href='/private/x'</script>",
                                  b"<meta http-equiv='refresh' content='0;url=/private/x'>"], ids=["script", "meta"])
def test_a_page_that_moves_on_by_itself_does_not_reach_a_closed_page(site_factory, move):
    first = b"<html><head></head><body><p>the first page</p>" + move + b"</body></html>"
    got, a, _ = run(site_factory, "http://here.test/a",
                    {"/robots.txt": (200, TEXT, CLOSED), "/a": (200, HTML, first), "/private/x": PAGE})
    assert "/private/x" not in paths(a)
    assert not isinstance(got, C.CaptureError), got  # the page that was opened is open to the reader: it is captured
    assert got["final_url"] == "http://here.test/a" and got["robots"] == "allowed"


@pytest.mark.parametrize("opens", [b"<script>window.open('/private/x')</script>",
                                   b"<a id=l target=_blank href='/private/x'>x</a><script>l.click()</script>"], ids=["window.open", "link"])
def test_a_second_window_is_not_opened(site_factory, opens):
    """It is never captured, and its address would be asked for without a look at robots.txt (trilix's review of #102)."""
    got, a, _ = run(site_factory, "http://here.test/a",
                    {"/robots.txt": (200, TEXT, CLOSED), "/a": (200, HTML, b"<p>the first page</p>" + opens), "/private/x": PAGE})
    assert paths(a) == ["/robots.txt", "/a"]
    assert got["final_url"] == "http://here.test/a" and got["status"] == 200


def test_a_frame_of_the_page_is_loaded_as_before(site_factory):
    """A frame is something the page loads, like an image: its address is not one the page moves to."""
    got, _, b = run(site_factory, "http://here.test/a",
                    {"/a": (200, HTML, b"<p>x</p><iframe src='http://there.test/private/f'></iframe>")},
                    {"/robots.txt": (200, TEXT, CLOSED), "/private/f": PAGE})
    assert got["robots"] == "allowed" and paths(b) == ["/private/f"]
