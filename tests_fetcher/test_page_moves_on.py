"""A page that moves on by itself (script, meta refresh): the capture names the page it shows (builder decision 39).

Local test sites only, as in test_robots_each_address.
"""
import hashlib

import pytest

from claim_fetcher import capture as C
from conftest import FIXTURE_IP, FakeResolver, seam_connector
from test_isolation import need_sandbox
from test_robots_each_address import HTML, OTHER_IP, to

SECOND = b"<html><head><title>two</title></head><body><p>SECOND page</p></body></html>"

pytestmark = pytest.mark.integration


def first(move):
    return (200, HTML, b"<html><head></head><body><p>FIRST page</p>" + move + b"</body></html>")


def run(site_factory, here, there=None):
    need_sandbox()
    a, b = site_factory(here), site_factory(there or {})
    conn = seam_connector({(FIXTURE_IP, 80): (a.host, a.port), (OTHER_IP, 80): (b.host, b.port)})
    return C.capture_sync("http://here.test/a", (1280, 900), C.Settings(), connector=conn,
                          resolver=FakeResolver({"here.test": [FIXTURE_IP], "there.test": [OTHER_IP]}))


@pytest.mark.parametrize("move", [b"<script>location.href='http://there.test/b'</script>",
                                  b"<meta http-equiv='refresh' content='0;url=http://there.test/b'>",
                                  b"<script>setTimeout(()=>location.href='http://there.test/b',1000)</script>"],
                         ids=["script", "meta", "script after 1 s"])
def test_the_capture_names_the_page_it_shows(site_factory, move):
    r = run(site_factory, {"/a": first(move)}, {"/b": (200, HTML, SECOND)})
    m = r.manifest
    assert m["requested_url"] == "http://here.test/a" and m["final_url"] == "http://there.test/b"
    assert m["redirects"] == [{"url": "http://here.test/a", "status": 200, "location": "http://there.test/b"}]
    assert r.files["response.body"] == SECOND and b"SECOND" in r.files["rendered.html"]
    assert m["resolved_ips"] == [OTHER_IP]


def test_redirects_after_the_move_are_all_named(site_factory):
    r = run(site_factory, {"/a": first(b"<script>location.href='/go'</script>"), "/go": to("http://there.test/b")},
            {"/b": (200, HTML, SECOND)})
    assert r.manifest["final_url"] == "http://there.test/b"
    assert r.manifest["redirects"] == [
        {"url": "http://here.test/a", "status": 200, "location": "http://here.test/go"},
        {"url": "http://here.test/go", "status": 302, "location": "http://there.test/b"}]


def test_a_page_that_loads_itself_again_is_named_with_its_last_answer(site_factory):
    asked = []

    def body(handler):
        asked.append(1)
        return SECOND if len(asked) > 1 else b"<html><body><p>FIRST page</p><script>location.reload()</script></body></html>"

    r = run(site_factory, {"/a": (200, HTML, body)})
    assert r.manifest["final_url"] == "http://here.test/a"
    assert r.files["response.body"] == SECOND and b"SECOND" in r.files["rendered.html"]


def test_a_move_to_an_address_that_does_not_answer_is_no_capture(site_factory):
    with pytest.raises(C.CaptureError) as e:
        run(site_factory, {"/a": first(b"<script>location.href='http://nowhere.test/b'</script>")})
    assert e.value.code in ("unreachable", "blocked")
    assert e.value.manifest["redirects"][0]["location"] == "http://nowhere.test/b"


def test_a_page_that_never_stops_moving_is_refused_as_too_many_redirects(site_factory):
    with pytest.raises(C.CaptureError) as e:
        run(site_factory, {"/a": first(b"<script>location.href='/a?'+Math.random()</script>")})
    assert e.value.code == "blocked" and "too-many-redirects" in e.value.detail


def test_an_address_changed_without_a_load_stays_the_page_that_was_served(site_factory):
    page = first(b"<script>history.pushState({},'','/c')</script>")
    r = run(site_factory, {"/a": page})
    assert r.manifest["final_url"] == "http://here.test/a" and r.manifest["redirects"] == []
    body = next(f for f in r.manifest["files"] if f["name"] == "response.body")
    assert body["sha256"] == hashlib.sha256(page[2]).hexdigest()
