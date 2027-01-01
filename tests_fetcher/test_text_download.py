"""D143: a page the browser downloads instead of rendering.

Chromium turns some answers into a download even when they are served inline (text/csv is one), and every answer sent
with `Content-Disposition: attachment`. Before this fix, page.goto raised "Download is starting" and the capture failed as
`unreachable`. Now a text answer (text/*, application/json, application/xml, application/csv and the +json / +xml
types) is observed as a normal capture of its body: the same size cap, robots and egress rules, hashes and manifest
fields as a page, the media type as served, and the body as the visible text. A download that is not text is refused
with its own code, `download-not-text`.
"""
import pytest

from claim_fetcher import capture as C
from claim_fetcher import sandbox
from conftest import FIXTURE_IP, FakeResolver, need_sandbox, seam_connector

CSV = b"month,price_usd\n2026-06,3.10\n2026-07,3.45\n2026-11,5.20\n"


def _capture(site_factory, path, status, headers, body, settings=None):
    site = site_factory({path: (status, headers, body)})
    conn = seam_connector({(FIXTURE_IP, 80): (site.host, site.port)})
    return C.capture_sync(f"http://fixture.test{path}", (1280, 900), settings or C.Settings(),
                          resolver=FakeResolver({"fixture.test": [FIXTURE_IP]}), connector=conn), site


def _body_entry(manifest):
    return next(f for f in manifest["files"] if f["name"] == "response.body")


def _assert_text_capture(result, body, media_type):
    m = result.manifest
    assert m["status"] == 200
    assert result.files["response.body"] == body
    entry = _body_entry(m)
    assert entry["media_type"] == media_type
    assert entry["size"] == len(body)
    rendered = result.files["rendered.html"].decode("utf-8")
    for line in body.decode("utf-8").strip().splitlines():
        assert line in rendered, f"{line!r} is not in the rendered text"
    assert "capture.wacz" in result.files and result.files["capture.wacz"]


# unit -----------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mime", ["text/csv", "text/plain", "application/json", "application/xml", "application/csv",
                                  "application/ld+json", "image/svg+xml", "TEXT/CSV", "application/x-ndjson",
                                  "application/yaml", "application/x-yaml"])
def test_text_media_types_are_text(mime):
    assert sandbox.is_text_media(mime)


@pytest.mark.parametrize("mime", ["application/octet-stream", "application/zip", "image/png", "application/pdf", "",
                                  None])
def test_other_media_types_are_not_text(mime):
    assert not sandbox.is_text_media(mime)


def test_download_not_text_has_its_own_http_status():
    assert C.HTTP_STATUS["download-not-text"] == 415


def test_the_witness_maps_download_not_text_to_unreadable():
    from claim_witness import fetcher as F
    assert F.REASONS["download-not-text"] == "unreadable"


def test_shown_as_is_in_the_manifest_only_when_set():  # trilix D143 delta 3
    common = dict(requested_url="http://x/", final_url="http://x/", redirects=[], fetched_at="2026-12-11T00:00:00Z",
                  fetch_ms=1, status=200, resolved_ips=[], tls=None, robots="allowed", browser="chromium", viewport=(1, 1),
                  files={"response.body": b"a"})
    assert C.build_manifest(**common, shown_as="text-download")["shown_as"] == "text-download"
    assert "shown_as" not in C.build_manifest(**common)
    assert "shown_as" not in C.build_manifest(**common, shown_as="something-else")


def test_the_fetcher_version_says_capture_behaviour_changed():  # D143: 1.1.0, builder decisions 38 and 39: 1.2.0
    from claim_fetcher import VERSION
    assert VERSION == "1.2.0"


def test_text_body_page_escapes_the_body():
    html = sandbox.text_body_page(b"a<b>&c\n")
    assert "<pre" in html and "a&lt;b&gt;&amp;c" in html and "<b>" not in html


# integration ----------------------------------------------------------------------------------------------------------

@pytest.mark.integration
def test_text_csv_served_inline_is_captured_with_its_body(site_factory):
    need_sandbox()
    result, site = _capture(site_factory, "/data/prices.csv", 200, {"Content-Type": "text/csv; charset=utf-8"}, CSV)
    _assert_text_capture(result, CSV, "text/csv")
    assert [p for p, _ in site.hits] == ["/robots.txt", "/data/prices.csv"]
    assert result.manifest["shown_as"] == "text-download"


@pytest.mark.integration
def test_a_latin1_csv_is_shown_in_its_own_charset(site_factory):  # trilix D143 delta 1 (mutant X4)
    need_sandbox()
    body = b"city,cafe\nK\xf6ln,caf\xe9\n"
    result, _ = _capture(site_factory, "/data/latin1.csv", 200, {"Content-Type": "text/csv; charset=iso-8859-1"}, body)
    assert result.files["response.body"] == body
    rendered = result.files["rendered.html"].decode("utf-8")
    assert "café" in rendered and "Köln" in rendered


@pytest.mark.integration
def test_an_ordinary_page_has_no_shown_as(site_factory):  # trilix D143 delta 3
    need_sandbox()
    result, _ = _capture(site_factory, "/p.html", 200, {"Content-Type": "text/html"}, b"<p>a page</p>")
    assert "shown_as" not in result.manifest


@pytest.mark.integration
def test_text_csv_served_as_an_attachment_is_captured_with_its_body(site_factory):
    need_sandbox()
    result, _ = _capture(site_factory, "/data/prices.csv", 200,
                         {"Content-Type": "text/csv", "Content-Disposition": 'attachment; filename="prices.csv"'}, CSV)
    _assert_text_capture(result, CSV, "text/csv")


@pytest.mark.integration
def test_json_served_as_an_attachment_is_captured_with_its_body(site_factory):
    need_sandbox()
    body = b'{"route": "paused", "since": "2026-11-14"}'
    result, _ = _capture(site_factory, "/api/status.json", 200,
                         {"Content-Type": "application/json", "Content-Disposition": "attachment"}, body)
    _assert_text_capture(result, body, "application/json")


@pytest.mark.integration
def test_an_octet_stream_download_is_refused_as_download_not_text(site_factory):
    need_sandbox()
    with pytest.raises(C.CaptureError) as e:
        _capture(site_factory, "/files/blob.bin", 200,
                 {"Content-Type": "application/octet-stream", "Content-Disposition": 'attachment; filename="blob.bin"'},
                 b"\x00\x01\x02binary" * 50)
    assert e.value.code == "download-not-text", f"{e.value.code}: {e.value.detail}"
    assert "application/octet-stream" in e.value.detail


@pytest.mark.integration
def test_a_csv_over_the_size_cap_is_refused_like_an_oversized_page(site_factory):
    need_sandbox()
    settings = C.Settings()
    settings.max_response_bytes = 4096
    big = b"month,price_usd\n" + b"2026-06,3.10\n" * 2000  # about 26 KB
    with pytest.raises(C.CaptureError) as e:
        _capture(site_factory, "/data/big.csv", 200, {"Content-Type": "text/csv"}, big, settings)
    assert e.value.code == "too-large", f"{e.value.code}: {e.value.detail}"
