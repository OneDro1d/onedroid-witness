"""A screenshot that fails does not fail the capture.

Prod, 2026-12-09T15:24:49Z: the capture of an 83 KB text/plain page (raw.githubusercontent.com, claim_witness/verify.py)
loaded, then `page.screenshot(full_page=True, timeout=5000)` raised `TimeoutError: Page.screenshot: Timeout 5000ms
exceeded.`; nothing caught it, so the worker answered `internal`, the service 500, and the witness `fetcher-unavailable`:
no observation of a page that had loaded (match.text compares the text, not the image).

Now (sandbox.take_screenshot): the full-page screenshot as before; on a Playwright error, one viewport-only retry (same
type, same timeout, bounded by the capture's deadline); if that fails too, the capture has no screenshot.png. The manifest
says so in `screenshot` {result: "viewport" | "omitted", full_page_error, viewport_error?}; a screenshot that works first
time leaves the manifest without that key, exactly as before.

Unit tests drive take_screenshot with a fake page; the integration tests run the real namespace and browser, with
Page.screenshot made to raise Playwright's TimeoutError inside the worker by a wrapper interpreter (Settings.python), so
nothing in the service has a test switch.
"""
import asyncio
import json
import os
import stat
import struct
import sys

import pytest

from claim_fetcher import capture as C
from claim_fetcher import sandbox
from conftest import need_sandbox
from test_isolation import fixture_capture, page

PROD_ERROR = ("Page.screenshot: Timeout 5000ms exceeded.\nCall log:\n  - taking page screenshot\n"
              "  - waiting for fonts to load...\n  - fonts loaded")
FULL = {"full_page": True, "type": "png", "timeout": 5000}


def _timeout_error(msg=PROD_ERROR):
    from playwright.async_api import TimeoutError as PlaywrightTimeout
    return PlaywrightTimeout(msg)


class FakePage:
    """page.screenshot answers from `answers` in order: bytes are returned, an exception is raised. Records each call."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    async def screenshot(self, **kw):
        self.calls.append(kw)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def shoot(fake, shot_args=None, left_s=30.0):
    now = 1000.0
    return asyncio.run(sandbox.take_screenshot(fake, dict(shot_args or FULL), deadline=now + left_s, now=lambda: now))


# unit: take_screenshot --------------------------------------------------------------------------------------------------

def test_a_screenshot_that_works_first_time_is_taken_once_exactly_as_before():
    fake = FakePage(b"\x89PNG full page")
    shot, note = shoot(fake)
    assert shot == b"\x89PNG full page"
    assert note is None, "no note: the manifest keeps exactly its old shape"
    assert fake.calls == [FULL]


def test_the_clip_of_a_tall_page_is_passed_unchanged():
    args = dict(FULL, clip={"x": 0, "y": 0, "width": 1280, "height": sandbox.MAX_SHOT_HEIGHT})
    fake = FakePage(b"\x89PNG clipped")
    assert shoot(fake, args) == (b"\x89PNG clipped", None)
    assert fake.calls == [args]


def test_a_full_page_timeout_is_retried_once_at_the_viewport():
    fake = FakePage(_timeout_error(), b"\x89PNG viewport")
    shot, note = shoot(fake)
    assert shot == b"\x89PNG viewport"
    assert note == {"result": "viewport",
                    "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded."}
    assert fake.calls == [FULL, {"full_page": False, "type": "png", "timeout": 5000}]


def test_the_retry_drops_the_clip():
    args = dict(FULL, clip={"x": 0, "y": 0, "width": 1280, "height": sandbox.MAX_SHOT_HEIGHT})
    fake = FakePage(_timeout_error(), b"\x89PNG viewport")
    shoot(fake, args)
    assert fake.calls[1] == {"full_page": False, "type": "png", "timeout": 5000}


def test_any_playwright_error_is_retried_not_only_a_timeout():
    from playwright.async_api import Error as PlaywrightError
    fake = FakePage(PlaywrightError("Page.screenshot: Protocol error (Page.captureScreenshot): Unable to capture"),
                    b"\x89PNG viewport")
    shot, note = shoot(fake)
    assert shot == b"\x89PNG viewport"
    assert note["full_page_error"] == "Error: Page.screenshot: Protocol error (Page.captureScreenshot): Unable to capture"


def test_both_failing_gives_no_screenshot_and_says_why():
    fake = FakePage(_timeout_error(), _timeout_error("Page.screenshot: Timeout 5000ms exceeded.\nCall log:\n  - x"))
    shot, note = shoot(fake)
    assert shot is None
    assert note == {"result": "omitted",
                    "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded.",
                    "viewport_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded."}
    assert len(fake.calls) == 2, "one retry, never more"


def test_the_retry_never_runs_past_the_capture_deadline():
    # 3 s left: the retry gets what is left after the time kept for the DOM and the bodies, not a fresh 5 s
    fake = FakePage(_timeout_error(), b"\x89PNG viewport")
    shoot(fake, left_s=3.0)
    assert fake.calls[1]["timeout"] == int((3.0 - sandbox.SHOT_RETRY_RESERVE_S) * 1000)


def test_no_time_left_means_no_retry_and_no_screenshot():
    fake = FakePage(_timeout_error())
    shot, note = shoot(fake, left_s=sandbox.SHOT_RETRY_RESERVE_S + 0.1)
    assert shot is None
    assert note == {"result": "omitted", "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded.",
                    "viewport_error": "no time left for a viewport retry"}
    assert len(fake.calls) == 1


def test_a_reason_is_one_short_line():
    fake = FakePage(_timeout_error("x" * 1000 + "\nCall log: secret"), _timeout_error("y" * 1000))
    _, note = shoot(fake)
    assert len(note["full_page_error"]) == sandbox.SHOT_REASON_CHARS == 200
    assert "\n" not in note["full_page_error"] and "Call log" not in note["full_page_error"]
    assert len(note["viewport_error"]) == 200


def test_an_error_that_is_not_playwright_s_still_fails_the_capture():
    fake = FakePage(RuntimeError("the browser went away"))
    with pytest.raises(RuntimeError):
        shoot(fake)


# unit: the manifest -----------------------------------------------------------------------------------------------------

def _manifest(files, screenshot=None):
    return C.build_manifest("http://a.test/", "http://a.test/", [], "2026-12-09T00:00:00Z", 10, 200, [], None, "allowed",
                            "chromium 1", (1280, 900), files, screenshot=screenshot)


def test_build_manifest_without_a_note_has_no_screenshot_key():
    m = _manifest({"screenshot.png": b"\x89PNG"})
    assert "screenshot" not in m
    assert [f["name"] for f in m["files"]] == ["screenshot.png"]


def test_build_manifest_carries_the_note_and_lists_only_the_files_there_are():
    note = {"result": "omitted", "full_page_error": "TimeoutError: a", "viewport_error": "TimeoutError: b"}
    m = _manifest({"response.body": b"x", "rendered.html": b"<p>x</p>"}, screenshot=note)
    assert m["screenshot"] == note
    assert [f["name"] for f in m["files"]] == ["response.body", "rendered.html"]


# integration ------------------------------------------------------------------------------------------------------------

SHIM = '''import json, runpy, sys
from playwright.async_api import Page, TimeoutError as PlaywrightTimeout
FAIL, LOG = {fail!r}, {log!r}
_orig = Page.screenshot


async def screenshot(self, **kw):
    with open(LOG, "a") as f:
        f.write(json.dumps({{k: v for k, v in kw.items() if k != "clip"}}) + "\\n")
    if FAIL == "all" or kw.get("full_page"):
        raise PlaywrightTimeout({err!r})
    return await _orig(self, **kw)


Page.screenshot = screenshot
sys.argv = [sys.argv[2]] + sys.argv[3:]  # [shim, "-m", "claim_fetcher.sandbox", "capture"]
runpy.run_module(sys.argv[0], run_name="__main__", alter_sys=True)
'''


def failing_python(tmp_path, fail):
    """(Settings with a worker interpreter whose Page.screenshot raises Playwright's TimeoutError: `fail` "full" on the
    full-page call only, "all" on every call; the log of the calls it saw)."""
    log = tmp_path / "shots.jsonl"
    shim = tmp_path / "shim.py"
    shim.write_text(SHIM.format(fail=fail, log=str(log), err=PROD_ERROR))
    wrapper = tmp_path / "python"
    wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {shim} \"$@\"\n")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    return C.Settings(python=str(wrapper)), log


def calls(log):
    return [json.loads(line) for line in log.read_text().splitlines()] if os.path.exists(log) else []


def png_size(png):
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", png[16:24])


TALL = page("".join(f"<p>line {i}</p>" for i in range(300)))
TEXT = (200, {"Content-Type": "text/plain; charset=utf-8"},
        "".join(f"{i:05d} def function_{i}(x): return x + {i}  # a long line of source text\n"
                for i in range(2000)).encode())


@pytest.mark.integration
def test_the_normal_path_is_unchanged(site_factory):
    need_sandbox()
    site = site_factory({"/": TALL})
    res = fixture_capture(site, "/")
    m = res.manifest
    assert "screenshot" not in m
    assert [f["name"] for f in m["files"]] == list(C.FILE_ORDER)
    w, h = png_size(res.files["screenshot.png"])
    assert w == 1280 and h > 900, "full page, as before"


@pytest.mark.integration
def test_a_full_page_timeout_with_a_working_viewport_retry_keeps_the_viewport_image(site_factory, tmp_path):
    need_sandbox()
    settings, log = failing_python(tmp_path, "full")
    site = site_factory({"/": TALL})
    res = fixture_capture(site, "/", settings=settings)
    m = res.manifest
    assert m["screenshot"] == {"result": "viewport",
                               "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded."}
    assert png_size(res.files["screenshot.png"]) == (1280, 900), "the viewport image"
    assert [f["name"] for f in m["files"]] == list(C.FILE_ORDER)
    seen = calls(log)
    assert seen[0] == {"full_page": True, "type": "png", "timeout": 5000}
    assert seen[1]["full_page"] is False and seen[1]["type"] == "png" and 0 < seen[1]["timeout"] <= 5000
    assert len(seen) == 2


@pytest.mark.integration
def test_both_screenshots_failing_still_gives_a_capture_without_screenshot_png(site_factory, tmp_path):
    need_sandbox()
    settings, log = failing_python(tmp_path, "all")
    site = site_factory({"/": TALL})
    res = fixture_capture(site, "/", settings=settings)  # a Result, not a CaptureError: the service answers 200
    m = res.manifest
    assert m["screenshot"] == {"result": "omitted",
                               "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded.",
                               "viewport_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded."}
    names = [f["name"] for f in m["files"]]
    assert "screenshot.png" not in names and "screenshot.png" not in res.files
    assert names == [n for n in C.FILE_ORDER if n != "screenshot.png"]
    assert b"line 299" in res.files["rendered.html"]
    assert len(calls(log)) == 2


@pytest.mark.integration
@pytest.mark.parametrize("fail", ["full", "all"])
def test_a_large_text_page_whose_screenshot_times_out_is_captured(site_factory, tmp_path, fail):
    """The prod case: a 2,000-line text/plain page loads, the full-page screenshot times out."""
    need_sandbox()
    settings, _ = failing_python(tmp_path, fail)
    site = site_factory({"/verify.py": TEXT})
    res = fixture_capture(site, "/verify.py", settings=settings)
    m = res.manifest
    assert m["status"] == 200
    assert res.files["response.body"] == TEXT[2]
    assert m["screenshot"]["result"] == ("viewport" if fail == "full" else "omitted")
    assert ("screenshot.png" in res.files) == (fail == "full")
    for f in m["files"]:
        assert f["name"] in res.files
