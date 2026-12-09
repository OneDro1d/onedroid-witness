"""A page capture without screenshot.png is accepted end to end (README_FETCHER, A screenshot that fails).

When the fetcher can take neither the full-page nor the viewport screenshot, its capture has no screenshot.png and its
manifest says why in `screenshot` {result "omitted", full_page_error, viewport_error}. The witness reads the tar against the
manifest's own file list, signs an observation whose files list has no screenshot.png (the fetcher's `screenshot` note is
not signed, like its user_agent), and judge.supports with options.screenshot sends no image for it. No witness code changed
for this: these tests guard that.
"""
from claim_witness import schemas
from tests_claim.fakefetch import page
from tests_claim.helpers import payload_of
from tests_claim.test_judge_screenshot import HTML, KEY, LOADED, U, _Witness


class CaptureWithoutScreenshot(_Witness):
    def setUp(self):
        super().setUp()
        self.ff.set(U, page(HTML, render=LOADED, screenshot=False))

    def test_the_observation_is_signed_without_screenshot_png(self):
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": U, "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, out)
        stmt = payload_of(out["envelope"])
        schemas.check_observation(stmt)
        names = [f["name"] for f in stmt["predicate"]["files"]]
        self.assertNotIn("screenshot.png", names)
        self.assertEqual(names, ["capture.wacz", "response.body", "rendered.html", "hidden-nodes.json", "text.canonical.txt"])
        self.assertNotIn("screenshot", stmt["predicate"])

    def test_judge_supports_with_the_screenshot_option_sends_no_image_and_still_decides(self):
        code, out, _ = self.call([self.observe()], screenshot=True, models={"count": 2})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["judgment"]["screenshot"], {"items": [], "models": []})
        self.assertTrue(all(self.images_in(r) == [] for r in self.fake.chat_requests()))
        self.assertEqual(p["outcome"], "SUPPORTED")
