"""Show the judge a video's frames (brief witness-render-video-2026-12-04, part 4b; judge.supports 1.9.0).

options.screenshot (the opt-in of 1.8.0, unchanged, still refused with options.cascade) now also covers a `capture: video`
observation (its observation carries `video`, its files hold frame-NNNNNN.jpg): at most VIDEO_FRAMES_MAX (8) of its frames,
evenly spaced over the frames in time order (judge_supports.frames_for_model, pure: with n sendable frames and k = min(n, 8),
the indices round(i x (n-1) / (k-1)), k = 1 -> the first), each a JPEG (FF D8 FF) of at most VIDEO_FRAME_MAX_BYTES; a frame
that fails is skipped and does not count. They go to the same models as 1.8.0's screenshot (chat models marked "images":
true), after the text, in evidence order then time order, each with its real media type (data:image/jpeg for a frame,
data:image/png for a screenshot, detected from the bytes). judgment.screenshot.items gains {source, sha256, frame, second}.
The over-cap estimate (WM-4) adds IMAGE_TOKENS_ESTIMATE (1500) prompt tokens per image for a model marked images.

judge.supports 1.10.0 (trilix's review of #39): a frame is sent only whole (starts FF D8 FF, ends FF D9) and of
VIDEO_FRAME_MIN_BYTES (1000) to VIDEO_FRAME_MAX_BYTES bytes; each image sent is preceded by a text part labelling it,
`evidence N, video frame at M:SS` or `evidence N, screenshot` (judge_supports.image_label), N the prompt's EVIDENCE number.
"""
import base64
import hashlib
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge
from claim_witness import methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim.fakefetch import VIDEO_TRANSCRIPT, page, stack, video
from tests_claim.helpers import claim, payload_of, request
from tests_claim.test_judge_screenshot import make_png

JPEG = b"\xff\xd8\xff"
EOI = b"\xff\xd9"  # 1.10.0: a frame is sent only whole (ends with the JPEG end marker) and of at least 1000 bytes


def jpg(tag, size=1200):
    """A JPEG-looking frame of `size` bytes: starts FF D8 FF, ends FF D9 (1.10.0's whole-JPEG check)."""
    head = JPEG + b"\xe0 frame " + tag.encode("ascii") + b" "
    return head + b"x" * (size - len(head) - len(EOI)) + EOI


def frames(seconds):
    """{frame-<s>.jpg: a small JPEG-looking body} for each second."""
    return {f"frame-{s:06d}.jpg": jpg(str(s)) for s in seconds}


def data_url(media, b):
    return f"data:{media};base64," + base64.b64encode(b).decode()


# unit -----------------------------------------------------------------------------------------------------------------

class FramesForModel(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(js.VIDEO_FRAMES_MAX, 8)
        self.assertEqual(js.VIDEO_FRAME_MAX_BYTES, 1_000_000)
        self.assertEqual(judge.IMAGE_TOKENS_ESTIMATE, 1500)

    def test_few_frames_are_all_sent_in_time_order_with_name_and_second(self):
        f = frames([20, 0, 10])  # insertion order is not time order
        self.assertEqual(js.frames_for_model(f), [(f["frame-000000.jpg"], "frame-000000.jpg", 0),
                                                  (f["frame-000010.jpg"], "frame-000010.jpg", 10),
                                                  (f["frame-000020.jpg"], "frame-000020.jpg", 20)])

    def test_many_frames_are_evenly_spaced_eight(self):
        secs = [i * 10 for i in range(20)]
        got = [s for _, _, s in js.frames_for_model(frames(secs))]
        self.assertEqual(got, [secs[round(i * 19 / 7)] for i in range(8)])
        self.assertEqual(got, [0, 30, 50, 80, 110, 140, 160, 190])

    def test_nine_frames(self):
        got = [s for _, _, s in js.frames_for_model(frames(range(9)))]
        self.assertEqual(got, [0, 1, 2, 3, 5, 6, 7, 8])

    def test_one_frame(self):
        self.assertEqual([n for _, n, _ in js.frames_for_model(frames([40]))], ["frame-000040.jpg"])

    def test_a_frame_that_is_not_a_jpeg_or_too_big_is_skipped_and_does_not_count(self):
        f = frames(range(10))
        f["frame-000003.jpg"] = b"\x89PNG\r\n\x1a\n not a jpeg"
        f["frame-000004.jpg"] = JPEG + b"x" * (js.VIDEO_FRAME_MAX_BYTES - 4) + EOI  # 1,000,001 bytes
        got = [s for _, _, s in js.frames_for_model(f)]
        self.assertEqual(got, [0, 1, 2, 5, 6, 7, 8, 9], "8 good frames left, all sent")

    def test_a_frame_of_exactly_the_limit_is_sent(self):
        big = JPEG + b"x" * (js.VIDEO_FRAME_MAX_BYTES - 5) + EOI
        self.assertEqual(len(big), 1_000_000)
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": big}), [(big, "frame-000000.jpg", 0)])

    def test_no_frames_none_sent(self):
        self.assertEqual(js.frames_for_model({"transcript.txt": b"[00:00:00] hi", "info.json": b"{}"}), [])
        self.assertEqual(js.frames_for_model({}), [])
        self.assertEqual(js.frames_for_model(None), [])

    def test_only_frame_names_count(self):
        f = {"frame-1.jpg": jpg("a"), "frame-000010.png": jpg("b"), "xframe-000010.jpg": jpg("c"),
             "frame-000010.jpg.bak": jpg("d"), "screenshot.png": make_png(4, 4), "frame-000030.jpg": jpg("e")}
        self.assertEqual([n for _, n, _ in js.frames_for_model(f)], ["frame-000030.jpg"])


class MediaType(unittest.TestCase):
    def test_detected_from_the_bytes(self):
        self.assertEqual(js.image_media_type(jpg("x")), "image/jpeg")
        self.assertEqual(js.image_media_type(make_png(2, 2)), "image/png")

    def test_chat_body_sends_each_image_with_its_media_type(self):
        be = judge.Backend.__new__(judge.Backend)
        png, frame = make_png(2, 2), jpg("0")
        body = be.chat_body(judge.ModelSpec("a/b", "a", 1, 3), "SYS", "USER", 100, images=[png, frame])
        self.assertEqual(body["messages"][1]["content"], [
            {"type": "text", "text": "USER"},
            {"type": "image_url", "image_url": {"url": data_url("image/png", png)}},
            {"type": "image_url", "image_url": {"url": data_url("image/jpeg", frame)}}])


class Estimate(unittest.TestCase):
    """WM-4: judge.py's estimate counted no image (Judge.estimate took prep's input_tokens_est only); 1.9.0 adds
    IMAGE_TOKENS_ESTIMATE prompt tokens per image sent, for a model marked images only."""
    PRICING = {"prompt": "0.000001", "completion": "0.000004"}

    class B:
        max_tokens = 1024

    def spec(self, listed=True, images=False):
        m = judge.ModelSpec("u/x" if not listed else "a/1", "a", None if not listed else 1, 5, listed=listed, images=images)
        m.pricing = dict(self.PRICING)
        return m

    def test_a_model_marked_images_counts_each_image(self):
        j, pl = judge.Judge(self.B(), []), judge.price_list()
        prep = {"detail": {"input_tokens_est": 1000}, "input": "x"}
        self.assertEqual(j.estimate(self.spec(images=True), prep, pl, images=2),
                         judge.estimate_credits(self.PRICING, 1000 + 2 * 1500, 1024, min_run=10, run_fee=0))
        self.assertEqual(j.estimate(self.spec(listed=False, images=True), prep, pl, images=2),
                         judge.estimate_credits(self.PRICING, 4000, 1024))
        self.assertEqual(j.estimate(self.spec(images=True), prep, pl, images=0), 11, "no image: as before")
        self.assertEqual(j.estimate(self.spec(images=True), prep, pl), 11)

    def test_a_model_not_marked_images_is_as_before(self):
        j, pl = judge.Judge(self.B(), []), judge.price_list()
        prep = {"detail": {"input_tokens_est": 1000}, "input": "x"}
        self.assertEqual(j.estimate(self.spec(), prep, pl, images=2), 11)
        self.assertEqual(j.estimate(self.spec(listed=False), prep, pl, images=2), 13)

    def test_run_refuses_over_cap_when_the_images_push_it_over(self):
        j, pl = judge.Judge(self.B(), []), judge.price_list()
        objs = [(b"<html><body><p>Total downloads: 48213</p></body></html>", "text/html")]
        prep = js.prepare("The widget has 48213 downloads.", True, [judge.item_of(o) for o in objs])
        spec = self.spec(listed=False, images=True)
        e0, e2 = j.estimate(spec, prep, pl), j.estimate(spec, prep, pl, images=2)
        self.assertGreater(e2, e0)
        out = j.run("The widget has 48213 downloads.", True, objs, 1, 1, selection=[spec], max_credits=e0, pl=pl,
                    images=[jpg("0"), jpg("1")])
        self.assertEqual(out["over_cap"], {"model": "u/x", "estimate": e2, "cap": e0})


# integration ------------------------------------------------------------------------------------------------------------

UV = "https://videos.example/talk.webm"
UP = "https://stats.example/widget"
HTML = b"<html><body><h1>Downloads</h1><p>Total downloads: 48213</p></body></html>"
LOADED = {"settled_by": "network-idle", "settle_ms": 900}
STATEMENT = "The product is covered for two years under its guarantee."
KEY = "dev-key-a-0123456789abcdef"


class _Witness(unittest.TestCase):
    models = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3, "images": True},
              {"id": "beta/judge-2", "vendor": "beta", "price_factor": 1, "timeout": 3}]

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-frames-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(self.models))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s, self.ff, _ = stack(judge=judge.from_env(env))
        visible = fm.visible_of(VIDEO_TRANSCRIPT)
        for mid in ("acme/judge-1", "beta/judge-2"):
            self.fake.script(mid, fm.answer("judged-supports",
                                            [fm.quote(0, visible, "The widget ships with a two-year warranty.")]))

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fake.close()

    def observe(self, url, capture="video"):
        code, obs, _ = self.s.call("POST", "/v1/observe", {"url": url, "capture": capture, "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, obs)
        return {"slot": "evidence", "kind": "observation", "id": obs["observation_id"]}

    def call(self, items, **opts):
        return self.s.witness_call(request(claim("judge.supports", {}, True, STATEMENT), items, "public", **opts), key=KEY)

    @staticmethod
    def images_in(req):
        content = req["body"]["messages"][1]["content"]
        return [] if isinstance(content, str) else [p["image_url"]["url"] for p in content if p["type"] == "image_url"]

    def by_model(self):
        return {r["body"]["model"]: r for r in self.fake.chat_requests()}


class VideoRecord(_Witness):
    def test_the_image_model_sees_the_frames_and_the_record_says_so(self):
        f = frames([0, 10, 20])
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UV)], screenshot=True, models={"count": 2})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        names = ["frame-000000.jpg", "frame-000010.jpg", "frame-000020.jpg"]
        bm = self.by_model()
        self.assertEqual(self.images_in(bm["acme/judge-1"]), [data_url("image/jpeg", f[n]) for n in names])
        self.assertEqual(self.images_in(bm["beta/judge-2"]), [], "a model not marked images gets the text only")
        self.assertEqual(p["judgment"]["screenshot"], {
            "items": [{"source": 0, "sha256": hashlib.sha256(f[n]).hexdigest(), "frame": n, "second": int(n[6:12])}
                      for n in names],
            "models": ["acme/judge-1"]})
        self.assertIs(p["options_used"]["screenshot"], True)
        self.assertEqual(p["method"]["version"], "1.12.0")
        self.assertEqual(p["outcome"], "SUPPORTED")  # quotes are still verified against the transcript

    def test_at_most_eight_evenly_spaced_and_sha256_of_the_bytes_sent(self):
        secs = [i * 10 for i in range(20)]
        self.ff.set(UV, video(frame_files=frames(secs)))
        code, out, _ = self.call([self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        sent = self.images_in(self.fake.chat_requests()[0])
        self.assertEqual(len(sent), 8)
        items = p["judgment"]["screenshot"]["items"]
        self.assertEqual([i["second"] for i in items], [0, 30, 50, 80, 110, 140, 160, 190])
        for url, item in zip(sent, items):
            self.assertTrue(url.startswith("data:image/jpeg;base64,"))
            self.assertEqual(hashlib.sha256(base64.b64decode(url.split(",", 1)[1])).hexdigest(), item["sha256"])

    def test_a_frame_that_is_not_a_jpeg_is_not_sent(self):
        f = frames([0, 10])
        f["frame-000010.jpg"] = b"GIF89a not a jpeg"
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        items = payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"]["items"]
        self.assertEqual([i["frame"] for i in items], ["frame-000000.jpg"])
        self.assertEqual(len(self.images_in(self.fake.chat_requests()[0])), 1)

    def test_an_audio_only_video_sends_nothing(self):
        self.ff.set(UV, video(frames=0))
        code, out, _ = self.call([self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        self.assertEqual(payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"], {"items": [], "models": []})
        self.assertEqual(self.images_in(self.fake.chat_requests()[0]), [])

    def test_frames_of_an_observation_without_video_are_not_sent(self):
        # the fetcher's video block was malformed and dropped: the observation does not say it is a video capture
        self.ff.set(UV, video(frame_files=frames([0, 10]), block=None))
        code, out, _ = self.call([self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        self.assertEqual(payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"], {"items": [], "models": []})

    def test_without_the_option_nothing_is_sent(self):
        self.ff.set(UV, video())
        code, out, _ = self.call([self.observe(UV)], models={"count": 2})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertTrue(all(isinstance(r["body"]["messages"][1]["content"], str) for r in self.fake.chat_requests()))
        self.assertNotIn("screenshot", p["judgment"])
        self.assertNotIn("screenshot", p["options_used"])

    def test_the_cascade_is_still_refused(self):
        self.ff.set(UV, video())
        code, out, _ = self.call([self.observe(UV)], screenshot=True, cascade=True)
        self.assertEqual((code, out["error"]), (422, "invalid-options"))

    def test_versions(self):
        self.assertEqual(js.VERSION, "1.12.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.26.0")


class MixedRecord(_Witness):
    def test_screenshot_then_frames_in_evidence_order_each_with_its_media_type(self):
        png = make_png(16, 40)
        self.ff.set(UP, page(HTML, render=LOADED, screenshot=png))
        f = frames([0, 10])
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UP, "page"), self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(self.images_in(self.by_model()["acme/judge-1"]),
                         [data_url("image/png", png), data_url("image/jpeg", f["frame-000000.jpg"]),
                          data_url("image/jpeg", f["frame-000010.jpg"])])
        self.assertEqual(p["judgment"]["screenshot"]["items"], [
            {"source": 0, "sha256": hashlib.sha256(png).hexdigest(), "rows": 40},
            {"source": 1, "sha256": hashlib.sha256(f["frame-000000.jpg"]).hexdigest(), "frame": "frame-000000.jpg",
             "second": 0},
            {"source": 1, "sha256": hashlib.sha256(f["frame-000010.jpg"]).hexdigest(), "frame": "frame-000010.jpg",
             "second": 10}])
        self.assertEqual(p["judgment"]["screenshot"]["models"], ["acme/judge-1"])


# judge.supports 1.10.0 (trilix's review of #39): a frame must be a whole JPEG of a minimum size; each image is labelled ----

class WholeFrame(unittest.TestCase):
    """1.10.0: a frame is sent only if it starts FF D8 FF, ENDS FF D9, and is VIDEO_FRAME_MIN_BYTES (1000) to
    VIDEO_FRAME_MAX_BYTES (1,000,000) bytes; a failing file is skipped and does not count toward VIDEO_FRAMES_MAX."""

    def test_min_bytes_constant(self):
        self.assertEqual(getattr(js, "VIDEO_FRAME_MIN_BYTES", None), 1000)

    def test_a_frame_without_the_end_marker_is_skipped(self):
        cut = jpg("0")[:-2] + b"xx"  # a truncated JPEG: right start, right size, no FF D9
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": cut}), [])
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": jpg("0")[:-1]}), [], "a half end marker")

    def test_a_frame_below_the_minimum_is_skipped_and_the_minimum_is_sent(self):
        small, edge = jpg("a", 999), jpg("b", 1000)
        self.assertEqual((len(small), len(edge)), (999, 1000))
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": small}), [])
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": edge}), [(edge, "frame-000000.jpg", 0)])

    def test_the_old_tiny_frame_is_no_longer_sent(self):
        self.assertEqual(js.frames_for_model({"frame-000000.jpg": JPEG + b"\xe0 frame 0" + EOI}), [])

    def test_skipped_frames_do_not_count(self):
        f = frames(range(11))
        f["frame-000001.jpg"] = jpg("1")[:-2]  # no end marker
        f["frame-000002.jpg"] = jpg("2", 500)  # too small
        f["frame-000003.jpg"] = b"\x89PNG\r\n\x1a\n" + b"x" * 1200 + EOI  # not a JPEG start
        got = [s for _, _, s in js.frames_for_model(f)]
        self.assertEqual(got, [0, 4, 5, 6, 7, 8, 9, 10], "8 good frames left, all sent")


class Labels(unittest.TestCase):
    """1.10.0: every image sent to a model is immediately preceded, in the same user message, by a text part naming it:
    `evidence N, video frame at M:SS` or `evidence N, screenshot`, N the number the prompt gives that evidence item."""

    def test_label_text(self):
        self.assertTrue(hasattr(js, "image_label"), "judge_supports.image_label(source, second=None) builds the label")
        self.assertEqual(js.image_label(0, 0), "evidence 0, video frame at 0:00")
        self.assertEqual(js.image_label(1, 75), "evidence 1, video frame at 1:15")
        self.assertEqual(js.image_label(2, 600), "evidence 2, video frame at 10:00")
        self.assertEqual(js.image_label(0, 9), "evidence 0, video frame at 0:09")
        self.assertEqual(js.image_label(4, 3725), "evidence 4, video frame at 62:05")
        self.assertEqual(js.image_label(3), "evidence 3, screenshot")
        self.assertEqual(js.image_label(3, None), "evidence 3, screenshot")

    def test_chat_body_puts_each_label_right_before_its_image(self):
        be = judge.Backend.__new__(judge.Backend)
        png, frame = make_png(2, 2), jpg("0")
        try:
            body = be.chat_body(judge.ModelSpec("a/b", "a", 1, 3), "SYS", "USER", 100,
                                images=[("evidence 0, screenshot", png), ("evidence 1, video frame at 0:10", frame)])
        except TypeError as e:
            self.fail(f"chat_body does not take (label, image bytes) pairs: {e}")
        self.assertEqual(body["messages"][1]["content"], [
            {"type": "text", "text": "USER"},
            {"type": "text", "text": "evidence 0, screenshot"},
            {"type": "image_url", "image_url": {"url": data_url("image/png", png)}},
            {"type": "text", "text": "evidence 1, video frame at 0:10"},
            {"type": "image_url", "image_url": {"url": data_url("image/jpeg", frame)}}])

    def test_chat_body_without_images_is_as_before(self):
        be = judge.Backend.__new__(judge.Backend)
        self.assertEqual(be.chat_body(judge.ModelSpec("a/b", "a", 1, 3), "SYS", "USER", 100)["messages"][1]["content"], "USER")


def parts_of(req):
    """The user message's parts as (type, text or data URL)."""
    content = req["body"]["messages"][1]["content"]
    if isinstance(content, str):
        return content
    return [(p["type"], p["text"] if p["type"] == "text" else p["image_url"]["url"]) for p in content]


class LabelledRecord(_Witness):
    def test_each_frame_is_labelled_with_its_evidence_number_and_time(self):
        f = frames([0, 10, 75])
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UV)], screenshot=True, models={"count": 2})
        self.assertEqual(code, 200, out)
        bm = self.by_model()
        parts = parts_of(bm["acme/judge-1"])
        self.assertEqual(parts[0][0], "text")
        self.assertIn("EVIDENCE 0 chars=", parts[0][1], "the prompt numbers the evidence from 0")
        self.assertEqual(parts[1:], [
            ("text", "evidence 0, video frame at 0:00"), ("image_url", data_url("image/jpeg", f["frame-000000.jpg"])),
            ("text", "evidence 0, video frame at 0:10"), ("image_url", data_url("image/jpeg", f["frame-000010.jpg"])),
            ("text", "evidence 0, video frame at 1:15"), ("image_url", data_url("image/jpeg", f["frame-000075.jpg"]))])
        self.assertIsInstance(parts_of(bm["beta/judge-2"]), str, "a model not marked images: the text only, no label")
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["judgment"]["screenshot"]["items"], [
            {"source": 0, "sha256": hashlib.sha256(f[n]).hexdigest(), "frame": n, "second": int(n[6:12])}
            for n in ("frame-000000.jpg", "frame-000010.jpg", "frame-000075.jpg")], "the items are 1.9.0's")
        self.assertEqual(p["method"]["version"], "1.12.0")

    def test_screenshot_and_frames_labelled_with_the_prompts_evidence_numbers(self):
        png = make_png(16, 40)
        self.ff.set(UP, page(HTML, render=LOADED, screenshot=png))
        f = frames([0, 10])
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UP, "page"), self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        req = self.by_model()["acme/judge-1"]
        parts = parts_of(req)
        user = parts[0][1]
        self.assertIn("EVIDENCE 0 chars=", user)
        self.assertIn(js.datamark("Total downloads: 48213"), user.split("EVIDENCE 1 chars=")[0], "evidence 0 is the page")
        self.assertIn("EVIDENCE 1 chars=", user)
        self.assertEqual(parts[1:], [
            ("text", "evidence 0, screenshot"), ("image_url", data_url("image/png", png)),
            ("text", "evidence 1, video frame at 0:00"), ("image_url", data_url("image/jpeg", f["frame-000000.jpg"])),
            ("text", "evidence 1, video frame at 0:10"), ("image_url", data_url("image/jpeg", f["frame-000010.jpg"]))])
        # the labels are reproducible from the record: each item's source and second give its label
        items = payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"]["items"]
        labels = [t for (k, t) in parts[1:] if k == "text"]
        self.assertEqual(labels, [js.image_label(i["source"], i.get("second")) for i in items])

    def test_a_truncated_frame_is_not_sent(self):
        f = frames([0, 10])
        f["frame-000010.jpg"] = f["frame-000010.jpg"][:-2]  # the capture was cut before the end marker
        self.ff.set(UV, video(frame_files=f))
        code, out, _ = self.call([self.observe(UV)], screenshot=True)
        self.assertEqual(code, 200, out)
        items = payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"]["items"]
        self.assertEqual([i["frame"] for i in items], ["frame-000000.jpg"])
        self.assertEqual(parts_of(self.fake.chat_requests()[0])[1:], [
            ("text", "evidence 0, video frame at 0:00"), ("image_url", data_url("image/jpeg", f["frame-000000.jpg"]))])

    def test_no_image_the_request_is_text_only(self):
        self.ff.set(UV, video(frames=0))
        code, out, _ = self.call([self.observe(UV)], screenshot=True, models={"count": 2})
        self.assertEqual(code, 200, out)
        self.assertTrue(all(isinstance(parts_of(r), str) for r in self.fake.chat_requests()))


if __name__ == "__main__":
    unittest.main()
