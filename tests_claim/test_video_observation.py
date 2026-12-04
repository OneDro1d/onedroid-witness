"""The witness watches a video (brief witness-render-video-2026-12-04, part 4): `capture: video` observations.

The fetcher's video capture answers transcript.txt ([hh:mm:ss] text, one line per segment), the frames (frame-000010.jpg = second
10), info.json and manifest.video {media_sha256, media_bytes, duration_s, frame_interval_s, frames, transcriber {engine, model,
model_sha256}}. The witness:
- makes text.canonical.txt = canon/1 of the transcript (plain text), so every method that reads an observation's text reads it;
- signs `video` into the observation (exact keys, validated like part 1's `render`: optional, absent on every other capture, a
  malformed one dropped, the signer refuses a bad one);
- takes `POST /v1/observe {url, capture: "video"}` and url evidence `{kind: "url", url, capture: "video"}`;
- answers a YouTube URL (youtube.com, www./m./music.youtube.com, youtu.be) without calling the fetcher: a witness-owned Apify key
  would be needed (a spend item, not built): observe 422 method-not-applicable, a claim CANNOT_WITNESS method-not-applicable with
  detail.note "youtube-needs-witness-apify-key";
- waits for a video capture as long as FETCHER_VIDEO_TIMEOUT_S says (the client timeout), not the page's 45 s.
judge.supports needs no change: it reads the transcript as any observation's text.
"""
import hashlib
import json
import pathlib
import tempfile
import unittest
import urllib.request
from unittest import mock

from claim_witness import canon, fetcher, judge, observation, schemas
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.fakefetch import VIDEO_TRANSCRIPT, build_capture, iso, page, stack, url_item, video, video_block
from tests_claim.helpers import claim, obj_item, payload_of, request

U = "https://videos.example/talk.webm"
KEY = "dev-key-a-0123456789abcdef"
YOUTUBE = ("https://youtube.com/watch?v=abc", "https://www.youtube.com/watch?v=abc", "https://m.youtube.com/watch?v=abc",
           "https://music.youtube.com/watch?v=abc", "https://youtu.be/abc",
           # trilix's review of #35: every host yt-dlp's YouTube extractor takes, by suffix
           "https://www.youtube-nocookie.com/embed/x", "https://youtube-nocookie.com/embed/x", "https://gaming.youtube.com/watch?v=x",
           # trilix's review of #38: hosts yt-dlp's YouTube extractor also takes
           "https://www.youtubekids.com/watch?v=x", "https://youtubekids.com/watch?v=x", "https://youtube.googleapis.com/v/x")
# a page that embeds a YouTube player: the typed host is not YouTube, the fetcher finds out from yt-dlp's metadata
EMBED = "https://blog.example/post-with-a-youtube-player"
RESOLVED_YOUTUBE = "youtube-needs-witness-apify-key: yt-dlp resolved this URL to YouTube (extractor Youtube)"


def pred_of(spec, visibility="public", clock=None):
    clock = clock or h.Clock()
    manifest, files = build_capture(U, spec, iso(clock()))
    return observation.from_capture(manifest, files, visibility)


class FromCapture(unittest.TestCase):
    def test_text_canonical_is_the_transcript(self):
        pred, out = pred_of(video())
        self.assertEqual(out["text.canonical.txt"], canon.canon1(VIDEO_TRANSCRIPT, "text/plain").encode("utf-8"))
        self.assertIn(b"[00:00:04] The widget ships with a two-year warranty.", out["text.canonical.txt"])
        names = [f["name"] for f in pred["files"]]
        self.assertEqual(names[:2], ["transcript.txt", "info.json"])
        self.assertIn("frame-000020.jpg", names)
        self.assertEqual(names[-1], "text.canonical.txt")
        for absent in ("rendered.html", "response.body", "screenshot.png", "capture.wacz"):
            self.assertNotIn(absent, names)

    def test_video_is_signed_into_the_predicate(self):
        pred, _ = pred_of(video(frames=4))
        self.assertEqual(pred["video"], video_block(frames=4))
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS) | {"video"})
        self.assertNotIn("render", pred)
        stmt, _ = observation.statement(pred)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_a_page_capture_has_no_video(self):
        manifest, files = build_capture(U, page(), iso(h.Clock()()))
        pred, _ = observation.from_capture(manifest, files, "public")
        self.assertNotIn("video", pred)
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS))

    def test_a_malformed_video_from_the_fetcher_is_dropped_not_signed(self):
        t = video_block()["transcriber"]
        for bad in (video_block(extra=1), video_block(duration_s=1.5), video_block(media_bytes=-1),
                    video_block(frames=True), video_block(media_sha256="E" * 64), video_block(media_sha256="e" * 63),
                    video_block(frame_interval_s=0), video_block(frame_interval_s=31),
                    video_block(transcriber=dict(t, engine="openai")), video_block(transcriber=dict(t, model_sha256="x")),
                    video_block(transcriber=dict(t, extra="y")), video_block(transcriber={"engine": "whisper.cpp"}),
                    video_block(transcriber=dict(t, model="m" * 200)), "video", None):
            pred, out = pred_of(video(block=bad))
            self.assertNotIn("video", pred, bad)
            # the transcript is still the observation's text
            self.assertIn(b"two-year warranty", out["text.canonical.txt"])

    def test_schema_refuses_a_bad_video(self):
        pred, _ = pred_of(video())
        t = video_block()["transcriber"]
        for bad in (video_block(extra=1), video_block(frames=-1), video_block(duration_s="65"),
                    video_block(transcriber=dict(t, engine="other")), video_block(transcriber=dict(t, model_sha256="z" * 64)),
                    video_block(frame_interval_s=45), None, "video"):
            stmt, _ = observation.statement(dict(pred, video=bad))  # a correct subject digest over the bad predicate
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_private_body_carries_video(self):
        pred, _ = pred_of(video(), "private")
        stmt, disclosure = observation.statement(pred, salt=bytes(16))
        self.assertEqual(disclosure["body"]["video"], video_block())
        self.assertNotIn("video", stmt["predicate"])


class Client(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-vid-"))
        (self.dir / "secret").write_text("s3cret\n")

    def client(self, **env):
        return fetcher.FetcherClient.from_env(dict({"FETCHER_URL": "http://127.0.0.1:9", "FETCHER_SECRET_FILE":
                                                    str(self.dir / "secret")}, **env))

    def test_video_timeout_follows_fetcher_video_timeout_s(self):
        self.assertEqual(self.client().video_timeout, 240 + fetcher.VIDEO_TIMEOUT_SLACK_S)
        self.assertEqual(self.client(FETCHER_VIDEO_TIMEOUT_S="100").video_timeout, 100 + fetcher.VIDEO_TIMEOUT_SLACK_S)
        self.assertEqual(self.client().timeout, 45, "the page and post timeout is unchanged")

    def test_a_video_capture_waits_with_the_video_timeout(self):
        c = self.client(FETCHER_VIDEO_TIMEOUT_S="100")
        seen = []

        def fake_urlopen(req, timeout):
            seen.append((json.loads(req.data)["capture"], timeout))
            raise TimeoutError()

        with mock.patch.object(fetcher.urllib.request, "urlopen", fake_urlopen):
            for kind in ("video", "page"):
                with self.assertRaises(fetcher.FetchFailed):
                    c.capture(U, kind)
        self.assertEqual(seen, [("video", 100 + fetcher.VIDEO_TIMEOUT_SLACK_S), ("page", 45)])

    def test_youtube_hosts(self):
        for u in YOUTUBE + ("http://WWW.YOUTUBE.COM/shorts/x",):
            self.assertTrue(fetcher.needs_witness_apify_key(u), u)
        for u in (U, "https://notyoutube.com/x", "https://youtube.com.evil.example/x", "https://vimeo.com/1",
                  "https://evilyoutube.com/x", "https://youtube-nocookie.com.evil.example/x", "https://notyoutu.be/x", EMBED,
                  "https://notyoutubekids.com/x", "https://storage.googleapis.com/x", "https://googleapis.com/x"):
            self.assertFalse(fetcher.needs_witness_apify_key(u), u)
        self.assertEqual(fetcher.YOUTUBE_NOTE, "youtube-needs-witness-apify-key")


class Api(unittest.TestCase):
    def setUp(self):
        self.s, self.ff, _ = stack()

    def tearDown(self):
        self.s.close()
        self.ff.close()

    def test_observe_a_video(self):
        self.ff.set(U, video())
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": U, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertEqual([(c["url"], c["capture"]) for c in self.ff.calls], [(U, "video")])
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["video"], video_block())
        schemas.check(schemas.OBSERVATION_TYPE, payload_of(out["envelope"]))
        names = [f["name"] for f in p["files"]]
        self.assertIn("transcript.txt", names)
        self.assertIn("text.canonical.txt", names)
        req = urllib.request.Request(self.s.url(f"/v1/observations/{out['observation_id']}/files/transcript.txt"),
                                     headers={"Authorization": f"Bearer {KEY}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.read(), VIDEO_TRANSCRIPT)

    def test_a_video_observation_is_not_reused_for_a_page(self):
        self.ff.set(U, video())
        self.s.call("POST", "/v1/observe", {"url": U, "capture": "video", "visibility": "public"}, key=KEY)
        self.ff.set(U, page())
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": U, "visibility": "public", "max_age": 3600}, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertFalse(out["reused"])
        self.assertNotIn("video", payload_of(out["envelope"])["predicate"])

    def test_observe_youtube_is_method_not_applicable_without_a_fetch(self):
        for u in YOUTUBE:
            code, out, _ = self.s.call("POST", "/v1/observe", {"url": u, "capture": "video", "visibility": "public"}, key=KEY)
            self.assertEqual((code, out["error"]), (422, "method-not-applicable"), u)
            self.assertEqual(out["detail"], "youtube-needs-witness-apify-key")
        self.assertEqual(self.ff.calls, [])

    def test_observe_checks_capture(self):
        for body in ({"url": U, "capture": "movie"}, {"url": U, "capture": "video", "handle": "a.example"}):
            code, out, _ = self.s.call("POST", "/v1/observe", body, key=KEY)
            self.assertEqual((code, out["error"]), (422, "invalid-request"), body)
        self.assertEqual(self.ff.calls, [])

    def test_url_evidence_with_capture_video(self):
        self.ff.set(U, video())
        transcript = canon.canon1(VIDEO_TRANSCRIPT, "text/plain").encode("utf-8")
        body = request(claim("match.text", {}, True), [obj_item("submitted", transcript), url_item(U, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("match", "SUPPORTED"))
        ev = [e for e in p["evidence"] if e["kind"] == "url"][0]
        self.assertEqual(ev["capture"], "video")
        self.assertEqual(len(ev["observations"]), 1)
        self.assertEqual([(c["url"], c["capture"]) for c in self.ff.calls], [(U, "video")])

    def test_url_evidence_youtube_is_cannot_witness_without_a_fetch(self):
        for u in YOUTUBE:
            body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(u, capture="video")])
            code, out, _ = self.s.witness_call(body, key=KEY)
            self.assertEqual(code, 200, out)
            p = payload_of(out["envelope"])["predicate"]
            self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "method-not-applicable", "CANNOT_WITNESS"), u)
            self.assertEqual(p["detail"], {"note": "youtube-needs-witness-apify-key"})
            self.assertEqual([e for e in p["evidence"] if e["kind"] == "url"][0]["observations"], [])
            self.assertEqual(out["price"]["fresh_observations"], 0)
        self.assertEqual(self.ff.calls, [])

    def test_observe_a_url_the_fetcher_resolved_to_youtube_is_method_not_applicable(self):
        # trilix's review of #35: the fetcher refuses after yt-dlp's metadata names YouTube (bad-request, the note first)
        from tests_claim.fakefetch import error
        self.ff.set(EMBED, error("bad-request", RESOLVED_YOUTUBE))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": EMBED, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual((code, out["error"], out["detail"]), (422, "method-not-applicable", "youtube-needs-witness-apify-key"))

    def test_url_evidence_the_fetcher_resolved_to_youtube_is_cannot_witness_method_not_applicable(self):
        from tests_claim.fakefetch import error
        self.ff.set(EMBED, error("bad-request", RESOLVED_YOUTUBE))
        body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(EMBED, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "method-not-applicable", "CANNOT_WITNESS"))
        self.assertEqual(p["detail"], {"note": "youtube-needs-witness-apify-key"})
        self.assertEqual([e for e in p["evidence"] if e["kind"] == "url"][0]["observations"], [])

    def test_another_bad_request_is_still_blocked(self):
        from tests_claim.fakefetch import error
        self.ff.set(EMBED, error("bad-request", "capture must be 'page', 'post' or 'video'"))
        body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(EMBED, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertEqual(payload_of(out["envelope"])["predicate"]["reason"], "blocked")

    def test_post_by_author_does_not_take_capture_video(self):
        body = request(claim("post.by-author", {"handle": "bsky.app"}),
                       [url_item("https://bsky.app/profile/bsky.app/post/3n2opitxdyc2j", slot="post", capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual((code, out["error"]), (422, "invalid-evidence"))


class Judge(unittest.TestCase):
    """judge.supports reads the transcript as any observation's text: a claim quoting a sentence the video says is SUPPORTED."""

    models = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3},
              {"id": "beta/judge-2", "vendor": "beta", "price_factor": 1, "timeout": 3}]

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-vjudge-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(self.models))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s, self.ff, _ = stack(judge=judge.from_env(env))

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fake.close()

    def test_a_sentence_the_video_says_is_supported(self):
        self.ff.set(U, video())
        code, obs, _ = self.s.call("POST", "/v1/observe", {"url": U, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, obs)
        visible = fm.visible_of(VIDEO_TRANSCRIPT)
        for mid in ("acme/judge-1", "beta/judge-2"):
            self.fake.script(mid, fm.answer("judged-supports",
                                            [fm.quote(0, visible, "The widget ships with a two-year warranty.")]))
        item = {"slot": "evidence", "kind": "observation", "id": obs["observation_id"]}
        # a paraphrase: a statement that repeats the transcript's words is the judge's self-reference case, not this one
        body = request(claim("judge.supports", {}, True, "The product is covered for two years under its guarantee."), [item],
                       "public", models={"count": 2})
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertNotIn("page_not_loaded", p["detail"])
        sent = self.fake.chat_requests()[0]["body"]["messages"][1]["content"]
        sent = (sent if isinstance(sent, str) else json.dumps(sent)).replace("ˆ", " ")  # the input marks spaces with ˆ
        self.assertIn("[00:00:04] The widget ships with a two-year warranty.", sent)
        self.assertEqual(hashlib.sha256(visible.encode()).hexdigest(),
                         hashlib.sha256(canon.canon1(VIDEO_TRANSCRIPT, "text/plain").encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
