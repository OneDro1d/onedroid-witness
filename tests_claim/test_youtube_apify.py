"""D125 (trilix, Michal "D125 - A"): a YouTube video is watched through Apify with the witness's own Apify key.

- WITNESS_APIFY_TOKEN_FILE set: a `capture: video` of a YouTube URL starts ONE run of streamers/youtube-video-downloader
  (maxItems=1, maxTotalChargeUsd = the configured cap clamped to 0.50-3.00, the token only in the Authorization header), then
  the fetcher captures the file the run returns like any public video. The observation names the YouTube URL as
  requested_url, the file (no query string) as final_url, and video.via {service "apify", actor, run_id}.
- The answer has a `video-download` price line: the run's usageTotalUsd, read until two reads agree, 1 credit per US$0.001
  rounded up; also on own key (the run is OneDroid's money). A charge that cannot be read is 0 credits, and the line says so.
- A capped run (no file, charge at the cap) is CANNOT_WITNESS too-large, fetch_error apify-capped; a failed run
  CANNOT_WITNESS unreachable, fetch_error apify-failed; the run's charge is still a price line.
- A URL that is not YouTube never calls Apify. Reusing an observation starts no run. Without the token file: today's answer
  (method-not-applicable, youtube-needs-witness-apify-key), no run.
"""
import http.server
import json
import os
import tempfile
import threading
import unittest
import urllib.parse

from claim_witness import apify, observation, schemas
from claim_witness.__main__ import run_api  # noqa: F401  (the env wiring is imported, so a broken import fails here)
from tests_claim.fakefetch import stack, url_item, video, video_block
from tests_claim.helpers import claim, obj_item, payload_of, request

KEY = "dev-key-a-0123456789abcdef"
TOKEN = "apify_api_TESTTOKEN0123456789"
YT = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
FILE = "https://api.apify.com/v2/key-value-stores/KVS1/records/dQw4w9WgXcQ.mp4"
U = "https://videos.example/talk.webm"
ACTOR_PATH = "/v2/acts/streamers~youtube-video-downloader/runs"


class FakeApify:
    """An Apify API in a thread. Scenario: statuses (the run's status on each GET, the last one repeats), usage (the
    usageTotalUsd on each GET after the run ended, the last repeats; None = the view carries none), item (the dataset item, or
    None for an empty dataset), start_status (the POST answer)."""

    def __init__(self, statuses=("SUCCEEDED",), usage=(0.0123, 0.0123), item=None, start_status=201, message=""):
        self.statuses, self.usage, self.start_status, self.message = list(statuses), list(usage), start_status, message
        self.item = {"id": "dQw4w9WgXcQ", "downloadedFileUrl": FILE, "durationSeconds": 42} if item is None else item
        self.calls, self.gets = [], 0
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, doc):
                raw = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _record(self, body=None):
                u = urllib.parse.urlsplit(self.path)
                fake.calls.append({"method": self.command, "path": u.path, "query": dict(urllib.parse.parse_qsl(u.query)),
                                   "auth": self.headers.get("Authorization"), "body": body, "raw_path": self.path})
                return u.path

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                path = self._record(body)
                if path == ACTOR_PATH:
                    if fake.start_status != 201:
                        return self._send(fake.start_status, {"error": {"type": "invalid-input", "message": "no"}})
                    return self._send(201, {"data": {"id": "RUN1", "status": "READY", "defaultDatasetId": "DS1"}})
                if path == "/v2/actor-runs/RUN1/abort":
                    return self._send(200, {"data": {"id": "RUN1", "status": "ABORTED"}})
                self._send(404, {})

            def do_GET(self):
                path = self._record()
                if path == "/v2/actor-runs/RUN1":
                    i = fake.gets
                    fake.gets += 1
                    status = fake.statuses[min(i, len(fake.statuses) - 1)]
                    data = {"id": "RUN1", "status": status, "defaultDatasetId": "DS1", "statusMessage": fake.message}
                    if status in apify.TERMINAL:
                        k = sum(1 for s in fake.statuses[:i] if s in apify.TERMINAL)
                        u = fake.usage[min(k, len(fake.usage) - 1)] if fake.usage else None
                        if u is not None:  # None: the run view carries no usage
                            data["usageTotalUsd"] = u
                    return self._send(200, {"data": data})
                if path == "/v2/datasets/DS1/items":
                    return self._send(200, [fake.item] if fake.item else [])
                self._send(404, {})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def client(self, **kw):
        kw.setdefault("sleep", lambda s: None)
        kw.setdefault("settle_s", 30)
        clock = [0.0]

        def sleep(s, _orig=kw.pop("sleep")):
            clock[0] += s
            _orig(s)
        return apify.ApifyYouTube(TOKEN, base_url=self.url, sleep=sleep, monotonic=lambda: clock[0], **kw)

    def starts(self):
        return [c for c in self.calls if c["method"] == "POST" and c["path"] == ACTOR_PATH]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Client(unittest.TestCase):
    fa = None

    def tearDown(self):
        if self.fa is not None:
            self.fa.close()

    def test_one_run_capped_with_the_token_in_the_header_only(self):
        self.fa = FakeApify()
        got = self.fa.client().download(YT)
        self.assertEqual(got["file_url"], FILE)
        (start,) = self.fa.starts()
        self.assertEqual(start["query"]["maxItems"], "1")
        self.assertEqual(start["query"]["maxTotalChargeUsd"], "0.50")
        self.assertEqual(start["auth"], f"Bearer {TOKEN}")
        self.assertEqual(start["body"]["videos"], [{"url": YT}])
        self.assertEqual((start["body"]["preferredQuality"], start["body"]["preferredFormat"]), ("144p", "mp4"))
        for c in self.fa.calls:
            self.assertNotIn(TOKEN, c["raw_path"])
            self.assertEqual(c["auth"], f"Bearer {TOKEN}")
        self.assertNotIn(TOKEN, repr(self.fa.client()))

    def test_cap_is_clamped_between_050_and_3(self):
        self.fa = FakeApify()
        for given, sent in ((None, "0.50"), ("0.1", "0.50"), ("1.25", "1.25"), ("10", "3.00"), ("junk", "0.50")):
            self.fa.calls.clear()
            self.fa.gets = 0
            self.fa.client(max_charge_usd=given).download(YT)
            self.assertEqual(self.fa.starts()[0]["query"]["maxTotalChargeUsd"], sent, given)

    def test_charge_is_the_settled_usage_rounded_up_to_credits(self):
        self.fa = FakeApify(statuses=("RUNNING", "SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "SUCCEEDED"),
                            usage=(0.004, 0.0123, 0.0123))
        run = self.fa.client().download(YT)["run"]
        self.assertEqual((run["charge_usd"], run["credits"], run["charge_read"], run["settled"]), (0.0123, 13, True, True))
        self.assertEqual((run["run_id"], run["actor"]), ("RUN1", "streamers/youtube-video-downloader"))

    def test_credits_of(self):
        self.assertEqual([apify.credits_of(x) for x in (0, 0.001, 0.0011, 0.0123, 0.5, 3)], [0, 1, 2, 13, 500, 3000])

    def test_a_charge_that_cannot_be_read_is_0_and_says_so(self):
        self.fa = FakeApify(usage=(None,))
        run = self.fa.client().download(YT)["run"]
        self.assertEqual((run["credits"], run["charge_read"]), (0, False))

    def test_a_capped_run_without_a_file(self):
        self.fa = FakeApify(usage=(0.5, 0.5), item={})
        with self.assertRaises(apify.ApifyFailed) as cm:
            self.fa.client().download(YT)
        self.assertEqual((cm.exception.code, cm.exception.reason), ("apify-capped", "too-large"))
        self.assertEqual(cm.exception.run["credits"], 500)

    def test_a_failed_run(self):
        self.fa = FakeApify(statuses=("FAILED",), usage=(0.002, 0.002), item={}, message=f"boom {TOKEN}")
        with self.assertRaises(apify.ApifyFailed) as cm:
            self.fa.client().download(YT)
        self.assertEqual((cm.exception.code, cm.exception.reason), ("apify-failed", "unreachable"))
        self.assertNotIn(TOKEN, str(cm.exception))
        self.assertEqual(cm.exception.run["credits"], 2)

    def test_a_run_that_does_not_end_is_aborted_and_timeout(self):
        self.fa = FakeApify(statuses=("RUNNING",))
        with self.assertRaises(apify.ApifyFailed) as cm:
            self.fa.client(timeout_s=10, settle_s=0).download(YT)
        self.assertEqual((cm.exception.code, cm.exception.reason), ("apify-timeout", "timeout"))
        self.assertIn("/v2/actor-runs/RUN1/abort", [c["path"] for c in self.fa.calls if c["method"] == "POST"])

    def test_a_refused_start_is_failed_with_no_run(self):
        self.fa = FakeApify(start_status=400)
        with self.assertRaises(apify.ApifyFailed) as cm:
            self.fa.client().download(YT)
        self.assertEqual(cm.exception.code, "apify-failed")
        self.assertIsNone(cm.exception.run)

    def test_a_file_that_is_not_https_apify_is_refused(self):
        self.fa = FakeApify(item={"downloadedFileUrl": "http://evil.example/x.mp4"})
        with self.assertRaises(apify.ApifyFailed) as cm:
            self.fa.client().download(YT)
        self.assertEqual(cm.exception.code, "apify-failed")

    def test_from_env(self):
        self.fa = FakeApify()
        self.assertIsNone(apify.ApifyYouTube.from_env({}))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "token")
            with open(p, "w") as f:
                f.write(TOKEN + "\n")
            a = apify.ApifyYouTube.from_env({"WITNESS_APIFY_TOKEN_FILE": p, "WITNESS_APIFY_MAX_CHARGE_USD": "2"})
            self.assertEqual(str(a.max_charge_usd), "2")
            self.assertNotIn(TOKEN, repr(a))
            # the Secret is mounted optional: no file is "not configured", an empty file stops the start
            self.assertIsNone(apify.ApifyYouTube.from_env({"WITNESS_APIFY_TOKEN_FILE": os.path.join(d, "missing")}))
            empty = os.path.join(d, "empty")
            open(empty, "w").close()
            with self.assertRaises(SystemExit):
                apify.ApifyYouTube.from_env({"WITNESS_APIFY_TOKEN_FILE": empty})


class Service(unittest.TestCase):
    def make(self, **fa):
        self.fa = FakeApify(**fa)
        self.s, self.ff, _ = stack(apify=self.fa.client())
        self.ff.set(FILE, video())
        self.ff.set(U, video())

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fa.close()

    def test_observe_youtube_through_apify(self):
        self.make()
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertEqual(len(self.fa.starts()), 1)
        self.assertEqual([(c["url"], c["capture"]) for c in self.ff.calls], [(FILE, "video")])
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["requested_url"], p["final_url"]), (YT, FILE))
        self.assertEqual(p["video"], dict(video_block(), via={"service": "apify", "actor": "streamers/youtube-video-downloader",
                                                                "run_id": "RUN1"}))
        schemas.check(schemas.OBSERVATION_TYPE, payload_of(out["envelope"]))
        self.assertEqual(out["price"]["lines"], [{"item": "observation", "credits": 5},
                                                 {"item": "video-download", "credits": 13, "cost_usd": 0.0123,
                                                  "run_id": "RUN1"}])
        self.assertEqual(out["price"]["credits"], 18)

    def test_claim_with_youtube_url_evidence(self):
        self.make()
        body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(YT, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertNotEqual(p["reason"], "method-not-applicable")
        self.assertEqual(len([e for e in p["evidence"] if e["kind"] == "url"][0]["observations"]), 1)
        self.assertIn({"item": "video-download", "credits": 13, "cost_usd": 0.0123, "run_id": "RUN1"}, out["price"]["lines"])
        self.assertEqual(out["price"]["fresh_observations"], 1)

    def test_a_capped_run_is_cannot_witness_too_large_and_still_priced(self):
        self.make(usage=(0.5, 0.5), item={})
        body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(YT, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["outcome"], p["reason"]), ("CANNOT_WITNESS", "too-large"))
        self.assertEqual(p["detail"].get("fetch_error"), "apify-capped")
        self.assertEqual(self.ff.calls, [])
        self.assertIn({"item": "video-download", "credits": 500, "cost_usd": 0.5, "run_id": "RUN1"}, out["price"]["lines"])

    def test_a_failed_run_is_cannot_witness_unreachable(self):
        self.make(statuses=("FAILED",), usage=(0.002, 0.002), item={})
        body = request(claim("match.text", {}, True), [obj_item("submitted", b"some words"), url_item(YT, capture="video")])
        code, out, _ = self.s.witness_call(body, key=KEY)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["outcome"], p["reason"]), ("CANNOT_WITNESS", "unreachable"))
        self.assertEqual(p["detail"].get("fetch_error"), "apify-failed")

    def test_observe_a_failed_run_is_422(self):
        self.make(statuses=("FAILED",), usage=(0.002, 0.002), item={})
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual((code, out["error"]), (422, "unreachable"))
        self.assertIn("apify-failed", out["detail"])

    def test_a_video_that_is_not_youtube_never_calls_apify(self):
        self.make()
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": U, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertEqual(self.fa.calls, [])
        self.assertNotIn("via", payload_of(out["envelope"])["predicate"]["video"])
        self.assertEqual([x["item"] for x in out["price"]["lines"]], ["observation"])

    def test_reuse_starts_no_run(self):
        self.make()
        self.s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public"}, key=KEY)
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public",
                                                           "max_age": 3600}, key=KEY)
        self.assertEqual(code, 200, out)
        self.assertTrue(out["reused"])
        self.assertEqual(len(self.fa.starts()), 1)
        self.assertEqual(out["price"]["lines"], [])

    def test_unread_charge_line_says_so(self):
        self.make(usage=(None,))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, out)
        line = [x for x in out["price"]["lines"] if x["item"] == "video-download"][0]
        self.assertEqual((line["credits"], line["charge_read"]), (0, False))
        self.assertIn("could not be read", line["note"])

    def test_price_list_names_the_video_download(self):
        self.make()
        code, out, _ = self.s.call("GET", "/v1/price")
        self.assertEqual(code, 200, out)
        self.assertEqual((out["video_download"]["served"], out["video_download"]["max_total_charge_usd"]), (True, 0.5))


class NoKey(unittest.TestCase):
    def test_without_the_token_youtube_is_todays_answer_and_no_run(self):
        s, ff, _ = stack()
        try:
            code, out, _ = s.call("POST", "/v1/observe", {"url": YT, "capture": "video", "visibility": "public"}, key=KEY)
            self.assertEqual((code, out["error"], out["detail"]), (422, "method-not-applicable", "youtube-needs-witness-apify-key"))
            self.assertEqual(ff.calls, [])
            code, out, _ = s.call("GET", "/v1/price")
            self.assertFalse(out["video_download"]["served"])
        finally:
            s.close()
            ff.close()


class Predicate(unittest.TestCase):
    def test_a_malformed_via_is_dropped_and_refused(self):
        good = dict(video_block(), via={"service": "apify", "actor": "a/b", "run_id": "RUN1"})
        self.assertEqual(observation.video_of(good), good)
        for bad in ({"service": "other", "actor": "a/b", "run_id": "R"}, {"service": "apify", "actor": "a b", "run_id": "R"},
                    {"service": "apify", "actor": "a/b"}, "apify"):
            self.assertIsNone(observation.video_of(dict(video_block(), via=bad)), bad)


if __name__ == "__main__":
    unittest.main()
