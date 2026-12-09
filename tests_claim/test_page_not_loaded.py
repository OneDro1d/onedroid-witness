"""Hold back on a page that did not load (brief witness-render-video-2026-12-04, part 2; judge.supports 1.7.0).

When an observation's capture ended on its settle deadline (render.settled_by "deadline", part 1), or its visible text is still
an unfilled template (template expressions such as {{ stats.downloads }}) or only a loading placeholder, judge.supports does
not judge it: the finding is null with reason page-not-loaded, outcome CANNOT_WITNESS, no model is asked and no model run is
charged (the run fee only, as every stop before a model). A page that loaded is judged as before. The decision is pure (in the
methods tarball), and the record's detail says which item and why.
"""
import hashlib
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge, schemas
from claim_witness import methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, payload_of, request

LOADED = {"settled_by": "network-idle", "settle_ms": 900}
DEADLINE = {"settled_by": "deadline", "settle_ms": 10000}
ARTICLE = ("Acme Widgets\nThe Model X widget ships with a two-year warranty.\nOrders placed before noon ship the same day. "
           "Our support team answers within one business day, and every widget is tested before it leaves the factory.")


# unit: the pure decision ----------------------------------------------------------------------------------------------

class Decision(unittest.TestCase):
    def test_loaded_page_is_not_held_back(self):
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, ARTICLE))

    def test_text_stable_page_is_not_held_back(self):
        self.assertIsNone(js.page_not_loaded({"render": {"settled_by": "text-stable", "settle_ms": 3200}}, ARTICLE))

    def test_settle_deadline_is_held_back(self):
        self.assertEqual(js.page_not_loaded({"render": DEADLINE}, ARTICLE), "settle-deadline")

    def test_open_data_fetch_zeros_are_held_back_only_by_the_deadline_label(self):
        # trilix's ask on #32 (the D106 case): a page whose numbers come from a data fetch still open at the settle cap is
        # captured over its zeros. The zeros read as a loaded page (no template, no placeholder): the render label decides.
        # The fetcher half, with a real browser: tests_fetcher/test_settle.py
        # test_open_data_fetch_past_the_cap_reaches_judge_supports_as_page_not_loaded.
        zeros = "Downloads\nTotal downloads: 0\nStars: 0"
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, zeros))
        self.assertEqual(js.page_not_loaded({"render": DEADLINE}, zeros), "settle-deadline")
        item = js.item_from_observation(zeros.encode(), None, manifest={"render": DEADLINE})
        prep = js.prepare(STATEMENT, True, [item])
        self.assertEqual(prep["stop"], "page-not-loaded")
        self.assertEqual(prep["detail"]["page_not_loaded"], [{"source": 0, "why": "settle-deadline"}])

    def test_older_fetcher_without_render_is_judged_on_its_text(self):
        self.assertIsNone(js.page_not_loaded({}, ARTICLE))
        self.assertIsNone(js.page_not_loaded(None, ARTICLE))

    def test_unfilled_template_is_held_back(self):
        text = "Downloads\nTotal downloads: {{ stats.downloads }}\nStars: {{stats.stars}}\nUpdated {{ updated_at | date }}"
        self.assertEqual(js.page_not_loaded({"render": LOADED}, text), "unfilled-template")

    def test_one_template_expression_in_a_real_page_is_not_held_back(self):
        # documentation that shows one template example is a loaded page
        text = ARTICLE + "\nIn your template write {{ name }} to show the user's name."
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, text))

    def test_loading_placeholder_is_held_back(self):
        for text in ("Loading...", "Loading…", "Please wait", "Acme\nLoading dashboard...",
                     "You need to enable JavaScript to run this app."):
            self.assertEqual(js.page_not_loaded({"render": LOADED}, text), "loading-placeholder", text)

    def test_the_word_loading_in_a_long_page_is_not_held_back(self):
        text = ARTICLE + "\nLoading docks are open from 6 am to 10 pm on weekdays."
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, text))

    def test_a_long_loaded_page_with_a_loading_widget_line_is_judged(self):
        # trilix's review of #32 (mutant P5): "Loading comments..." IS a loading line, so only the length cap
        # (PLACEHOLDER_MAX_CHARS) keeps a loaded article whose comments widget has not filled from being held back
        self.assertTrue(js._LOADING_LINE.match("Loading comments..."))
        self.assertGreater(len(ARTICLE), js.PLACEHOLDER_MAX_CHARS)
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, ARTICLE + "\nLoading comments..."))
        # the same line on a short page is a placeholder
        self.assertEqual(js.page_not_loaded({"render": LOADED}, "Acme\nLoading comments..."), "loading-placeholder")

    def test_item_from_observation_carries_the_decision(self):
        item = js.item_from_observation(b"Loading...", None, manifest={"render": LOADED})
        self.assertEqual(item["not_loaded"], "loading-placeholder")
        item = js.item_from_observation(ARTICLE.encode(), None, manifest={"render": LOADED})
        self.assertIsNone(item.get("not_loaded"))
        # the 1.6.0 signature still works (no manifest: no render, the text decides)
        self.assertIsNone(js.item_from_observation(ARTICLE.encode(), None).get("not_loaded"))

    def test_prepare_stops_with_page_not_loaded_and_names_the_item(self):
        ok = js.item_from_observation(ARTICLE.encode(), None, manifest={"render": LOADED})
        late = js.item_from_observation(ARTICLE.encode(), None, manifest={"render": DEADLINE})
        prep = js.prepare("The Model X widget has a two-year warranty.", True, [ok, late])
        self.assertEqual(prep["stop"], "page-not-loaded")
        self.assertEqual(prep["detail"]["page_not_loaded"], [{"source": 1, "why": "settle-deadline"}])

    def test_unreadable_still_wins_over_page_not_loaded(self):
        empty = js.item_from_observation(b"", None, manifest={"render": DEADLINE})
        self.assertEqual(js.prepare("x y", True, [empty])["stop"], "unreadable")

    def test_signer_accepts_only_the_page_not_loaded_shape(self):
        schemas._detail({"page_not_loaded": [{"source": 0, "why": "settle-deadline"}, {"source": 2, "why": "loading-placeholder"}]})
        for bad in ([{"source": 0, "why": "Total downloads: 0"}], [{"source": -1, "why": "settle-deadline"}],
                    [{"source": 0, "why": "settle-deadline", "text": "x"}], ["settle-deadline"]):
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas._detail({"page_not_loaded": bad})

    def test_versions_and_reason(self):
        self.assertEqual(js.VERSION, "1.15.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.29.0")
        self.assertIn("page-not-loaded", schemas.NULL_REASONS)
        self.assertEqual(js.PAGE_NOT_LOADED, "page-not-loaded")
        for f in (js.PROMPT_FILE, js.SECOND_QUESTION_FILE, js.EXCEPTION_PROMPT_FILE, js.STAGE_PROMPT_FILE,
                  js.OTHERS_PROMPT_FILE, js.SHOWS_PROMPT_FILE):
            self.assertTrue(f.is_file(), f)
            self.assertIn("1.15.0", f.name)

    def test_prompts_are_1_6_0_byte_for_byte(self):
        # only the method's pre-check changes: what a model is asked does not (sha256 of the 1.6.0 files at main 2cc7807)
        old = {"": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
               "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
               "-exceptions": "8751214a8a182b3e2a3f4988da84c763fbc8cb2536bcb6ca3b9251bcb8366a45",
               "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
               "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
               "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae"}
        # 1.11.0 adds one sentence to the exceptions prompt on purpose (test_judge_exception_context) and 1.12.0 two more
        # changes (test_judge_exception_restated); without them, 1.6.0's text
        from tests_claim.test_judge_exception_context import SENTENCE
        from tests_claim.test_judge_exception_restated import text_1_11_0
        for suffix, sha in old.items():
            f = js.PROMPT_FILE.parent / f"judge.supports-1.15.0{suffix}.txt"
            self.assertTrue(f.is_file(), f)
            data = f.read_bytes()
            if suffix == "-exceptions":
                data = text_1_11_0(data.decode("utf-8")).replace(SENTENCE, "").encode("utf-8")
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha, f.name)


# integration: the record ------------------------------------------------------------------------------------------------

U = "https://stats.example/widget"
STATEMENT = "The widget has 48213 downloads."
MODELS = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3}]


class Record(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-pnl-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s, self.ff, _ = stack(judge=judge.from_env(env))

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fake.close()

    def judge_over(self, html, render):
        self.ff.set(U, page(html, render=render))
        code, obs, _ = self.s.call("POST", "/v1/observe", {"url": U, "visibility": "public"}, key="dev-key-a-0123456789abcdef")
        self.assertEqual(code, 200, obs)
        item = {"slot": "evidence", "kind": "observation", "id": obs["observation_id"]}
        code, out, _ = self.s.witness_call(request(claim("judge.supports", {}, True, STATEMENT), [item], "public"),
                                           key="dev-key-a-0123456789abcdef")
        self.assertEqual(code, 200, out)
        return payload_of(out["envelope"])["predicate"], out

    def test_capture_that_ended_on_the_deadline_is_cannot_witness_page_not_loaded_at_no_model_cost(self):
        html = b"<html><body><h1>Downloads</h1><p>Total downloads: 0</p></body></html>"
        p, out = self.judge_over(html, DEADLINE)
        self.assertEqual((p["outcome"], p["finding"], p["reason"]), ("CANNOT_WITNESS", None, "page-not-loaded"))
        self.assertEqual(p["detail"]["page_not_loaded"], [{"source": 0, "why": "settle-deadline"}])
        self.assertEqual(self.fake.chat_requests(), [], "no model is asked")
        self.assertEqual(out["price"]["lines"], [{"item": "run-fee", "credits": 2}])  # a stop before any model
        self.assertEqual(p["method"]["version"], "1.15.0")

    def test_unfilled_template_is_page_not_loaded(self):
        html = (b"<html><body><h1>Downloads</h1><p>Total downloads: {{ stats.downloads }}</p>"
                b"<p>Stars: {{ stats.stars }}</p></body></html>")
        p, _ = self.judge_over(html, LOADED)
        self.assertEqual((p["outcome"], p["reason"]), ("CANNOT_WITNESS", "page-not-loaded"))
        self.assertEqual(p["detail"]["page_not_loaded"], [{"source": 0, "why": "unfilled-template"}])
        self.assertEqual(self.fake.chat_requests(), [])

    def test_loaded_page_is_judged_as_before(self):
        html = b"<html><body><h1>Downloads</h1><p>Total downloads: 48213</p></body></html>"
        self.fake.script("acme/judge-1", fm.answer("judged-supports", [fm.quote(0, "Downloads\nTotal downloads: 48213",
                                                                                "Total downloads: 48213")]))
        p, _ = self.judge_over(html, LOADED)
        self.assertEqual(len(self.fake.chat_requests()), 1)
        self.assertNotEqual(p["reason"], "page-not-loaded")
        self.assertNotIn("page_not_loaded", p["detail"])


if __name__ == "__main__":
    unittest.main()
