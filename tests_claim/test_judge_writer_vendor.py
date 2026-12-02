"""judge.supports: the checker is never the writer's maker (trilix design ideas/brief-gaps-design-2026-12-02/WITNESS.md W1b;
brief R8).

The caller states options.writer {vendor, model?}: the vendor (and model) of the model that wrote the claim (Indie sends its
agent's model). The witness drops every model of that vendor from the panel (a listed model by its vendor field or its id's
prefix) and records detail.writer_vendor_excluded true and detail.writer_models_dropped. With {count: n} the panel is the top
n models of the ranking after the drop; with {ids} the named models of that vendor are dropped. If fewer models remain than
`require`, there is no finding (reason model-unavailable), no model is called and no model run is charged.
Without the option nothing changes (W1b.2)."""
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, payload_of, request

PAGE = "Acme Widgets\nThe Model X widget ships with a two-year warranty.\nPrices start at 40 EUR."
STATEMENT = "The Model X widget has a two-year warranty."
MODELS = [{"id": "anthropic/claude-judge-1", "vendor": "anthropic", "kind": "chat", "price_factor": 1, "timeout": 3},
          {"id": "acme/judge-1", "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3},
          {"id": "typesafe/jev-1.14", "vendor": "typesafe", "kind": "decision", "price_factor": 0.5, "timeout": 3}]


class WriterVendor(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-writer-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        text = fm.visible_of(PAGE.encode(), "text/plain")
        supports = fm.answer("judged-supports", [fm.quote(0, text, "two-year warranty")])
        for m in ("anthropic/claude-judge-1", "acme/judge-1"):
            self.fake.script(m, supports)
        self.fake.script("typesafe/jev-1.14", fm.decision({"supports": 0.9, "contradicts": 0.05, "silent": 0.05}, 0.9))

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def call(self, **options):
        body = request(claim("judge.supports", {}, True, STATEMENT),
                       [obj_item("evidence", PAGE.encode(), "text/plain", "page.txt")], "public", **options)
        code, out, _ = self.s.witness_call(body)
        return code, out

    def asked(self):
        return sorted([r["body"]["model"] for r in self.fake.chat_requests()] +
                      [r["body"]["model"] for r in self.fake.decision_requests()])

    def test_w1b_1_writer_vendor_anthropic_no_anthropic_model_answers(self):
        code, out = self.call(models={"ids": ["anthropic/claude-judge-1", "acme/judge-1"], "require": 1},
                              writer={"vendor": "anthropic", "model": "anthropic/claude-opus-5-5"})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["finding"], "judged-supports")
        self.assertIs(p["detail"]["writer_vendor_excluded"], True)
        self.assertEqual(p["detail"]["writer_models_dropped"], 1)
        self.assertEqual([m["id"] for m in p["judgment"]["models"]], ["acme/judge-1"])
        self.assertEqual(p["options_used"]["writer"], {"vendor": "anthropic", "model": "anthropic/claude-opus-5-5"})
        self.assertEqual(p["options_used"]["models"]["ids"], ["acme/judge-1"])

    def test_count_takes_the_top_models_after_the_drop(self):
        code, out = self.call(models={"count": 2}, writer={"vendor": "Anthropic"})  # case does not matter
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(self.asked(), ["acme/judge-1", "typesafe/jev-1.14"])
        self.assertEqual(p["detail"]["writer_models_dropped"], 1)
        self.assertEqual(p["options_used"]["models"]["ids"], ["acme/judge-1", "typesafe/jev-1.14"])
        self.assertEqual(p["options_used"]["writer"], {"vendor": "anthropic"})

    def test_too_few_left_is_no_finding_and_no_model_charge(self):
        for models in ({"ids": ["anthropic/claude-judge-1"]}, {"ids": ["anthropic/claude-judge-1", "acme/judge-1"], "require": 2},
                       {"count": 3}):
            code, out = self.call(models=models, writer={"vendor": "anthropic"})
            self.assertEqual(code, 200, (models, out))
            p = payload_of(out["envelope"])["predicate"]
            self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "model-unavailable", "CANNOT_WITNESS"), models)
            self.assertIs(p["detail"]["writer_vendor_excluded"], True)
            self.assertEqual([x["item"] for x in out["price"]["lines"]], ["check"], models)
        self.assertEqual(self.asked(), [])

    def test_a_vendor_not_in_the_panel_drops_nothing(self):
        code, out = self.call(models={"ids": ["acme/judge-1"]}, writer={"vendor": "openai"})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["finding"], "judged-supports")
        self.assertIs(p["detail"]["writer_vendor_excluded"], True)
        self.assertEqual(p["detail"]["writer_models_dropped"], 0)

    def test_w1b_2_without_the_option_nothing_changes(self):
        code, out = self.call(models={"ids": ["anthropic/claude-judge-1"]})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["finding"], "judged-supports")
        self.assertNotIn("writer_vendor_excluded", p["detail"])
        self.assertNotIn("writer_models_dropped", p["detail"])
        self.assertNotIn("writer", p["options_used"])
        self.assertEqual(self.asked(), ["anthropic/claude-judge-1"])

    def test_refusals(self):
        for writer in ("anthropic", {}, {"vendor": ""}, {"vendor": 5}, {"vendor": "a", "x": 1}, {"vendor": "a" * 65},
                       {"vendor": "anthropic", "model": 7}, {"vendor": "anthropic", "model": "m" * 201}):
            code, out = self.call(models={"ids": ["acme/judge-1"]}, writer=writer)
            self.assertEqual((code, out.get("error")), (422, "invalid-options"), writer)
        code, out, _ = self.s.witness_call(h.exact_request(writer={"vendor": "anthropic"}))
        self.assertEqual((code, out.get("error")), (422, "invalid-options"))
        self.assertEqual(self.asked(), [])


if __name__ == "__main__":
    unittest.main()
