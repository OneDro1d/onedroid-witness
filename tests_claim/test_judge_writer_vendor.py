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


class _Stack:
    """A witness with a scripted judge over self.MODELS (every chat model answers supports)."""
    MODELS = MODELS

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-writer-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(self.MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        text = fm.visible_of(PAGE.encode(), "text/plain")
        supports = fm.answer("judged-supports", [fm.quote(0, text, "two-year warranty")])
        for m in [x["id"] for x in self.MODELS if x["kind"] == "chat"]:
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


class WriterVendor(_Stack, unittest.TestCase):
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
        self.assertEqual(p["options_used"]["writer"], {"vendor": "anthropic", "model": "anthropic/claude-opus-5-5",
                                                       "maker": "anthropic", "excluded": ["anthropic"]})
        self.assertEqual(p["options_used"]["models"]["ids"], ["acme/judge-1"])

    def test_count_takes_the_top_models_after_the_drop(self):
        code, out = self.call(models={"count": 2}, writer={"vendor": "Anthropic"})  # case does not matter
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(self.asked(), ["acme/judge-1", "typesafe/jev-1.14"])
        self.assertEqual(p["detail"]["writer_models_dropped"], 1)
        self.assertEqual(p["options_used"]["models"]["ids"], ["acme/judge-1", "typesafe/jev-1.14"])
        self.assertEqual(p["options_used"]["writer"], {"vendor": "anthropic", "maker": "anthropic", "excluded": ["anthropic"]})

    def test_too_few_left_is_no_finding_and_no_model_charge(self):
        for models in ({"ids": ["anthropic/claude-judge-1"]}, {"ids": ["anthropic/claude-judge-1", "acme/judge-1"], "require": 2},
                       {"count": 3}):
            code, out = self.call(models=models, writer={"vendor": "anthropic"})
            self.assertEqual(code, 200, (models, out))
            p = payload_of(out["envelope"])["predicate"]
            self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "model-unavailable", "CANNOT_WITNESS"), models)
            self.assertIs(p["detail"]["writer_vendor_excluded"], True)
            self.assertEqual([x["item"] for x in out["price"]["lines"]], ["run-fee"], models)  # D122 Q2: no model called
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


class WriterMaker(_Stack, unittest.TestCase):
    """trilix's holdout on 1b2cff0 (d176d293): (1) HOST vs MAKER: a writer running Claude through Bedrock or Vertex names its
    host as vendor; the maker is what must be kept out, so the maker in writer.model is dropped too. (2) ALIASES: callers send
    plain names (mistral, meta, xai, gemini, claude, gpt); they map to the OpenRouter id prefixes. The record names the
    canonical maker and every name kept out."""

    MODELS = MODELS + [{"id": "mistralai/judge-m", "vendor": "mistralai", "kind": "chat", "price_factor": 1, "timeout": 3},
                       {"id": "meta-llama/judge-l", "vendor": "meta-llama", "kind": "chat", "price_factor": 1, "timeout": 3}]

    def predicate(self, ids, writer):
        code, out = self.call(models={"ids": ids, "require": 1}, writer=writer)
        self.assertEqual(code, 200, out)
        return payload_of(out["envelope"])["predicate"]

    def test_host_vendor_and_the_maker_in_the_model_are_both_kept_out(self):
        p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"],
                           {"vendor": "bedrock", "model": "anthropic/claude-opus-5-5"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["detail"]["writer_models_dropped"], 1)
        self.assertEqual(p["options_used"]["writer"]["maker"], "anthropic")
        self.assertEqual(p["options_used"]["writer"]["excluded"], ["anthropic", "bedrock"])

    def test_plain_names_map_to_the_openrouter_prefixes(self):
        p = self.predicate(["mistralai/judge-m", "acme/judge-1"], {"vendor": "mistral"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["detail"]["writer_models_dropped"], 1)
        self.assertEqual(p["options_used"]["writer"]["maker"], "mistralai")

    def test_aliases_apply_to_the_model_prefix_too(self):
        p = self.predicate(["meta-llama/judge-l", "acme/judge-1"], {"vendor": "openrouter", "model": "meta/llama-5-70b"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["options_used"]["writer"]["maker"], "meta-llama")
        self.assertEqual(p["options_used"]["writer"]["excluded"], ["meta-llama", "openrouter"])

    def test_a_bare_model_name_names_its_maker_by_family(self):
        p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"], {"vendor": "vertex", "model": "claude-opus-5-5"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["options_used"]["writer"]["maker"], "anthropic")

    def test_a_bedrock_model_id_names_its_maker(self):
        p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"],
                           {"vendor": "bedrock", "model": "us.anthropic.claude-opus-5-5-v1:0"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["options_used"]["writer"]["maker"], "anthropic")

    def test_an_openrouter_alias_with_a_leading_tilde_names_its_maker(self):
        # trilix's holdout on 4146c6a: "~anthropic/..." is OpenRouter's alias form
        p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"],
                           {"vendor": "openrouter", "model": "~anthropic/claude-sonnet-latest"})
        self.assertEqual(self.asked(), ["acme/judge-1"])
        self.assertEqual(p["options_used"]["writer"]["maker"], "anthropic")
        self.assertEqual(p["options_used"]["writer"]["excluded"], ["anthropic", "openrouter"])

    def test_the_strings_indie_records(self):
        # talos (w1b-writer-vendor-strings): Indie records prices.NormModel(message.model), a bare id with no "/", keeps a
        # ":fast" price key, and sends vendor "anthropic" beside it
        for model in ("claude-opus-5-5", "claude-opus-5-5:fast", "claude-opus-5-5[1m]"):
            for vendor in ("anthropic", "openrouter"):
                with self.subTest(model=model, vendor=vendor):
                    before = len(self.asked())
                    p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"], {"vendor": vendor, "model": model})
                    self.assertEqual(p["options_used"]["writer"]["maker"], "anthropic")
                    self.assertIn("anthropic", p["options_used"]["writer"]["excluded"])
                    self.assertEqual([m["id"] for m in p["judgment"]["models"]], ["acme/judge-1"])
                    self.assertEqual(p["detail"]["writer_models_dropped"], 1)
                    self.assertEqual(len(self.asked()) - before, 1)

    def test_an_unknown_bare_model_keeps_the_vendor_as_maker(self):
        p = self.predicate(["anthropic/claude-judge-1", "acme/judge-1"], {"vendor": "acme", "model": "widget-9"})
        self.assertEqual(self.asked(), ["anthropic/claude-judge-1"])
        self.assertEqual(p["options_used"]["writer"]["maker"], "acme")
        self.assertEqual(p["options_used"]["writer"]["excluded"], ["acme"])


if __name__ == "__main__":
    unittest.main()
