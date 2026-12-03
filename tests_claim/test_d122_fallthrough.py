"""D122 PR 1b (trilix f7bee4dd, corr d122-judge-2026-12-02): rank fall-through, and no charge for a judgment nobody gave.

Why: dev's rank-1 judge answers HTTP 429 ("Model busy, retry later"), and the count-shaped selection took the top `count` and
nothing else, so every default judge.supports call ended model-unavailable and still cost 10 + 2 credits.

1. Fall-through, count-shaped selection only (the default, and options.models {count, require?}): a run that ends with note
   model-unavailable or timeout is replaced by the next ranked model, until `count` models have answered or the ranking runs
   out. The writer's-maker exclusion (W1b) and `require` still hold (agreement counts answered runs only). An explicit
   options.models.ids request never falls through: the caller named its models.
2. judgment.runs lists every attempted run with its note; when the ranking was fallen through, judgment.fallthrough
   {answered: [ids], failed: [{model, note}]} says which models answered and which did not (ids and notes only).
3. Price: a run that never answered (no answer, no usage.cost) adds no judgment. No model answered: the run fee 2 only. A claim
   judged by a fallen-through model: max(10, ceil(sum usage.cost x 1.055 x 2 / US$0.001)) + 2, once.

Every model call goes to the local fake (tests_claim/fake_models.py)."""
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
R1, R2, R3, R4 = "nace-ai/drex-max", "anthropic/claude-judge-1", "acme/judge-1", "beta/judge-3"
RANK = [{"id": R1, "vendor": "nace-ai", "kind": "chat", "price_factor": 1, "timeout": 3},
        {"id": R2, "vendor": "anthropic", "kind": "chat", "price_factor": 1, "timeout": 3},
        {"id": R3, "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3},
        {"id": R4, "vendor": "beta", "kind": "chat", "price_factor": 1, "timeout": 3}]
BUSY = fm.status(429, b'{"error": {"message": "Model busy, retry later"}}')


class _Stack:
    RANK = RANK

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-fallthrough-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(self.RANK))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        text = fm.visible_of(PAGE.encode(), "text/plain")
        self.supports = fm.answer("judged-supports", [fm.quote(0, text, "two-year warranty")])
        for m in (R1, R2, R3, R4):
            self.fake.script(m, self.supports)

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def call(self, **options):
        body = request(claim("judge.supports", {}, True, STATEMENT),
                       [obj_item("evidence", PAGE.encode(), "text/plain", "page.txt")], "public", **options)
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        return payload_of(out["envelope"])["predicate"], out

    def asked(self):
        """The models asked, in the order asked."""
        return [r["body"]["model"] for r in self.fake.chat_requests()]


class FallThrough(_Stack, unittest.TestCase):
    def test_rank1_429_gives_rank2s_finding_charged_10_plus_2(self):
        # trilix's required test: the backend's rank 1 answers 429 -> rank 2's finding, 10 + 2, rank 1 model-unavailable
        self.fake.script(R1, BUSY)
        self.fake.costs[R2] = 0.00005
        p, out = self.call()  # the default: {count: 1}
        self.assertEqual(self.asked(), [R1, R2])
        self.assertEqual((p["outcome"], p["finding"], p["reason"]), ("SUPPORTED", "judged-supports", "judged-supports"))
        j = p["judgment"]
        self.assertEqual([(r["model"], r["note"]) for r in j["runs"]], [(R1, "model-unavailable"), (R2, "ok")])
        self.assertIsNone(j["runs"][0]["finding"])
        self.assertEqual(j["runs"][1]["finding"], "judged-supports")
        self.assertEqual([m["id"] for m in j["models"]], [R1, R2])
        self.assertEqual(j["agreement"], {"count": 1, "require": 1, "agreeing": 1, "finding": "judged-supports"})
        # 2: which models answered, and which were replaced with their notes (ids and notes only)
        self.assertEqual(j["fallthrough"], {"answered": [R2], "failed": [{"model": R1, "note": "model-unavailable"}]})
        # options_used keeps its shape: the shape asked and the ids it resolved to
        self.assertEqual(p["options_used"]["models"], {"shape": "count", "count": 1, "require": 1, "ids": [R1]})
        self.assertEqual(out["price"], {"credits": 12, "lines": [{"item": "judgment", "credits": 10, "cost_usd": 0.00005},
                                                                 {"item": "run-fee", "credits": 2}]})

    def test_timeout_falls_through_too(self):
        self.s.witness.cfg.judge.models[0].timeout = 1
        self.fake.script(R1, fm.sleep_then(3, '{"finding": "judged-silent", "quotes": []}'))
        p, out = self.call()
        self.assertEqual(self.asked()[:2], [R1, R2])
        self.assertEqual(p["finding"], "judged-supports")
        self.assertEqual([(r["model"], r["note"]) for r in p["judgment"]["runs"]], [(R1, "timeout"), (R2, "ok")])
        self.assertEqual(p["judgment"]["fallthrough"]["failed"], [{"model": R1, "note": "timeout"}])
        self.assertEqual(out["price"]["credits"], 12)

    def test_an_answer_that_decides_nothing_does_not_fall_through(self):
        # only model-unavailable and timeout fall through: a model that answered was asked, whatever it said
        for beh in (fm.answer("judged-silent"), fm.content("I think it is fine.")):
            self.fake.requests.clear()
            self.fake.script(R1, beh)
            p, out = self.call()
            self.assertEqual(self.asked(), [R1], beh)
            self.assertNotIn("fallthrough", p["judgment"])
            self.assertEqual(out["price"]["credits"], 12)  # an answer is a judgment: max(10, ...) + 2

    def test_no_fallthrough_field_when_nothing_was_replaced(self):
        p, _ = self.call()
        self.assertEqual(self.asked(), [R1])
        self.assertNotIn("fallthrough", p["judgment"])
        self.assertEqual(len(p["judgment"]["runs"]), 1)

    def test_ids_shaped_call_with_a_429_does_not_fall_through(self):
        self.fake.script(R1, BUSY)
        p, out = self.call(models={"ids": [R1]})
        self.assertEqual(self.asked(), [R1])
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "model-unavailable", "CANNOT_WITNESS"))
        self.assertNotIn("fallthrough", p["judgment"])
        # 3: a run that never answered adds no judgment: the run fee only
        self.assertEqual(out["price"]["credits"], 2)
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 0}, {"item": "run-fee", "credits": 2}])

    def test_all_ranked_models_fail_no_finding_run_fee_only(self):
        self.fake.script(R1, BUSY)
        self.fake.script(R2, fm.status(502))
        self.fake.script(R3, BUSY)
        self.fake.script(R4, fm.status(503))
        p, out = self.call()
        self.assertEqual(self.asked(), [R1, R2, R3, R4])
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "model-unavailable", "CANNOT_WITNESS"))
        self.assertEqual([(r["model"], r["note"]) for r in p["judgment"]["runs"]],
                         [(m, "model-unavailable") for m in (R1, R2, R3, R4)])
        self.assertEqual(p["judgment"]["fallthrough"]["answered"], [])
        self.assertEqual(p["judgment"]["agreement"], {"count": 1, "require": 1, "agreeing": 0, "finding": None})
        self.assertEqual(out["price"]["credits"], 2)
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 0}, {"item": "run-fee", "credits": 2}])

    def test_w1b_writer_maker_is_skipped_during_fall_through(self):
        self.fake.script(R1, BUSY)
        p, out = self.call(writer={"vendor": "anthropic"})
        self.assertEqual(self.asked(), [R1, R3])  # R2 (anthropic) is never asked, not even as a fall-through
        self.assertEqual(p["finding"], "judged-supports")
        self.assertEqual([r["model"] for r in p["judgment"]["runs"]], [R1, R3])
        self.assertIs(p["detail"]["writer_vendor_excluded"], True)
        self.assertEqual(out["price"]["credits"], 12)

    def test_require_2_of_count_2_with_one_fall_through(self):
        self.fake.script(R1, BUSY)
        self.fake.costs[R2] = 0.006
        self.fake.costs[R3] = 0.001
        p, out = self.call(models={"count": 2, "require": 2})
        self.assertEqual(sorted(self.asked()), sorted([R1, R2, R3]))
        self.assertEqual(self.asked()[-1], R3)  # R3 is asked only after R1 failed
        self.assertNotIn(R4, self.asked())
        self.assertEqual((p["outcome"], p["finding"]), ("SUPPORTED", "judged-supports"))
        self.assertEqual(p["judgment"]["agreement"], {"count": 2, "require": 2, "agreeing": 2, "finding": "judged-supports"})
        self.assertEqual(sorted(r["model"] for r in p["judgment"]["runs"]), sorted([R1, R2, R3]))
        self.assertEqual(p["judgment"]["fallthrough"], {"answered": [R2, R3],
                                                        "failed": [{"model": R1, "note": "model-unavailable"}]})
        # (0.006 + 0.001) x 1.055 x 2 / 0.001 = 14.77 -> 15, + 2, charged once
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 15, "cost_usd": 0.007},
                                                 {"item": "run-fee", "credits": 2}])

    def test_require_2_of_count_2_when_the_ranking_runs_out(self):
        self.fake.script(R1, BUSY)
        self.fake.script(R3, BUSY)
        self.fake.script(R4, fm.status(502))
        p, out = self.call(models={"count": 2, "require": 2})
        self.assertEqual(sorted(self.asked()), sorted([R1, R2, R3, R4]))
        self.assertEqual((p["finding"], p["reason"]), (None, "model-unavailable"))
        self.assertEqual(p["judgment"]["agreement"]["agreeing"], 1)
        self.assertEqual(p["judgment"]["fallthrough"]["answered"], [R2])
        self.assertEqual(out["price"]["credits"], 12)  # R2 answered: a judgment was given, max(10, ...) + 2


class ClaimLines(unittest.TestCase):
    """3, judge.claim_lines: a run that never answered adds no judgment."""

    @staticmethod
    def spec(answered, cost=None, listed=True):
        m = judge.ModelSpec("a/1", "a", 1 if listed else None, 5, listed=listed)
        m.cost_usd, m.answered = cost, answered
        return m

    def test_a_listed_run_that_never_answered_adds_no_judgment(self):
        pl = judge.price_list()
        self.assertEqual(judge.claim_lines([self.spec(False)], pl), [{"item": "judgment", "credits": 0},
                                                                    {"item": "run-fee", "credits": 2}])
        self.assertEqual(judge.claim_lines([self.spec(False), self.spec(True)], pl),
                         [{"item": "judgment", "credits": 10}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(judge.claim_lines([self.spec(False), self.spec(True, 0.006)], pl),
                         [{"item": "judgment", "credits": 13, "cost_usd": 0.006}, {"item": "run-fee", "credits": 2}])

    def test_own_key_run_fee_only_for_a_model_the_caller_named_that_is_not_listed(self):
        # trilix ruling 3 Dec: the BFF holds and charges an own-key check nothing for listed runs and holds a run fee only for
        # the unlisted ids the caller names (onedroid-bus modelkeys.go:476-502); the witness's own unlisted runs (the exception
        # check, a cascade's stages) are not the caller's choice
        pl, judged = judge.price_list(), [{"item": "judgment", "credits": 0, "paid_by": "own-key"}]
        self.assertEqual(judge.claim_lines([self.spec(False)], pl, own_key=True), judged)
        self.assertEqual(judge.claim_lines([self.spec(True, listed=False)], pl, own_key=True), judged)  # the witness's choice
        named = self.spec(True, listed=False)
        named.named = True
        self.assertEqual(judge.claim_lines([self.spec(True), named], pl, own_key=True),
                         judged + [{"item": "run-fee", "credits": 2}])
        self.assertEqual(judge.claim_lines([], pl, own_key=True), [])  # stopped before any model: nothing on an own key
        self.assertEqual(judge.claim_lines([], pl), [{"item": "run-fee", "credits": 2}])  # paid: unchanged


class Texts(unittest.TestCase):
    """3: the public text stays true."""

    def test_listed_rule_states_the_fall_through_and_the_no_answer_price(self):
        r = judge.LISTED_RULE
        self.assertNotIn("adds nothing above the minimum 10", r)  # the rule this replaces
        for s in ("next ranked model", "options.models.ids", "no model answered", "run fee only"):
            self.assertIn(s, r)


if __name__ == "__main__":
    unittest.main()
