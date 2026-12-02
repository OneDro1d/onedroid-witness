"""The witness price rule of 28 Nov 2026 (BRIEF-PRICING-WITNESS, R1-R10).

R1  a model run billed on the witness's OpenRouter key costs max(MIN_RUN, ceil(usage.cost x 1.055 x 2 / US$0.001)) credits;
    MIN_RUN = model_run x price_factor rounded up (10 for a factor-1 listed model, model_run for an unlisted one). Decimal only.
R2  an unlisted run adds the run fee 2: at least 12.
R3  max_credits_per_run still caps an unlisted run; its range is 12..1000 (default 50); a cap under 12 is 422 invalid-request.
R4  a listed run without usage.cost costs MIN_RUN; a failed unlisted run the run fee; an unlisted answer without usage.cost its
    estimate (with R1's factors and the floor), never above the cap.
R5  the estimate is max(MIN_RUN, ceil(usd x 1.055 x 2 / 0.001)) (+ the run fee for unlisted); a listed model without catalogue
    pricing estimates MIN_RUN; over-cap uses the new estimate.
R6  own key unchanged. R7 check, observation lines unchanged. R8 GET /v1/models credits_per_run is the minimum.
R9  the public texts state the rule with worked examples, and the seal sentence; GET /v1/price carries it under "seal".

Every model call goes to the local fake (tests_claim/fake_models.py).
"""
import decimal
import json
import unittest

from claim_witness import judge
from tests_claim import fake_models as fm
from tests_claim.test_witness_models import (Base, EXPENSIVE, OWN_KEY, UNLISTED_CHAT, UNLISTED_DECISION, judge_request,
                                             supports)

SEAL = ("Sealing costs 0 credits while records are anchored on Base Sepolia (a test network). On Base mainnet a seal will cost "
        "3x the anchor's exact gas fee, shared over the batch's records, at least 1 credit.")
MID = "midco/mid-model-1"  # completion 3e-5 x 1024 = US$0.03072: old estimate 31 + 2 = 33 (ran), new 65 + 2 = 67 (> 50)


def spec(mid="a/1", factor=1, listed=True, cost=None, charged=None):
    m = judge.ModelSpec(mid, mid.split("/")[0], factor, 5, listed=listed)
    m.cost_usd, m.charged = cost, charged
    return m


# ============================================================================================================ unit

class Constants(unittest.TestCase):
    def test_the_rule_constants(self):
        self.assertEqual(judge.MARKUP, 2)
        self.assertEqual(judge.PROVIDER_FEE, decimal.Decimal("0.055"))
        self.assertEqual(judge.CREDIT_USD, decimal.Decimal("0.001"))
        self.assertEqual(judge.RUN_FEE, 2)
        self.assertEqual((judge.CAP_DEFAULT, judge.CAP_MIN, judge.CAP_MAX), (50, 12, 1000))
        self.assertEqual(judge.PRICE_DEFAULTS["model_run"], 10)


class RunCredits(unittest.TestCase):
    """R1: max(MIN_RUN, ceil(usage.cost x 1.055 x 2 / 0.001))."""

    def test_listed_numbers(self):
        self.assertEqual(judge.run_credits(0, 10), 10)
        self.assertEqual(judge.run_credits(0.00005, 10), 10)  # 0.1055 -> 1, the floor 10
        self.assertEqual(judge.run_credits(0.0047, 10), 10)  # 9.917 -> 10
        self.assertEqual(judge.run_credits(0.006, 10), 13)  # 12.66 -> 13
        self.assertEqual(judge.run_credits(0.03, 10), 64)  # 63.3 -> 64
        self.assertEqual(judge.run_credits(0.4, 10), 844)  # 0.4 x 2110 = 844 exactly
        self.assertEqual(judge.run_credits(1, 10), 2110)

    def test_decimal_not_float_at_an_exact_boundary(self):
        # 0.1 x 1.055 x 2 / 0.001 is exactly 211; in float it is 211.00000000000003 and would round up to 212
        self.assertEqual(judge.run_credits(0.1, 10), 211)
        self.assertEqual(judge.run_credits("0.1", 10), 211)
        self.assertEqual(judge.run_credits(decimal.Decimal("0.1"), 10), 211)
        self.assertEqual(judge.run_credits(0.00473933649289, 10), 10)  # 9.99999...  -> 10
        self.assertEqual(judge.run_credits(0.004739336492891, 10), 11)  # just above 10 -> 11

    def test_the_floor_follows_the_price_factor(self):
        self.assertEqual(judge.run_credits(0.00004, 5), 5)  # factor 0.5
        self.assertEqual(judge.run_credits(0.006, 5), 13)
        self.assertEqual(judge.run_credits(0.006, 20), 20)  # factor 2
        self.assertEqual(judge.run_credits(0.01, 20), 22)  # 21.1 -> 22


class MinRun(unittest.TestCase):
    def test_min_run_is_model_run_x_price_factor_rounded_up(self):
        pl = judge.price_list()
        self.assertEqual(judge.min_run(spec(factor=1), pl), 10)
        self.assertEqual(judge.min_run(spec(factor=0.5), pl), 5)
        self.assertEqual(judge.min_run(spec(factor=0.25), pl), 3)
        self.assertEqual(judge.min_run(spec(factor=2), pl), 20)
        self.assertEqual(judge.min_run(spec("u/x", factor=None, listed=False), pl), 10)
        self.assertEqual(judge.min_run(spec("u/x", factor=None, listed=False), judge.price_list({"model_run": 20})), 20)


class UnlistedCredits(unittest.TestCase):
    """R1 + R2 (+ the run fee 2), R3 (never above the cap)."""

    def test_unlisted_numbers(self):
        self.assertEqual(judge.unlisted_credits(0.001, 50), 12)  # 2.11 -> 3, floor 10, + 2
        self.assertEqual(judge.unlisted_credits(0, 50), 12)
        self.assertEqual(judge.unlisted_credits(0.006, 50), 15)  # 13 + 2
        self.assertEqual(judge.unlisted_credits(0.0123, 50), 28)  # 25.953 -> 26 + 2
        self.assertEqual(judge.unlisted_credits(0.03, 50), 50)  # 64 + 2 = 66, capped at 50
        self.assertEqual(judge.unlisted_credits(0.03, 66), 66)
        self.assertEqual(judge.unlisted_credits(0.4, 1000), 846)
        self.assertEqual(judge.unlisted_credits(0.001, 12), 12)

    def test_unlisted_floor_follows_model_run(self):
        self.assertEqual(judge.unlisted_credits(0.001, 50, min_run=20), 22)


class Estimates(unittest.TestCase):
    """R5."""
    PRICING = {"prompt": "0.000001", "completion": "0.000004"}

    def test_unlisted_estimate(self):
        # 1000 x 1e-6 + 1024 x 4e-6 = US$0.005096 x 2110 = 10.75 -> 11, + 2 = 13
        self.assertEqual(judge.estimate_credits(self.PRICING, 1000, 1024), 13)
        # + a request price 0.001: US$0.006096 x 2110 = 12.86 -> 13, + 2 = 15
        self.assertEqual(judge.estimate_credits(dict(self.PRICING, request="0.001"), 1000, 1024), 15)
        # a cheap model: the floor 10 + 2
        self.assertEqual(judge.estimate_credits({"prompt": "0.0000001", "completion": "0.0000003"}, 850, 1024), 12)

    def test_listed_estimate_has_no_run_fee(self):
        self.assertEqual(judge.estimate_credits(self.PRICING, 1000, 1024, min_run=10, run_fee=0), 11)
        self.assertEqual(judge.estimate_credits(self.PRICING, 1000, 1024, min_run=20, run_fee=0), 20)

    def test_a_listed_model_without_catalogue_pricing_estimates_min_run(self):
        class B:
            max_tokens = 1024
        j = judge.Judge(B(), [])
        prep = {"detail": {"input_tokens_est": 1000}, "input": "x"}
        self.assertEqual(j.estimate(spec(factor=2), prep, judge.price_list()), 20)
        self.assertEqual(j.estimate(spec(factor=1), prep, judge.price_list()), 10)
        listed_priced = spec(factor=1)
        listed_priced.pricing = dict(self.PRICING)
        self.assertEqual(j.estimate(listed_priced, prep, judge.price_list()), 11)
        unlisted = spec("u/x", factor=None, listed=False)
        unlisted.pricing = dict(self.PRICING)
        self.assertEqual(j.estimate(unlisted, prep, judge.price_list()), 13)


class PriceOf(unittest.TestCase):
    def test_totals(self):
        pl = judge.price_list()
        runs = [spec("a/1", 1), spec("b/1", 1, cost=0.006), spec("c/1", 2, cost=0.006), spec("d/1", 0.5, cost=0.00004),
                spec("u/1", None, listed=False, cost=0.001, charged=12)]
        p = judge.price_of(runs, pl)
        self.assertEqual(p["lines"], [
            {"item": "check", "credits": 1},
            {"item": "model-run", "model": "a/1", "credits": 10},
            {"item": "model-run", "model": "b/1", "credits": 13, "cost_usd": 0.006},
            {"item": "model-run", "model": "c/1", "credits": 20, "cost_usd": 0.006},
            {"item": "model-run", "model": "d/1", "credits": 5, "cost_usd": 0.00004},
            {"item": "model-run", "model": "u/1", "credits": 12, "unlisted": True, "cost_usd": 0.001}])
        self.assertEqual(p["credits"], 1 + 10 + 13 + 20 + 5 + 12)

    def test_listed_without_cost_keeps_todays_line(self):
        p = judge.price_of([spec("a/1", 1), spec("b/1", 2)], judge.price_list())
        self.assertEqual(p, {"credits": 31, "lines": [{"item": "check", "credits": 1},
                                                      {"item": "model-run", "model": "a/1", "credits": 10},
                                                      {"item": "model-run", "model": "b/1", "credits": 20}]})


class CapRange(unittest.TestCase):
    """R3: 12..1000 at selection time."""

    def test_cap_range(self):
        self.assertEqual(judge.models_option({"ids": ["a/1"], "max_credits_per_run": 12})["max_credits_per_run"], 12)
        self.assertEqual(judge.models_option({"ids": ["a/1"], "max_credits_per_run": 1000})["max_credits_per_run"], 1000)
        self.assertEqual(judge.models_option({"ids": ["a/1"]})["max_credits_per_run"], 50)
        for bad in (11, 1, 0, 1001):
            with self.assertRaises(ValueError, msg=bad):
                judge.models_option({"ids": ["a/1"], "max_credits_per_run": bad})
        self.assertIn("12..1000", judge.SHAPES)
        self.assertNotIn("1..1000", judge.SHAPES)


class Texts(unittest.TestCase):
    """R9."""

    def test_listed_rule(self):
        # D122 (Q1): the public text states the per-claim price the witness charges, with examples the tests below compute
        r = judge.LISTED_RULE
        for s in ("per claim", "usage.cost", "1.055", "max(10, ceil(", "run fee 2", "US$0.00005", "10 + 2 = 12",
                  "US$0.006", "12.66", "13 + 2 = 15", "US$0.007", "14.77", "15 + 2 = 17", "exception check"):
            self.assertIn(s, r)
        for old in ("A run of a listed model", "costs credits_per_run", "price_factor"):
            self.assertNotIn(old, r)  # the per-run rule D122 replaced
        self.assertIn("per claim", judge.LISTED_PRICING)
        self.assertNotIn("minimum per run", judge.LISTED_PRICING)
        # D122 PR 1b: a failed call adds nothing (not "nothing above the minimum 10"), the ranking falls through, and a
        # claim on which no model answered costs the run fee only
        self.assertNotIn("a call that timed out or failed, or whose answer carries no usage.cost, adds nothing above", r)
        for s in ("a call that timed out or failed adds nothing", "the next ranked model is asked instead",
                  "options.models.ids are never replaced", "no model answered", "costs the run fee only (2)"):
            self.assertIn(s, r)

    def test_unlisted_rule(self):
        r = judge.UNLISTED_RULE
        for s in ("usage.cost", "1.055", "run fee", "12 to 1000", "US$0.001", "10 + 2 = 12", "model-over-cap",
                  "share", "never more than options.models.max_credits_per_run"):
            self.assertIn(s, r)
        self.assertNotIn("1 to 1000", r)
        self.assertNotIn("Its run costs", r)  # the per-run rule D122 replaced

    def test_own_key_rule(self):
        # D122: on your own key the judgment costs 0 credits and the claim pays the run fee (2), listed or not
        self.assertIn("the judgment costs 0 credits", judge.OWN_KEY_RULE)
        self.assertIn("run fee (2 credits)", judge.OWN_KEY_RULE)
        self.assertNotIn("listed runs cost 0 credits", judge.OWN_KEY_RULE)

    def test_unlisted_terms(self):
        u = judge.unlisted_terms()
        self.assertEqual(u["max_credits_per_run"], {"default": 50, "min": 12, "max": 1000})
        self.assertEqual((u["run_fee"], u["credit_usd"], u["markup"], u["provider_fee"]), (2, "0.001", 2, "0.055"))
        self.assertEqual(u["min_per_run"], 10)

    def test_seal_sentence(self):
        self.assertEqual(judge.SEAL_RULE, SEAL)


# ============================================================================================================ API

class ListedAtCost(Base):
    def test_listed_run_cost_zero_or_tiny_is_the_minimum(self):
        for cost in (0, 0.00005, 0.0047):
            self.fake.costs["acme/judge-1"] = cost
            _, out = self.pred(judge_request(models={"ids": ["acme/judge-1"]}))
            # D122 (per claim): the judgment line, max(10, ...), and the run fee 2
            self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10, "cost_usd": cost},
                                                     {"item": "run-fee", "credits": 2}], cost)
            self.assertEqual(out["price"]["credits"], 12)

    def test_listed_run_cost_0006_is_13(self):
        self.fake.costs["acme/judge-1"] = 0.006
        _, out = self.pred(judge_request(models={"ids": ["acme/judge-1"]}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 13, "cost_usd": 0.006}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 15)

    def test_listed_without_cost_is_the_minimum(self):
        _, out = self.pred(judge_request(models={"ids": ["acme/judge-1", "acme/judge-2"]}))
        # D122: one floor per claim (10), not one per run; no usage.cost reported, so no cost_usd shown
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10}, {"item": "run-fee", "credits": 2}])

    def test_listed_failed_run_is_the_run_fee_only(self):
        # D122 PR 1b replaced "a failed listed run costs the minimum 10": a run that never answered adds no judgment
        self.fake.script("acme/judge-1", fm.status(502))
        _, out = self.pred(judge_request(models={"ids": ["acme/judge-1"]}))
        self.assertEqual(out["price"]["lines"][0], {"item": "judgment", "credits": 0})
        self.assertEqual(out["price"]["credits"], 2)

    def test_listed_decision_model_at_cost_and_without(self):
        _, out = self.pred(judge_request(models={"ids": ["typesafe/jev-1.14"]}))
        self.assertEqual(out["price"]["lines"][0]["credits"], 10)  # no usage.cost: the claim's floor (D122), not 10 x 0.5
        self.fake.costs["typesafe/jev-1.14"] = 0.006
        _, out = self.pred(judge_request(models={"ids": ["typesafe/jev-1.14"]}))
        self.assertEqual(out["price"]["lines"][0]["credits"], 13)

    def test_listed_has_no_cap(self):
        self.fake.costs["acme/judge-1"] = 0.4
        _, out = self.pred(judge_request(models={"ids": ["acme/judge-1"], "max_credits_per_run": 12}))
        self.assertEqual(out["price"]["lines"][0]["credits"], 844)

    def test_the_shared_listed_spec_carries_no_cost_after_a_run(self):
        self.fake.costs["acme/judge-1"] = 0.006
        self.pred(judge_request(models={"ids": ["acme/judge-1"]}))
        for m in self.s.witness.cfg.judge.models:
            self.assertIsNone(m.cost_usd, m.id)
            self.assertIsNone(m.charged, m.id)
        del self.fake.costs["acme/judge-1"]
        _, out = self.pred(judge_request(models={"ids": ["acme/judge-1"]}))
        self.assertEqual(out["price"]["lines"][0], {"item": "judgment", "credits": 10})

    def test_own_key_listed_runs_stay_0_with_no_cost_shown(self):
        self.fake.costs["acme/judge-1"] = 0.006
        body = judge_request(models={"ids": ["acme/judge-1"]})
        body["options"]["billing"] = "own-key"
        _, out = self.pred(body, headers={"X-Witness-Model-Key": OWN_KEY})
        # D122: the judgment line stays 0 with no cost shown; the claim's run fee stays
        self.assertEqual(out["price"], {"credits": 2, "billing": "own-key", "lines": [
            {"item": "judgment", "credits": 0, "paid_by": "own-key"}, {"item": "run-fee", "credits": 2}]})


class UnlistedAtCost(Base):
    def setUp(self):
        super().setUp()
        self.fake.catalogue.append(fm.catalogue_entry(MID, "0", "0.00003"))
        self.fake.script(MID, supports())

    def test_unlisted_0001_is_12(self):
        self.fake.costs[UNLISTED_CHAT] = 0.001
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT]}))
        # D122: max(10, 2.11 -> 3) = 10, + the run fee 2 = 12
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10, "cost_usd": 0.001}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 12)

    def test_unlisted_003_with_cap_50_is_50(self):
        self.fake.costs[UNLISTED_CHAT] = 0.03
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT], "max_credits_per_run": 50}))
        self.assertEqual(out["price"]["lines"][0]["credits"], 50)

    def test_unlisted_decision_at_tiny_cost_is_12(self):
        self.fake.costs[UNLISTED_DECISION] = 0.00004
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_DECISION]}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10, "cost_usd": 0.00004}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 12)

    def test_cap_11_is_refused_at_selection(self):
        out = self.refused(judge_request(models={"ids": [UNLISTED_CHAT], "max_credits_per_run": 11}), 422, "invalid-request")
        self.assertIn("12..1000", out["detail"])
        self.assertEqual(self.fake.model_requests(), [])

    def test_cap_12_runs(self):
        self.fake.costs[UNLISTED_CHAT] = 0.001
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT], "max_credits_per_run": 12}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10, "cost_usd": 0.001}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 12)

    def test_failed_unlisted_run_is_the_run_fee(self):
        self.fake.script(UNLISTED_CHAT, fm.status(502))
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT]}))
        self.assertEqual(out["price"]["lines"][1]["credits"], 2)

    def test_unlisted_answer_without_cost_is_the_new_estimate(self):
        # ~850 prompt tokens x 1e-7 + 1024 x 3e-7 = ~US$0.00039 x 2110 = 0.83 -> 1, floor 10, + 2
        # D122: the estimate less its run fee (10) in the judgment line, + the claim's run fee 2 = 12
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT]}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 10}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 12)

    def test_unlisted_answer_without_cost_never_above_the_cap(self):
        _, out = self.pred(judge_request(models={"ids": [MID], "max_credits_per_run": 1000}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 65}, {"item": "run-fee", "credits": 2}])  # D122: 65 + 2
        self.assertEqual(out["price"]["credits"], 67)

    def test_over_cap_uses_the_new_estimate(self):
        out = self.refused(judge_request(models={"ids": [MID]}), 422, "model-over-cap")
        self.assertIn("67 credits", out["detail"])
        self.assertIn("1.055", out["detail"])
        self.assertEqual(self.fake.model_requests(), [])

    def test_a_raised_cap_lets_the_expensive_one_run(self):
        self.fake.costs[EXPENSIVE] = 0.4
        _, out = self.pred(judge_request(models={"ids": [EXPENSIVE], "max_credits_per_run": 1000}))
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 844, "cost_usd": 0.4}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 846)

    def test_own_key_unlisted_is_the_run_fee_only(self):
        self.fake.costs[UNLISTED_CHAT] = 0.03
        body = judge_request(models={"ids": [UNLISTED_CHAT]})
        body["options"]["billing"] = "own-key"
        _, out = self.pred(body, headers={"X-Witness-Model-Key": OWN_KEY})
        self.assertEqual(out["price"]["lines"], [{"item": "judgment", "credits": 0, "paid_by": "own-key"}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(out["price"]["credits"], 2)

    def test_listed_and_unlisted_in_one_request(self):
        self.fake.costs[UNLISTED_CHAT] = 0.001
        self.fake.costs["acme/judge-2"] = 0.006
        _, out = self.pred(judge_request(models={"ids": [UNLISTED_CHAT, "acme/judge-2"], "require": 2}))
        # D122: (0.001 + 0.006) x 2110 = 14.77 -> 15, one floor and one run fee per claim
        self.assertEqual([x["credits"] for x in out["price"]["lines"]], [15, 2])
        self.assertEqual(out["price"]["credits"], 17)


class PublicTexts(Base):
    def test_v1_price_text_keys(self):
        code, pl, _ = self.s.call("GET", "/v1/price", key=None)
        self.assertEqual(code, 200, pl)
        self.assertEqual(pl["seal"], SEAL)
        self.assertEqual(pl["listed_models"]["rule"], judge.LISTED_RULE)
        self.assertIn("1.055", pl["listed_models"]["pricing"])
        self.assertEqual(pl["unlisted_models"]["rule"], judge.UNLISTED_RULE)
        self.assertEqual(pl["unlisted_models"]["max_credits_per_run"], {"default": 50, "min": 12, "max": 1000})
        self.assertEqual((pl["check"], pl["observation"], pl["model_run"]), (1, 5, 10))  # R7 unchanged

    def test_v1_models_credits_per_run_is_the_minimum_and_states_the_pricing(self):
        code, doc, _ = self.s.call("GET", "/v1/models", key=None)
        self.assertEqual(code, 200, doc)
        self.assertEqual([m["credits_per_run"] for m in doc["models"]], [10, 5, 20, 10, 10])
        self.assertIn("per claim", doc["listed"]["pricing"])
        self.assertIn("1.055", doc["listed"]["pricing"])
        for m in doc["models"]:  # the pinned entry shape stays as it was
            self.assertNotIn("pricing", m)


if __name__ == "__main__":
    unittest.main()
