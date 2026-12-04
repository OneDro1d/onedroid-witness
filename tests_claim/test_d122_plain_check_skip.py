"""D122 follow-up, option 2 (trilix 336814f4, design note claims-verification notepad
designs/2026-12-02-d122-plain-check-writer-note.md, commit cd26fe9): on a PLAIN judge.supports call (no cascade), when the
writer is the exception-check model's maker, the check is not asked. A checker of the writer's maker never decides whether
the writer's green stands (W1b); PR #14 did the same for the cascade.

Rule:
- the check would apply (an agreed judged-supports on an assertion-true claim) and the check model's maker is the writer's:
  no check call; finding null, reason `exception-check-skipped` (a new null reason), outcome CANNOT_WITNESS;
  judgment.exception_check = {"state": "skipped", "model": <the check model id>} and nothing else;
- the check is not charged; the plain call's price is otherwise unchanged (the per-claim formula over the calls made);
- the check would not apply (judged-silent / contradicted, or assertion false): nothing changes, no exception_check;
- a writer of another maker: unchanged (the check is asked once).

Replay: js.decide(..., check_output=js.CHECK_SKIPPED) gives the same answer; js.apply_exception_check with state "skipped".
Version (orchestrator's choice: it changes what a record can conclude, and 1.4.0 records exist on dev): judge.supports 1.5.0,
library 1.18.0."""
import json
import unittest

from claim_witness import methods, schemas
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import test_d122_judge_a as pr1

CHECK, JUDGE, CLAIM = pr1.CHECK, pr1.JUDGE, pr1.CLAIM
GOOD_ITEMS, SUPPORTS = pr1.GOOD_ITEMS, pr1.SUPPORTS


class Rule(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(js.VERSION, "1.12.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.26.0")

    def test_the_new_null_reason_is_known(self):
        self.assertIn("exception-check-skipped", schemas.NULL_REASONS)

    def test_apply_a_skipped_check(self):
        self.assertEqual(js.apply_exception_check("judged-supports", "judged-supports",
                                                  {"state": "skipped", "verified": [], "rejected": 0}),
                         (None, "exception-check-skipped"))

    def test_decide_replays_a_skipped_check(self):
        d = js.decide(CLAIM, True, GOOD_ITEMS, [SUPPORTS], 1, check_output=js.CHECK_SKIPPED)
        self.assertIsNone(d["finding"])
        self.assertEqual(d["reason"], "exception-check-skipped")
        self.assertEqual(pr1.outcome(d), "CANNOT_WITNESS")
        self.assertEqual(d["exception_check"]["state"], "skipped")

    def test_a_skipped_check_changes_nothing_where_the_check_would_not_apply(self):
        silent = pr1.chat("judged-silent")
        d = js.decide(CLAIM, True, GOOD_ITEMS, [silent], 1, check_output=js.CHECK_SKIPPED)
        self.assertEqual(d["finding"], "judged-silent")
        self.assertIsNone(d.get("exception_check"))
        d = js.decide(CLAIM, False, GOOD_ITEMS, [SUPPORTS], 1, check_output=js.CHECK_SKIPPED)
        self.assertEqual(d["finding"], "judged-supports")
        self.assertIsNone(d.get("exception_check"))


class ThroughTheApi(pr1.ThroughTheApi):
    def test_writer_of_the_check_models_maker_no_check_cannot_witness(self):
        self.assertTrue(CHECK.startswith("google/") and not JUDGE.startswith("google/"))  # guard on the fixture
        self.script_supports()
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))  # would keep the green if it were asked
        code, out = self.call(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        self.assertEqual([r["body"]["model"] for r in self.fake.chat_requests()], [JUDGE])
        p = self.pred(out)
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "exception-check-skipped", "CANNOT_WITNESS"))
        self.assertEqual(p["judgment"]["exception_check"], {"state": "skipped", "model": CHECK})
        self.assertEqual(p["method"]["version"], "1.12.0")

    def test_the_skipped_check_is_not_charged_and_the_price_is_otherwise_unchanged(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))  # an answer that would be charged if asked
        self.fake.costs = {JUDGE: 0.01, CHECK: 0.005}  # with the check: 0.015 x 2.11 / 0.001 -> 32 (+2 = 34, PR 1 test)
        code, out = self.call(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        # the judge's call only: 0.01 x 1.055 x 2 / 0.001 = 21.1 -> 22, + run fee 2
        self.assertEqual(out["price"]["credits"], 24)
        self.assertEqual([(x["item"], x["credits"]) for x in out["price"]["lines"]], [("judgment", 22), ("run-fee", 2)])

    def test_a_silent_finding_with_the_same_writer_is_unchanged(self):
        self.fake.script(JUDGE, fm.content(pr1.chat("judged-silent")))
        code, out = self.call(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        self.assertEqual([r["body"]["model"] for r in self.fake.chat_requests()], [JUDGE])
        p = self.pred(out)
        self.assertEqual(p["finding"], "judged-silent")
        self.assertNotIn("exception_check", p["judgment"])

    def test_a_writer_of_another_maker_still_gets_the_check(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))
        code, out = self.call(writer={"vendor": "morph"})
        self.assertEqual(code, 200, out)
        self.assertEqual([r["body"]["model"] for r in self.fake.chat_requests()].count(CHECK), 1)
        p = self.pred(out)
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertEqual(p["judgment"]["exception_check"]["state"], "ok")


if __name__ == "__main__":
    unittest.main()
