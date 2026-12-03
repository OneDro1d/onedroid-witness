"""D122 deadline follow-up (trilix's review of PR #19, corr d122-judge-2026-12-02, message d7186fef):

(a) One price-line shape for "no model answered": decision 242's `judgment` 0-credit line plus the run fee, whether the calls
    failed (model-unavailable, timeout) or the deadline cut them. Before: a claim whose only call was cut had no judgment line,
    while model-unavailable + cut had a 0 line, for the same 2 credits.
(b) So a cut call is priced like any call that did not answer (it has no usage.cost); nothing is left out of the priced calls,
    and decision 245's sentence says so. The plain exception check and the cascade follow the same rule.
(c) A deadline below judge.DEADLINE_MIN_START_S (10) means no fall-through and no exception check after the first batch: the
    process says so in one start-up line (judge.deadline_line), printed by __main__ next to the check model's line.
"""
import pathlib
import unittest

from claim_witness import judge
from tests_claim import fake_models as fm
from tests_claim.test_d122_deadline import BUSY, R1, R2, _Stack

NOBODY_ANSWERED = {"credits": 2, "lines": [{"item": "judgment", "credits": 0}, {"item": "run-fee", "credits": 2}]}


def slow():
    return fm.sleep_then(5, '{"finding": "judged-supports", "quotes": []}')  # past the 3 s own timeout and the deadline


class OneShapeForNobodyAnswered(_Stack, unittest.TestCase):
    deadline = 1.2

    def test_only_call_cut_by_the_deadline(self):
        self.fake.script(R1, slow())
        p, out = self.call()
        self.assertEqual(p["judgment"]["fallthrough"]["stopped"], "deadline")
        self.assertEqual(out["price"], NOBODY_ANSWERED)

    def test_unavailable_then_cut(self):
        self.fake.script(R1, BUSY)
        self.fake.script(R2, slow())
        p, out = self.call()
        self.assertEqual([r["note"] for r in p["judgment"]["runs"]], ["model-unavailable", "timeout"])
        self.assertEqual(out["price"], NOBODY_ANSWERED)


class FloorLine(unittest.TestCase):
    def test_under_the_floor_is_announced(self):
        line = judge.deadline_line(5)
        self.assertTrue(line.startswith("claim-witness: judge.supports: deadline 5 s"), line)
        self.assertIn("10 s", line)
        self.assertIn("no fall-through", line)

    def test_at_or_above_the_floor_says_nothing(self):
        self.assertIsNone(judge.deadline_line(10))
        self.assertIsNone(judge.deadline_line(120))

    def test_main_prints_it(self):
        src = (pathlib.Path(judge.__file__).parent / "__main__.py").read_text()
        self.assertIn("judge.deadline_line(", src)


if __name__ == "__main__":
    unittest.main()
