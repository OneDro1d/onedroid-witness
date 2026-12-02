"""D122 PR 2 merged with PR 1b (main 4ea5fda, README decision 242): the cascade follows 1b's price rule. A cascade call that
ended model-unavailable or timeout never answered and adds no judgment; a cascade claim on which no call answered costs the run
fee 2 only (judgment 0). A call that answered, whatever it said, keeps the claim's floor of 10."""
import unittest

from tests_claim import fake_models as fm
from tests_claim import test_d122_cascade as cz


class CascadePriceFollows1b(cz.CascadeBase):
    def _all_fail(self, keep_check=False):
        for mid in cz.S1:
            self.fake.script(mid, fm.status(500))
        if keep_check:
            self.fake.script(cz.CHECK, fm.content(cz.exc_check()))
        else:
            self.fake.script(cz.CHECK, fm.status(500))
        self.fake.script(cz.S2, fm.status(500))
        self.fake.script(cz.S3, fm.status(500))

    def test_no_cascade_call_answered_costs_the_run_fee_only(self):
        self._all_fail()
        code, out = self.cascade_call()
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertIsNone(p["finding"])
        self.assertEqual(out["price"], {"credits": 2, "lines": [{"item": "judgment", "credits": 0},
                                                                {"item": "run-fee", "credits": 2}]})

    def test_one_answered_call_keeps_the_floor(self):
        self._all_fail(keep_check=True)  # only the Stage 1 check answered (no usage.cost reported)
        code, out = self.cascade_call()
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"], {"credits": 12, "lines": [{"item": "judgment", "credits": 10},
                                                                 {"item": "run-fee", "credits": 2}]})


if __name__ == "__main__":
    unittest.main()
