"""No free allowance, the follow-ups (trilix 56e67dad, Michal's rule of 8 Dec 2026, Slack C0C2V4LADEK 1796725275.658049: "ALL
services billed against the balance, no per-service free allowances"). The own model key pays for model calls only.

R1  An own-key mechanical check over objects pays its `check` line (1 credit), as without a key; billing own-key stays.
R2  match.image-text on an own key pays its `check` line (1 credit): the transcription goes on the user's key, the check does
    not become free.
R3  Kept evidence is charged at keep time, at the listed price: a `kept-evidence` line of kept_evidence_mb_month (1) x the
    evidence's megabytes (1 MB = 1,000,000 bytes, rounded up) x the months kept (30 days, rounded up). keep_evidence_days is
    fixed when the record is kept (0 to 3650, no extension), so the whole charge is known then and needs no scheduler. A keep
    without evidence, and a repeat keep (already kept), cost 0.
"""
import unittest

from tests_claim import helpers as h
from tests_claim import test_keep_api as keep_api
from tests_claim import test_match_image_text as mit
from tests_claim import test_own_key as own_key


class R1OwnKeyMechanical(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack()

    def tearDown(self):
        self.s.close()

    def test_an_own_key_mechanical_check_pays_its_check_line(self):
        code, out, _ = self.s.witness_call(own_key.own(own_key.exact_request()), headers=own_key.HDR)
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"], {"credits": 1, "billing": "own-key", "lines": [{"item": "check", "credits": 1}]})
        self.assertEqual(out["anchoring"], "own")

    def test_the_same_check_without_a_key_costs_the_same(self):
        code, out, _ = self.s.witness_call(own_key.exact_request(b"paid twin\n"))
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"]["credits"], 1)


class R2OwnKeyImageText(mit.Base):
    OWN = "sk-or-v1-" + "b" * 64

    def body(self, img, **kw):
        b = super().body(img, **kw)
        b["options"]["billing"] = "own-key"
        return b

    def test_image_text_on_an_own_key_pays_its_check_line(self):
        self.fake.accepted_keys.add(self.OWN)
        out, b = self.ok(self.body(mit.png(mit.INVOICE)), headers={"X-Witness-Model-Key": self.OWN})
        self.assertEqual(b["finding"], "consistent")
        self.assertEqual(self.fake.chat_requests()[-1]["authorization"], f"Bearer {self.OWN}")  # the key still transcribes
        self.assertEqual(out["price"], {"credits": 1, "billing": "own-key", "lines": [{"item": "check", "credits": 1}]})


class R3KeptEvidence(keep_api.Base, unittest.TestCase):
    ndim = False

    def test_kept_evidence_is_charged_megabytes_times_months(self):
        big = b"x" * 1_000_001  # 2 MB, rounded up
        out = self.check(source=big, quote="xxxx")
        code, k, _ = self.keep(out, keep_evidence_days=31, evidence=self.evidence(big))  # 2 months, rounded up
        self.assertEqual(code, 200, k)
        self.assertEqual(k.get("price"), {"credits": 4, "lines": [{"item": "kept-evidence", "credits": 4, "bytes": 1_000_001,
                                                                    "mb": 2, "days": 31, "months": 2}]})

    def test_small_evidence_for_a_month_is_one_credit(self):
        out = self.check()
        code, k, _ = self.keep(out, keep_evidence_days=30, evidence=self.evidence())
        self.assertEqual(code, 200, k)
        self.assertEqual(k.get("price"), {"credits": 1, "lines": [{"item": "kept-evidence", "credits": 1,
                                                                    "bytes": len(keep_api.SOURCE), "mb": 1, "days": 30,
                                                                    "months": 1}]})

    def test_a_keep_without_evidence_and_a_repeat_keep_cost_nothing(self):
        out = self.check()
        code, k, _ = self.keep(out)
        self.assertEqual(code, 200, k)
        self.assertEqual(k.get("price"), {"credits": 0, "lines": []})
        out2 = self.check(quote="It signs one answer")
        self.keep(out2, keep_evidence_days=30, evidence=self.evidence())
        code, again, _ = self.keep(out2, keep_evidence_days=30, evidence=self.evidence())
        self.assertTrue(again["already_kept"])
        self.assertEqual(again.get("price"), {"credits": 0, "lines": []})

    def test_the_price_list_says_kept_evidence_is_charged_at_keep(self):
        code, doc, _ = self.s.call("GET", "/v1/price", key=None)
        self.assertEqual(code, 200, doc)
        self.assertEqual(doc["kept_evidence_mb_month"], 1)
        self.assertIn("charged when the record is kept", (doc.get("kept_evidence") or {}).get("rule", ""))


if __name__ == "__main__":
    unittest.main()
