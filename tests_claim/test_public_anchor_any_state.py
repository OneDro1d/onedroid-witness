"""A public-chain anchor that is not landed with a transaction (trilix's probes H8/H9 on PR #9).

The notary sets status "landed" only when every anchor landed with a tx_hash (notary.py), so only a hand-edited seal has a
base-sepolia anchor "landed" with tx_hash null (H8) or "pending" (H9) next to a timed lab-qbft anchor. Before this fix
landed_anchors() dropped such an anchor, so the record read as sealed on OneDroid's own chain only: record.valid record-valid
"anchored-own", the view no_public_time, witness-verify PASS seal with the own-chain INFO, record.disclose "with no public
time". The rule: a seal that names a public chain is never own-chain-only; an anchor on a public chain that did not land with
a transaction fails the seal (not-landed), as a public anchor without a time does (decision 234)."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import verify
from claim_witness.methods import recordcheck
from tests_claim import test_record_methods as rm

LAB = "2026-11-28T00:06:04Z"


def seal(base_fields):
    a = [{"chain": "base-sepolia", "state": "landed", "tx_hash": "0x" + "1" * 64, "block": 1, "block_time": None},
         {"chain": "lab-qbft", "state": "landed", "tx_hash": "0x" + "2" * 64, "block": 2, "block_time": LAB}]
    a[0].update(base_fields)
    return {"state": "anchored", "notary": {"status": "landed", "anchors": a}}


class Rule(unittest.TestCase):
    def test_a_seal_naming_a_public_chain_is_never_own_only(self):
        self.assertFalse(recordcheck.own_only(seal({"tx_hash": None})))
        self.assertFalse(recordcheck.own_only(seal({"state": "pending"})))
        self.assertTrue(recordcheck.own_only({"state": "anchored", "notary": {"status": "landed", "anchors": [
            {"chain": "lab-qbft", "state": "landed", "tx_hash": "0x" + "2" * 64, "block": 2, "block_time": LAB}]}}))


class Shape:
    """One hand-edited shape of the base-sepolia anchor, next to a timed lab-qbft anchor."""
    override = None

    def setUp(self):
        super().setUp()
        self.notary.chains = ["base-sepolia", "lab-qbft"]
        self.notary.offsets = {"lab-qbft": -2}
        self.notary.overrides = {"base-sepolia": dict(self.override)}

    def seal_of(self, rid):
        code, s, _ = self.s.call("GET", f"/v1/records/{rid}/seal", key=None)
        self.assertEqual((s["state"], s["notary"]["status"]), ("anchored", "landed"), s)
        base = [a for a in s["notary"]["anchors"] if a["chain"] == "base-sepolia"][0]
        for k, v in self.override.items():
            self.assertEqual(base[k], v)
        return s

    def test_record_valid_is_record_invalid_naming_seal(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, out = self.run_valid(rec["record_id"])
        self.assertEqual(code, 200, out)
        p = rm.predicate(out)
        self.assertEqual((p["finding"], p["outcome"], p["detail"].get("failed")), ("record-invalid", "NOT_SUPPORTED", "seal"))

    def test_the_view_does_not_say_own_chain_only(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, v, _ = self.s.call("GET", f"/v1/records/{rec['record_id']}", key=None)
        self.assertEqual(code, 200, v)
        self.assertIsNone(v["times"]["sealed"])
        self.assertNotIn("no_public_time", v["times"])

    def test_witness_verify_fails_the_seal(self):
        rec = self.sealed_public()
        rid = rec["record_id"]
        s = self.seal_of(rid)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-h89-"))
        (d / "envelope.json").write_text(json.dumps(self.s.storage.get_kept(rid)["envelope"]))
        (d / "keys.json").write_text(json.dumps(self.s.storage.get_key_list(1)))
        (d / "seal.json").write_text(json.dumps(s))
        buf = io.StringIO()
        code = verify.main(["--envelope", str(d / "envelope.json"), "--keys", str(d / "keys.json"),
                            "--seal", str(d / "seal.json")], out=buf)
        text = buf.getvalue()
        self.assertNotEqual(code, 0, text)
        fail = [x for x in text.splitlines() if x.startswith("FAIL seal:")]
        self.assertEqual(len(fail), 1, text)
        self.assertIn(f"a {verify.CHAIN} anchor did not land with a transaction", fail[0])
        self.assertNotIn(verify.NO_PUBLIC_TIME_INFO, text)

    def test_disclose_refuses_and_publishes_nothing(self):
        rec = self.sealed_private()
        self.seal_of(rec["record_id"])
        before = self.s.log_count()
        code, out = self.run_disclose(rec["record_id"], rec["disclosure"])
        self.assertEqual((code, out.get("error")), (422, "record-not-anchored"), out)
        self.assertEqual(self.s.log_count(), before)


class H8LandedWithoutTransaction(Shape, rm.Base, unittest.TestCase):
    override = {"tx_hash": None}


class H9Pending(Shape, rm.Base, unittest.TestCase):
    override = {"state": "pending"}


if __name__ == "__main__":
    unittest.main()
