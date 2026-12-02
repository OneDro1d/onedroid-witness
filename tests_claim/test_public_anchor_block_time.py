"""A landed PUBLIC anchor without a block_time (P5 follow-up, trilix note 2 on PR #8).

notary.py stores block_time None when it cannot read the block's time. Before this fix a seal with a landed Base Sepolia anchor
without a time and a lab-qbft anchor with one passed: the server and witness-verify fell back to OneDroid's own chain's time,
and the view and record.disclose called the record "own chain only" although it had a public anchor. The rule (P5): a record's
time comes from a public chain only, never our own chain's. So a landed public anchor without a time is a seal failure
("block-time"): record.valid record-invalid naming `seal`, witness-verify FAIL seal, the view shows no sealed time and no
no_public_time, and record.disclose refuses with record-not-anchored (nothing is signed or published)."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import verify
from claim_witness.methods import recordcheck
from tests_claim import test_record_methods as rm

LAB = "2026-11-28T00:06:04Z"


def seal(anchors):
    return {"state": "anchored", "notary": {"status": "landed", "anchors": [
        {"chain": c, "state": "landed", "tx_hash": "0x" + str(i) * 64, "block": i, "block_time": t}
        for i, (c, t) in enumerate(anchors, 1)]}}


class Rule(unittest.TestCase):
    def test_no_public_time_and_no_own_chain_fallback_for_the_view(self):
        s = seal([("base-sepolia", None), ("lab-qbft", LAB)])
        self.assertIsNone(recordcheck.anchor_time(s))
        self.assertFalse(recordcheck.own_only(s))
        self.assertTrue(recordcheck.own_only(seal([("lab-qbft", LAB)])))
        self.assertFalse(recordcheck.own_only(seal([("base-sepolia", "2026-11-28T00:06:06Z"), ("lab-qbft", LAB)])))


class PublicAnchorWithoutTime(rm.Base, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.notary.chains = ["base-sepolia", "lab-qbft"]
        self.notary.offsets = {"lab-qbft": -2}
        self.notary.no_time = {"base-sepolia"}

    def seal_of(self, rid):
        code, s, _ = self.s.call("GET", f"/v1/records/{rid}/seal", key=None)
        self.assertEqual(s["state"], "anchored", s)
        t = {a["chain"]: a["block_time"] for a in s["notary"]["anchors"]}
        self.assertIsNone(t["base-sepolia"])
        self.assertIsNotNone(t["lab-qbft"])
        return s

    def test_record_valid_is_record_invalid_naming_seal(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, out = self.run_valid(rec["record_id"])
        self.assertEqual(code, 200, out)
        p = rm.predicate(out)
        self.assertEqual((p["finding"], p["outcome"]), ("record-invalid", "NOT_SUPPORTED"))
        self.assertEqual(p["detail"]["failed"], "seal")

    def test_witness_verify_fails_the_seal(self):
        rec = self.sealed_public()
        rid = rec["record_id"]
        s = self.seal_of(rid)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-n2-"))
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
        self.assertIn(f"a landed {verify.CHAIN} anchor carries no block_time", fail[0])
        self.assertNotIn(verify.NO_PUBLIC_TIME_INFO, text)

    def test_the_view_shows_no_sealed_time_and_does_not_say_own_chain_only(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, v, _ = self.s.call("GET", f"/v1/records/{rec['record_id']}", key=None)
        self.assertEqual(code, 200, v)
        self.assertIsNone(v["times"]["sealed"])
        self.assertNotIn("no_public_time", v["times"])
        self.assertEqual((v["times"]["first_published"], v["times"]["first_published_source"]), (v["kept_at"], "server"))

    def test_disclose_refuses_and_publishes_nothing(self):
        rec = self.sealed_private()
        self.seal_of(rec["record_id"])
        before = self.s.log_count()
        code, out = self.run_disclose(rec["record_id"], rec["disclosure"])
        self.assertEqual((code, out.get("error")), (422, "record-not-anchored"), out)
        self.assertEqual(self.s.log_count(), before)


if __name__ == "__main__":
    unittest.main()
