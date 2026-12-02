"""A SECOND public-chain anchor that breaks the seal, next to a landed, timed one (trilix's H12 on PR #11).

record.valid and witness-verify check the whole seal: a second base-sepolia anchor that is pending (no tx_hash, no time) fails
it (not-landed), and one landed without a block_time fails it too (block-time, decision 234). The view's `times` and
record.disclose read recordcheck.anchor_time, which took the earliest landed public time and ignored the broken anchor: the view
showed `sealed` with the good anchor's time and disclose answered 200 "sealed at" it. The one rule every reader uses: when the seal
fails for not-landed or block-time, anchor_time is None. The view then shows sealed None (and no no_public_time: the seal names a
public chain), first_published falls back to kept_at ("server"), and disclose answers 422 record-not-anchored."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import verify
from claim_witness.methods import recordcheck
from tests_claim import test_record_methods as rm

GOOD = "2026-11-25T10:47:41Z"
LAB = "2026-11-25T10:47:39Z"


def seal(second):
    a = [{"chain": "base-sepolia", "state": "landed", "tx_hash": "0x" + "1" * 64, "block": 1, "block_time": GOOD},
         {"chain": "lab-qbft", "state": "landed", "tx_hash": "0x" + "2" * 64, "block": 2, "block_time": LAB},
         dict({"chain": "base-sepolia", "block": 3}, **second)]
    return {"state": "anchored", "notary": {"status": "landed", "anchors": a}}


PENDING = {"state": "pending", "tx_hash": None, "block_time": None}
TIMELESS = {"state": "landed", "tx_hash": "0x" + "3" * 64, "block_time": None}


class Rule(unittest.TestCase):
    def test_anchor_time_is_none_when_a_second_public_anchor_did_not_land(self):
        self.assertIsNone(recordcheck.anchor_time(seal(PENDING)))

    def test_anchor_time_is_none_when_a_second_public_anchor_landed_without_a_time(self):
        self.assertIsNone(recordcheck.anchor_time(seal(TIMELESS)))

    def test_neither_is_own_only(self):
        self.assertFalse(recordcheck.own_only(seal(PENDING)))
        self.assertFalse(recordcheck.own_only(seal(TIMELESS)))

    def test_control_two_landed_timed_public_anchors_keep_the_earliest(self):
        s = seal({"state": "landed", "tx_hash": "0x" + "3" * 64, "block_time": "2026-11-25T10:48:00Z"})
        self.assertEqual(recordcheck.anchor_time(s), GOOD)


class Second:
    """The notary answers base-sepolia landed and timed, lab-qbft landed, and a second base-sepolia anchor of shape `second`."""
    second = None
    verify_fail = None

    def setUp(self):
        super().setUp()
        self.notary.chains = ["base-sepolia", "lab-qbft"]
        self.notary.offsets = {"lab-qbft": -2}
        self.notary.extra = [dict({"chain": "base-sepolia", "block": 9999, "explorer_url": None, "final": True}, **self.second)]

    def seal_of(self, rid):
        code, s, _ = self.s.call("GET", f"/v1/records/{rid}/seal", key=None)
        self.assertEqual((s["state"], s["notary"]["status"]), ("anchored", "landed"), s)
        base = [a for a in s["notary"]["anchors"] if a["chain"] == "base-sepolia"]
        self.assertEqual(len(base), 2, s)
        self.assertTrue(base[0]["block_time"] and base[0]["tx_hash"] and base[0]["state"] == "landed", s)
        for k, v in self.second.items():
            self.assertEqual(base[1][k], v)
        return s

    def test_record_valid_is_record_invalid_naming_seal(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, out = self.run_valid(rec["record_id"])
        self.assertEqual(code, 200, out)
        p = rm.predicate(out)
        self.assertEqual((p["finding"], p["outcome"], p["detail"].get("failed")), ("record-invalid", "NOT_SUPPORTED", "seal"))

    def test_the_view_shows_no_sealed_time(self):
        rec = self.sealed_public()
        self.seal_of(rec["record_id"])
        code, v, _ = self.s.call("GET", f"/v1/records/{rec['record_id']}", key=None)
        self.assertEqual(code, 200, v)
        self.assertIsNone(v["times"]["sealed"], v["times"])
        self.assertNotIn("no_public_time", v["times"])
        self.assertEqual(v["times"]["first_published_source"], "server", v["times"])

    def test_witness_verify_fails_the_seal(self):
        rec = self.sealed_public()
        rid = rec["record_id"]
        s = self.seal_of(rid)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-h12-"))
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
        self.assertIn(self.verify_fail.format(chain=verify.CHAIN), fail[0])

    def test_disclose_refuses_and_publishes_nothing(self):
        rec = self.sealed_private()
        self.seal_of(rec["record_id"])
        before = self.s.log_count()
        code, out = self.run_disclose(rec["record_id"], rec["disclosure"])
        self.assertEqual((code, out.get("error")), (422, "record-not-anchored"), out)
        self.assertEqual(self.s.log_count(), before)


class H12SecondPublicPending(Second, rm.Base, unittest.TestCase):
    second = PENDING
    verify_fail = "a {chain} anchor did not land with a transaction"


class H12bSecondPublicLandedWithoutTime(Second, rm.Base, unittest.TestCase):
    second = TIMELESS
    verify_fail = "a landed {chain} anchor carries no block_time"


if __name__ == "__main__":
    unittest.main()
