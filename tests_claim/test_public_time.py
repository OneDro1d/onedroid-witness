"""P5 public time, two dates (pin spec D107 P5, test T5; design: onedroid-claims-verification-notepad
designs/2026-12-02-p5-public-time.md @ad82d5b, accepted by trilix).

- A record's time is the earliest landed anchor on a PUBLIC chain (recordcheck.PUBLIC_CHAINS == verify.PUBLIC_CHAINS: Base Sepolia, and Base mainnet since D6),
  never a chain we run (lab-qbft): the server, the record view and witness-verify give the same time.
- An own-only seal (lab-qbft) has no public time: the view says no_public_time, witness-verify prints an INFO, record.valid
  1.1.0 gives `anchored-own`, record.disclose 1.1.0 says "with no public time". Key validity of such a record is judged at the
  own-chain time, as before, and said so.
- Key validity of a record with a public time is judged at that public time (a key revoked between the two anchors fails).
- Two dates on GET /v1/records/{id}: times.sealed and times.first_published (+ first_published_source "public-chain" | "server",
  and first_published_by for a private record published through a record.disclose record)."""
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

from claim_witness import methods, signer, verify
from claim_witness.methods import record_disclose, recordcheck
from tests_claim import helpers as h
from tests_claim import test_own_key as ok
from tests_claim import test_record_methods as rm
from tests_claim.helpers import claim, obj_item, request
from tests_claim.test_verify_chain import FakeRpc

LAB, BASE = "2026-11-28T00:06:04Z", "2026-11-28T00:06:06Z"
NO_PUBLIC = "with no public time (sealed on OneDroid's own chain only)"
DISCLOSE_T = "Record {id}, {sealed}, had the content shown here."


def seal(anchors, state="anchored", status="landed"):
    return {"state": state, "notary": {"status": status, "anchors": [
        {"chain": c, "state": "landed", "tx_hash": "0x" + str(i) * 64, "block": i, "block_time": t}
        for i, (c, t) in enumerate(anchors, 1)]}}


class Rule(unittest.TestCase):
    def test_public_chains_are_the_verifiers_chain(self):
        self.assertEqual(recordcheck.PUBLIC_CHAINS, frozenset(verify.PUBLIC_CHAINS))  # D6: base-sepolia and base

    def test_t5a_the_time_is_the_earliest_public_anchor_never_our_chain(self):
        self.assertEqual(recordcheck.anchor_time(seal([("lab-qbft", LAB), ("base-sepolia", BASE)])), BASE)
        self.assertEqual(recordcheck.anchor_time(seal([("base-sepolia", BASE), ("lab-qbft", LAB)])), BASE)

    def test_t5b_an_own_only_seal_has_no_public_time(self):
        s = seal([("lab-qbft", LAB)])
        self.assertIsNone(recordcheck.anchor_time(s))
        self.assertEqual(recordcheck.own_chain_time(s), LAB)

    def test_a_pending_seal_has_neither(self):
        s = seal([("base-sepolia", BASE)], state="pending")
        self.assertIsNone(recordcheck.anchor_time(s))
        self.assertIsNone(recordcheck.own_chain_time(s))

    def test_methods_are_bumped(self):
        self.assertEqual(methods.get("record.valid").version, "1.4.0")
        self.assertEqual(methods.get("record.disclose").version, "1.4.0")
        self.assertEqual(methods.get("record.disclose").templates[True], DISCLOSE_T)
        self.assertEqual(methods.LIBRARY_VERSION, "1.29.0")

    def test_t5b_disclose_of_an_own_only_original_says_no_public_time(self):
        with mock.patch.object(recordcheck, "assess_disclose", return_value=("disclosed", {"salt": "x", "body": {}}, None)):
            r = record_disclose.run({}, {"record": {"id": "ab" * 32, "envelope": {}, "seal": {}},
                                         "disclosure": {"data": b"{}"}})
        self.assertEqual(r.finding, "disclosed")
        self.assertEqual(r.vars["sealed"], NO_PUBLIC)
        self.assertEqual(r.vars["anchor_time"], "")
        self.assertEqual(r.detail, {"seal": "anchored-own"})

    def test_t5a_disclose_of_a_public_original_keeps_todays_words(self):
        with mock.patch.object(recordcheck, "assess_disclose", return_value=("disclosed", {"salt": "x", "body": {}}, BASE)):
            r = record_disclose.run({}, {"record": {"id": "ab" * 32, "envelope": {}, "seal": {}},
                                         "disclosure": {"data": b"{}"}})
        self.assertEqual(DISCLOSE_T.format(id="X", sealed=r.vars["sealed"]),
                         f"Record X, sealed at {BASE}, had the content shown here.")
        self.assertEqual(r.detail, {"anchor_time": BASE})


class TwoChains(rm.Base, unittest.TestCase):
    """A public batch lands on lab-qbft 2 s before Base Sepolia, as all 36 r8 seals did (00:06:04Z vs 00:06:06Z)."""

    def setUp(self):
        super().setUp()
        self.notary.chains = ["base-sepolia", "lab-qbft"]
        self.notary.offsets = {"lab-qbft": -2}

    def times_of(self, rid):
        code, s, _ = self.s.call("GET", f"/v1/records/{rid}/seal", key=None)
        self.assertEqual(s["state"], "anchored", s)
        t = {a["chain"]: a["block_time"] for a in s["notary"]["anchors"]}
        self.assertLess(t["lab-qbft"], t["base-sepolia"])
        return t

    def view(self, rid, key=None):
        code, out, _ = self.s.call("GET", f"/v1/records/{rid}", key=key)
        self.assertEqual(code, 200, out)
        return out

    def test_t5a_record_valid_states_the_base_sepolia_time(self):
        rec = self.sealed_public()
        t = self.times_of(rec["record_id"])
        code, out = self.run_valid(rec["record_id"])
        self.assertEqual(code, 200, out)
        self.assertEqual(rm.predicate(out)["detail"], {"seal": "anchored", "anchor_time": t["base-sepolia"]})

    def test_t5a_the_view_shows_the_public_time_as_both_dates(self):
        rec = self.sealed_public()
        t = self.times_of(rec["record_id"])
        times = self.view(rec["record_id"])["times"]
        self.assertEqual(times["sealed"], t["base-sepolia"])
        self.assertEqual((times["first_published"], times["first_published_source"]), (t["base-sepolia"], "public-chain"))
        self.assertNotIn("no_public_time", times)

    def test_t5c_before_its_seal_a_public_record_shows_server_time(self):
        out = self.check()
        self.keep(out)
        v = self.view(out["record_id"])
        self.assertIsNone(v["times"]["sealed"])
        self.assertEqual((v["times"]["first_published"], v["times"]["first_published_source"]), (v["kept_at"], "server"))

    def test_t5a_witness_verify_gives_the_same_time_with_and_without_rpc(self):
        rec = self.sealed_public()
        rid = rec["record_id"]
        t = self.times_of(rid)
        code, s, _ = self.s.call("GET", f"/v1/records/{rid}/seal", key=None)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-p5-"))
        (d / "envelope.json").write_text(json.dumps(self.s.storage.get_kept(rid)["envelope"]))
        (d / "keys.json").write_text(json.dumps(self.s.storage.get_key_list(1)))
        (d / "seal.json").write_text(json.dumps(s))
        args = ["--envelope", str(d / "envelope.json"), "--keys", str(d / "keys.json"), "--seal", str(d / "seal.json")]
        buf = io.StringIO()
        self.assertEqual(verify.main(args, out=buf), 0, buf.getvalue())
        line = [x for x in buf.getvalue().splitlines() if x.startswith("PASS seal:")]
        self.assertEqual(len(line), 1, buf.getvalue())
        self.assertIn(f"at {t['base-sepolia']}", line[0])
        rpc = FakeRpc()
        self.addCleanup(rpc.close)
        a = [x for x in s["notary"]["anchors"] if x["chain"] == "base-sepolia"][0]
        rpc.serve(tx_hash=a["tx_hash"], number=a["block"], over=s["notary"]["over"], timestamp=verify._secs(a["block_time"]))
        buf = io.StringIO()
        self.assertEqual(verify.main(args + ["--rpc", rpc.url], out=buf), 0, buf.getvalue())
        kv = [x for x in buf.getvalue().splitlines() if x.startswith("PASS key-validity")]
        self.assertTrue(kv and t["base-sepolia"] in kv[-1], buf.getvalue())

    def test_t5a_disclose_names_the_public_time(self):
        priv = self.sealed_private()
        rid = priv["record_id"]
        t = self.times_of(rid)
        code, out = self.run_disclose(rid, priv["disclosure"])
        self.assertEqual(code, 200, out)
        self.assertEqual(rm.predicate(out)["statement"], f"Record {rid}, sealed at {t['base-sepolia']}, had the content shown here.")

    def test_t5c_a_private_record_is_first_published_by_its_kept_public_disclosure(self):
        priv = self.sealed_private()
        rid = priv["record_id"]
        self.assertIsNone(self.view(rid, key=rm.OWNER)["times"]["first_published"])
        code, val = self.run_valid(rid)  # a record.valid naming it publishes no content
        self.assertEqual(code, 200, val)
        self.keep(val)
        self.assertIsNone(self.view(rid, key=rm.OWNER)["times"]["first_published"])
        code, dis = self.run_disclose(rid, priv["disclosure"])
        self.assertEqual(code, 200, dis)
        self.assertIsNone(self.view(rid, key=rm.OWNER)["times"]["first_published"])  # signed, not kept: not published
        code, k, _ = self.keep(dis)
        self.assertEqual(code, 200, k)
        times = self.view(rid, key=rm.OWNER)["times"]
        self.assertEqual((times["first_published"], times["first_published_source"], times["first_published_by"]),
                         (k["kept_at"], "server", dis["record_id"]))
        self.seal_all()
        t = self.times_of(dis["record_id"])
        times = self.view(rid, key=rm.OWNER)["times"]
        self.assertEqual((times["first_published"], times["first_published_source"], times["first_published_by"]),
                         (t["base-sepolia"], "public-chain", dis["record_id"]))
        code, td, _ = self.s.call("POST", f"/v1/records/{dis['record_id']}/takedown", {"reason": "owner"}, key=rm.OWNER)
        self.assertEqual(code, 200, td)
        times = self.view(rid, key=rm.OWNER)["times"]
        self.assertIsNone(times["first_published"])
        self.assertNotIn("first_published_by", times)

    def test_key_revoked_between_the_two_anchors_fails_at_the_public_time(self):
        out = self.check()
        self.keep(out)
        self.seal_all()  # lab-qbft at tick+58, base-sepolia at tick+60
        t = self.times_of(out["record_id"])
        self.clock.advance(59)  # revoked at tick+59: after our chain's time, before the public one
        new_seed = h.seed(2)
        signer.keylist_rotate(self.s.storage, self.s.seed, self.s.key_id, new_seed, "witness:test:2026b", "witness:test",
                              clock=self.clock, revoke_reason="compromised")
        core = signer.SignerCore(new_seed, "witness:test:2026b", "witness:test", self.s.storage, clock=self.clock)
        self.s.witness.signer = signer.LocalSignerClient(core)
        revoked = [k for k in self.key_list_entries(2) if k.get("revoked_at")]
        self.assertTrue(revoked and t["lab-qbft"] < revoked[0]["revoked_at"] <= t["base-sepolia"], (t, revoked))
        code, got = self.run_valid(out["record_id"], key_list=self.key_list_item(seq=2))
        self.assertEqual(code, 200, got)
        p = rm.predicate(got)
        self.assertEqual((p["finding"], p["outcome"]), ("record-invalid", "NOT_SUPPORTED"))
        self.assertIn("key-validity", p["detail"]["failed"].split(","))

    def key_list_entries(self, seq):
        return h.payload_of(self.s.storage.get_key_list(seq))["predicate"]["keys"]


class FirstPublisherIsTheEarliestKept(unittest.TestCase):
    """trilix holdout H1 (2 Dec 2026): the publisher of a private record is the EARLIEST KEPT public record.disclose record
    derived from it (design B), and first_published is that record's time: never the source with the smallest reported time,
    which mixes public-chain times with kept_at stand-ins."""
    T0 = 1796220000

    def times(self, sources, seals):
        from claim_witness import records
        rows = {s["record_id"]: s for s in sources}
        st = mock.Mock()
        st.edges_touching.return_value = [{"src": s["record_id"], "dst": "p" * 64, "rel": "wasDerivedFrom"} for s in sources]
        st.get_kept.side_effect = rows.get
        w = mock.Mock(storage=st)
        w.sealer.seal_view.side_effect = lambda rid: seals.get(rid, {"state": "pending"})
        r = records.Records.__new__(records.Records)
        r.w = w
        return r._times("p" * 64, {"visibility": "private"}, {"state": "pending"}, True)

    def dis(self, rid, kept):
        return {"record_id": rid, "visibility": "public", "taken_down_at": None, "deleted_at": None,
                "method": "record.disclose", "kept_at": self.T0 + kept}

    def test_h1_the_first_kept_publishes_even_when_a_later_one_shows_an_earlier_stand_in(self):
        from claim_witness.service import iso
        x, y = self.dis("x" * 64, 100), self.dis("y" * 64, 130)
        got = self.times([x, y], {x["record_id"]: seal([("base-sepolia", iso(self.T0 + 160))])})
        self.assertEqual((got["first_published"], got["first_published_source"], got["first_published_by"]),
                         (iso(self.T0 + 160), "public-chain", x["record_id"]))

    def test_h1_edge_order_and_a_tie_on_kept_at_do_not_change_the_publisher(self):
        from claim_witness.service import iso
        a, b = self.dis("a" * 64, 100), self.dis("b" * 64, 100)
        for order in ([a, b], [b, a]):
            got = self.times(order, {})
            self.assertEqual((got["first_published"], got["first_published_by"]), (iso(self.T0 + 100), a["record_id"]))


class OwnOnly(unittest.TestCase):
    """A check paid with the user's own model key is sealed on lab-qbft only: no public time anywhere."""

    def setUp(self):
        self.s = ok.sealer_stack()
        self.addCleanup(self.s.close)
        self.out = ok.own_check(self.s)
        self.rid = self.out["record_id"]
        code, k, _ = self.s.call("POST", f"/v1/records/{self.rid}/keep", {"envelope": self.out["envelope"]})
        self.assertEqual(code, 200, k)
        self.s.clock.advance(3601)
        self.s.witness.sealer.tick()
        self.seal = ok.seal_of(self.s, self.rid)
        self.assertEqual([a["chain"] for a in self.seal["notary"]["anchors"]], ["lab-qbft"])

    def test_t5b_the_view_says_no_public_time(self):
        code, v, _ = self.s.call("GET", f"/v1/records/{self.rid}", key=None)
        self.assertEqual(code, 200, v)
        self.assertIsNone(v["times"]["sealed"])
        self.assertIs(v["times"]["no_public_time"], True)
        self.assertEqual((v["times"]["first_published"], v["times"]["first_published_source"]), (v["kept_at"], "server"))

    def test_t5b_record_valid_is_anchored_own_with_no_time(self):
        kl = json.dumps(self.s.storage.get_key_list(1)).encode()
        body = request(claim("record.valid", {}, True), [rm.record_item(self.rid), obj_item("key_list", kl, "application/json",
                                                                                              "keys.json")], "public")
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        p = rm.predicate(out)
        self.assertEqual((p["finding"], p["detail"]), ("record-valid", {"seal": "anchored-own"}))

    def test_t5b_witness_verify_says_no_public_time_and_judges_keys_at_our_chain_time(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-p5own-"))
        (d / "envelope.json").write_text(json.dumps(self.s.storage.get_kept(self.rid)["envelope"]))
        (d / "keys.json").write_text(json.dumps(self.s.storage.get_key_list(1)))
        (d / "seal.json").write_text(json.dumps(self.seal))
        buf = io.StringIO()
        code = verify.main(["--envelope", str(d / "envelope.json"), "--keys", str(d / "keys.json"),
                            "--seal", str(d / "seal.json")], out=buf)
        text = buf.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn(verify.NO_PUBLIC_TIME_INFO, text)
        kv = [x for x in text.splitlines() if x.startswith("PASS key-validity")]
        self.assertTrue(kv and "own chain time" in kv[-1], text)


if __name__ == "__main__":
    unittest.main()
