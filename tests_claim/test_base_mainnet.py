"""D6 (Michal, 4 Dec 2026, Slack C0C2V4LADEK 1796387095.623589): Base mainnet anchors, the witness side.

- WITNESS_NOTARY_PROFILE (default hash/1) names the public profile; prod will set hash/1-base (lab-qbft + Base mainnet). An own
  profile is never the public one, either way round.
- "base" (Base mainnet, chain id 8453) is a public chain beside base-sepolia (84532): recordcheck.PUBLIC_CHAINS ==
  verify.PUBLIC_CHAINS, and a key list may name a base sealer (signer.SEALER_CHAINS).
- witness-verify reads each public anchor through its own chain's RPC (--rpc CHAIN=URL, repeatable; a bare URL is
  base-sepolia, as before), the RPC must answer that chain's id, and the sender is judged against that chain's sealers
  (--sealer CHAIN=ADDRESS, or the key list's entries for the chain).
- The own-key guard holds for every public chain: an own batch header with a base anchor FAILs.

No real Base mainnet anchor exists yet (the signer is unfunded until A44), so the base anchor is the test notary's seal with its
anchor renamed to base, read through the fake RPC of test_verify_chain answering chain id 8453; the base-sepolia anchor is the
same seal unchanged, read through a fake RPC answering 84532."""
import base64
import copy
import io
import json
import os
import pathlib
import tempfile
import unittest

from claim_witness import notary, sealer, signer, verify
from claim_witness.methods import recordcheck
from tests_claim.test_record_methods import Base
from tests_claim.test_verify_chain import SENDER, FakeRpc

VECTORS = pathlib.Path(verify.__file__).parent / "vectors" / "vectors.json"
OTHER = "0x" + "5" * 40


class Chains(unittest.TestCase):
    def test_the_public_chains_are_base_sepolia_and_base_with_their_ids(self):
        self.assertEqual(verify.PUBLIC_CHAINS, ("base-sepolia", "base"))
        self.assertEqual(verify.CHAIN_IDS, {"base-sepolia": 84532, "base": 8453})
        self.assertEqual(recordcheck.PUBLIC_CHAINS, frozenset(verify.PUBLIC_CHAINS))
        self.assertNotIn("lab-qbft", recordcheck.PUBLIC_CHAINS)

    def test_the_record_methods_move_to_1_4_0(self):
        """record.valid and record.disclose read recordcheck: a base anchor now gives a public time, so their behaviour changes."""
        from claim_witness import methods
        self.assertEqual(methods.METHODS["record.valid"].version, "1.4.0")
        self.assertEqual(methods.METHODS["record.disclose"].version, "1.4.0")

    def test_the_time_of_a_seal_on_lab_qbft_and_base_is_the_base_time(self):
        seal = {"state": "anchored", "notary": {"status": "landed", "anchors": [
            {"chain": "lab-qbft", "state": "landed", "tx_hash": "0x" + "11" * 32, "block": 7, "block_time": "2026-12-04T12:00:00Z"},
            {"chain": "base", "state": "landed", "tx_hash": "0x" + "22" * 32, "block": 9, "block_time": "2026-12-04T12:00:02Z"}]}}
        self.assertEqual(recordcheck.anchor_time(seal), "2026-12-04T12:00:02Z")
        self.assertFalse(recordcheck.own_only(seal))

    def test_a_base_anchor_is_a_public_anchor_for_the_record_checks(self):
        seal = {"state": "anchored", "notary": {"status": "landed", "anchors": [
            {"chain": "base", "state": "landed", "tx_hash": "0x" + "ab" * 32, "block": 1, "block_time": "2026-12-04T12:00:00Z"}]}}
        self.assertTrue(recordcheck.names_public_chain(seal))
        self.assertFalse(recordcheck.public_time_broken(seal))
        broken = copy.deepcopy(seal)
        broken["notary"]["anchors"][0]["block_time"] = None
        self.assertTrue(recordcheck.public_time_broken(broken))

    def test_a_key_list_may_name_a_base_sealer_and_no_unknown_chain(self):
        entry = {"chain": "base", "address": "0x15fd11a78cede4fca8efe0381c3eb2b4b42bd1a0", "valid_from": "2026-12-04T00:00:00Z",
                 "valid_to": None}
        self.assertEqual(signer.check_sealers([entry]), [entry])
        with self.assertRaises(signer.Refused):
            signer.check_sealers([dict(entry, chain="ethereum")])


class Profile(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp(prefix="cw-d6-"))
        (self.d / "token").write_text("t0ken")
        (self.d / "own").write_text("own-t0ken")
        self.env = {"WITNESS_NOTARY_URL": "https://notary.example", "WITNESS_NOTARY_TOKEN_FILE": str(self.d / "token")}

    def test_the_default_public_profile_is_hash_1(self):
        self.assertEqual(notary.settings(self.env)["profile"], "hash/1")
        self.assertEqual(notary.from_env(self.env).profile, "hash/1")

    def test_witness_notary_profile_names_the_public_profile(self):
        client = notary.from_env(dict(self.env, WITNESS_NOTARY_PROFILE="hash/1-base"))
        self.assertEqual(client.profile, "hash/1-base")

    def test_a_bad_or_own_public_profile_is_refused(self):
        for bad in ("hash 1", "-x", "hash/1-own"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                notary.settings(dict(self.env, WITNESS_NOTARY_PROFILE=bad))
        with self.assertRaises(ValueError):
            notary.settings(dict(self.env, WITNESS_NOTARY_PROFILE="lab-only", WITNESS_NOTARY_OWN_PROFILE="lab-only"))

    def test_the_own_profile_is_never_hash_1_nor_the_configured_public_profile(self):
        own = dict(self.env, WITNESS_NOTARY_OWN_TOKEN_FILE=str(self.d / "own"), WITNESS_NOTARY_PROFILE="hash/1-base")
        for bad in ("hash/1", "hash/1-base"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                notary.own_settings(dict(own, WITNESS_NOTARY_OWN_PROFILE=bad))
        cfg = notary.own_settings(dict(own, WITNESS_NOTARY_OWN_PROFILE="hash/1-own"))
        self.assertEqual(cfg["profile"], "hash/1-own")

    def test_an_own_answer_naming_base_or_the_public_profile_is_a_failed_seal(self):
        hdr = {"anchoring": "own", "batch_id": "b"}
        lab = {"chain": "lab-qbft", "state": "landed", "tx_hash": "0x" + "11" * 32, "block": 5}
        on_base = {"status": "landed", "profile": "hash/1-own", "anchors": [lab, dict(lab, chain="base")]}
        out = sealer.own_seal_guard(on_base, hdr, "hash/1-base")
        self.assertEqual((out["status"], out["anchors"]), ("failed", []))
        self.assertIn("base", out["reason"])
        as_public = {"status": "landed", "profile": "hash/1-base", "anchors": [lab]}
        out = sealer.own_seal_guard(as_public, hdr, "hash/1-base")
        self.assertEqual(out["status"], "failed")
        self.assertIn("hash/1-base", out["reason"])
        ok = {"status": "landed", "profile": "hash/1-own", "anchors": [lab]}
        self.assertIs(sealer.own_seal_guard(ok, hdr, "hash/1-base"), ok)

    def test_an_own_client_with_the_public_profile_is_never_used_for_own_batches(self):
        class C:
            def __init__(self, profile):
                self.profile = profile

        class W:
            pass
        w = W()
        w.cfg = W()
        w.cfg.notary, w.cfg.notary_own = C("hash/1-base"), C("hash/1-base")
        s = sealer.Sealer(w)
        self.assertIsNone(s.notary_for("own"))
        w.cfg.notary_own = C("hash/1-own")
        self.assertIs(s.notary_for("own"), w.cfg.notary_own)
        self.assertIs(s.notary_for("public"), w.cfg.notary)
        self.assertEqual(s.public_profile(), "hash/1-base")


class RpcFlags(unittest.TestCase):
    def test_rpc_values_name_their_chain_and_a_bare_url_is_base_sepolia(self):
        self.assertEqual(verify.rpc_map(["https://sepolia.base.org"]), {"base-sepolia": "https://sepolia.base.org"})
        self.assertEqual(verify.rpc_map(["base=https://mainnet.base.org", "base-sepolia=http://127.0.0.1:1/?k=v"]),
                         {"base": "https://mainnet.base.org", "base-sepolia": "http://127.0.0.1:1/?k=v"})
        for bad in (["ethereum=https://x"], ["base=ftp://x"], ["base=https://a", "base=https://b"],
                    ["https://a", "base-sepolia=https://b"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify.rpc_map(bad)

    def test_sealer_flags_apply_to_their_own_chain_only(self):
        kl = {"sealers": [{"chain": "base", "address": SENDER, "valid_from": "x", "valid_to": None}]}
        self.assertEqual([s["address"] for s in verify._sealers_for(kl, [], "base")], [SENDER])
        self.assertIsNone(verify._sealers_for(kl, [], "base-sepolia"))
        self.assertEqual([s["address"] for s in verify._sealers_for(kl, ["base=" + OTHER], "base")], [OTHER])
        self.assertEqual([s["address"] for s in verify._sealers_for(kl, [OTHER], "base")], [SENDER])  # bare = base-sepolia
        self.assertEqual([s["address"] for s in verify._sealers_for(kl, [OTHER], "base-sepolia")], [OTHER])

    def test_main_refuses_an_unknown_chain_and_a_bad_sealer(self):
        for args in (["--rpc", "ethereum=https://x"], ["--sealer", "ethereum=" + OTHER], ["--sealer", "base=0x12"]):
            with self.subTest(args=args):
                self.assertEqual(verify.main(["--envelope", os.devnull, *args], out=io.StringIO()), 2)


class OwnHeaderGuard(unittest.TestCase):
    """The own seal of the vectors (anchoring own, lab-qbft only) with a public anchor added: base must FAIL as base-sepolia does."""

    def run_seal(self, seal):
        doc = json.loads(VECTORS.read_text())
        v = doc["envelope"][0]
        buf = io.StringIO()
        verify.run_checks(verify.Report(buf), v["envelope"], v["key_list"], False, v["disclosure"], None, [], None,
                          v["record_id"], seal)
        return buf.getvalue()

    def own_seal_plus(self, chain):
        seal = copy.deepcopy(json.loads(VECTORS.read_text())["own_seal"]["seal"])
        lab = seal["notary"]["anchors"][0]
        seal["notary"]["anchors"].append(dict(lab, chain=chain, tx_hash="0x" + "be" * 32))
        return seal

    def test_the_own_seal_alone_passes(self):
        own = copy.deepcopy(json.loads(VECTORS.read_text())["own_seal"]["seal"])
        self.assertEqual([x for x in self.run_seal(own).splitlines() if x.startswith("FAIL")], [])

    def test_an_own_header_with_a_base_anchor_fails_the_seal_naming_base(self):
        fails = [x for x in self.run_seal(self.own_seal_plus("base")).splitlines() if x.startswith("FAIL seal:")]
        self.assertEqual(len(fails), 1, fails)
        self.assertIn("anchoring: own", fails[0])
        self.assertIn("base (tx 0x" + "be" * 32, fails[0])

    def test_an_own_header_with_a_base_sepolia_anchor_still_fails(self):
        fails = [x for x in self.run_seal(self.own_seal_plus("base-sepolia")).splitlines() if x.startswith("FAIL seal:")]
        self.assertTrue(fails and "base-sepolia" in fails[0], fails)


class _Sealed(Base):
    """test_verify_chain.SealedRecord's set-up without its tests: a record sealed by the test notary (one base-sepolia anchor),
    its envelope, key list and seal written to files for the verifier's main(), and a fake RPC."""

    def setUp(self):
        super().setUp()
        self.rpc = FakeRpc()
        self.addCleanup(self.rpc.close)
        rec = self.sealed_public()
        code, self.seal, _ = self.s.call("GET", f"/v1/records/{rec['record_id']}/seal", key=None)
        self.assertEqual(self.seal["state"], "anchored", self.seal)
        self.d = pathlib.Path(tempfile.mkdtemp(prefix="cw-d6-chain-"))
        (self.d / "envelope.json").write_text(json.dumps(self.s.storage.get_kept(rec["record_id"])["envelope"]))
        (self.d / "keys.json").write_text(json.dumps(self.s.storage.get_key_list(1)))
        self.write_seal(self.seal)
        self.anchor = self.seal["notary"]["anchors"][0]
        self.over = self.seal["notary"]["over"]

    def write_seal(self, seal):
        (self.d / "seal.json").write_text(json.dumps(seal))

    def serve_anchor(self, **kw):
        args = dict(tx_hash=self.anchor["tx_hash"], number=self.anchor["block"], over=self.over,
                    timestamp=verify._secs(self.anchor["block_time"]))
        args.update(kw)
        self.rpc.serve(**args)

    def run_verify(self, *extra):
        buf = io.StringIO()
        code = verify.main(["--envelope", str(self.d / "envelope.json"), "--keys", str(self.d / "keys.json"),
                            "--seal", str(self.d / "seal.json"), *extra], out=buf)
        return code, buf.getvalue()


class BaseAnchor(_Sealed, unittest.TestCase):
    """A sealed record whose one anchor is on base (Base mainnet), read with --rpc base=URL against a fake RPC on chain 8453."""

    def setUp(self):
        super().setUp()
        self.anchor = dict(self.anchor, chain="base")
        self.write_seal(dict(self.seal, notary=dict(self.seal["notary"], anchors=[self.anchor])))
        self.rpc.chain_id = 8453

    def test_with_rpc_base_the_base_anchor_transaction_passes_and_gives_the_time(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url)
        self.assertEqual(code, 0, text)
        line = [x for x in text.splitlines() if x.startswith("PASS seal-chain")]
        self.assertEqual(len(line), 1, text)
        self.assertIn("base tx " + self.anchor["tx_hash"], line[0])
        self.assertIn("PASS key-validity", text)
        self.assertNotIn("no public time", text)
        self.assertIn(("eth_chainId", []), self.rpc.calls)

    def test_a_base_anchor_with_only_a_base_sepolia_rpc_is_a_skip_naming_it(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base-sepolia=" + self.rpc.url)
        self.assertEqual(code, 0, text)
        line = [x for x in text.splitlines() if x.startswith("SKIP seal-chain")]
        self.assertEqual(len(line), 1, text)
        self.assertIn("--rpc base=URL", line[0])
        self.assertEqual(self.rpc.calls, [])

    def test_an_rpc_for_another_chain_fails_by_name(self):
        self.serve_anchor()
        self.rpc.chain_id = 84532
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url)
        self.assertEqual(code, 1, text)
        self.assertIn("answers chain id 84532, not 8453", text)
        self.assertNotIn("PASS seal-chain", text)

    def test_the_base_sender_must_be_a_base_sealer(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url, "--sealer", "base=" + SENDER)
        self.assertEqual(code, 0, text)
        self.assertIn("listed sealer", text)
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url, "--sealer", "base=" + OTHER)
        self.assertEqual(code, 1, text)
        self.assertIn(f"the sender {SENDER} is not a sealer for base", text)

    def test_a_base_sepolia_sealer_flag_does_not_vouch_for_a_base_sender(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url, "--sealer", SENDER)
        self.assertEqual(code, 0, text)
        self.assertIn("names none for base and no --sealer was given for base", text)

    def test_a_landed_base_anchor_without_block_time_fails(self):
        lab = dict(self.anchor, chain="lab-qbft", tx_hash="0x" + "cd" * 32, block=70748)  # a time, but not a public one
        self.write_seal(dict(self.seal, notary=dict(self.seal["notary"], anchors=[lab, dict(self.anchor, block_time=None)])))
        code, text = self.run_verify()
        self.assertEqual(code, 1, text)
        self.assertIn("a landed base anchor carries no block_time", text)


class BaseSepoliaAnchor(_Sealed, unittest.TestCase):
    """The same sealed record unchanged (a base-sepolia anchor), read with the named form --rpc base-sepolia=URL on chain 84532."""

    def test_with_rpc_base_sepolia_the_anchor_passes(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base-sepolia=" + self.rpc.url)
        self.assertEqual(code, 0, text)
        self.assertIn("PASS seal-chain: base-sepolia tx " + self.anchor["tx_hash"], text)
        self.assertIn(("eth_chainId", []), self.rpc.calls)

    def test_a_base_rpc_is_never_used_for_a_base_sepolia_anchor(self):
        self.serve_anchor()
        code, text = self.run_verify("--rpc", "base=" + self.rpc.url)
        self.assertEqual(code, 0, text)
        self.assertIn("no --rpc base-sepolia=URL was given", text)
        self.assertEqual(self.rpc.calls, [])


if __name__ == "__main__":
    unittest.main()
