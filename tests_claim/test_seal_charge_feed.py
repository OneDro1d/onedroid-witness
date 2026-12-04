"""The seal-charge feed (decision 258; trilix 9329449f and 625371fa, under Michal's 28 Nov 2026 rule). With WITNESS_SEAL_CHARGE on:

- The witness keeps the account of each claim record it signs on its signing-log row (migration 012, `signing_log.account`),
  taken at sign time. Rows signed while the switch is off, and rows from before 012, carry none and are never charged.
- Once a batch with a landed Base mainnet anchor is anchored, the sealer signs ONE statement per charged record
  (predicateType https://onedroid.ai/witness/seal-charge/v1, the witness key, its keyid in the DSSE signature) naming
  record_id, account, the batch, the anchor (chain, tx_hash, block, block_time), total_wei, leaves, the rate and the charge
  (credits, usd, share_wei, reason), stores it once per charge_id = H(batch_id + record_id), and clears the row's account.
  Each statement is a leaf of a later batch; a seal-charge leaf is never charged, so it can never loop.
- A batch without a landed base anchor (Base Sepolia, lab-qbft only, unanchored) charges nothing and clears the accounts.
- A record deleted before its batch is anchored keeps its account until its statement is signed, so its seal is charged.
- GET /v1/seal-charges?after=<seq>&limit=<1..500> (operator accounts only) answers {items: [{seq, charge_id, envelope}], next},
  oldest first; seq is strictly increasing.

Every test runs with no network."""
import base64
import json
import unittest
from unittest import mock

from claim_witness import crypto, dsse, ids, jcs, receipts, schemas
from tests_claim import helpers as h
from tests_claim.fake_seal import FakeNotary
from tests_claim.test_anchor_receipts import GAS, L1, PRICE, receipt
from tests_claim.test_sealer import check
from tests_claim.test_seal_charge import FEED, UPDATED, round_data, word
from tests_claim.test_verify_chain import FakeRpc

OP_KEY = "dev-key-b-0123456789abcdef"  # acct_b is the operator in these tests


class Feed(unittest.TestCase):
    def setUp(self):
        self.rpc = FakeRpc()
        self.rpc.chain_id = 8453
        self.addCleanup(self.rpc.close)
        rpc = self.rpc

        class Any(dict):
            def get(self, key, default=None):
                return receipt(key)

        rpc.receipts = Any()
        rpc.eth_calls[(FEED.lower(), "0xfeaf968c")] = round_data()
        rpc.eth_calls[(FEED.lower(), "0x313ce567")] = "0x" + word(8)

    def stack(self, on=True, chains=("lab-qbft", "base")):
        clock = h.Clock(UPDATED - 3600)
        self.notary = FakeNotary(clock, chains=list(chains), profile="hash/1-base" if "base" in chains else "hash/1")
        rpcs = {"base": self.rpc.url} if "base" in chains else {}
        cfg = {"notary": self.notary, "batch_interval_s": 3600, "receipts": receipts.ReceiptReader(rpcs) if rpcs else None,
               "operator_accounts": ["acct_b"], "seal_charge": on}
        s = h.Stack(storage=self.make_storage(), clock=clock, config_overrides=cfg)
        self.addCleanup(s.close)
        return s

    def make_storage(self):
        return None  # memory; test_seal_charge_pg runs this suite on Postgres

    def close(self, s):
        s.clock.advance(3601)
        s.witness.sealer.tick()

    def feed(self, s, after=0, limit=None, key=OP_KEY):
        q = f"/v1/seal-charges?after={after}" + (f"&limit={limit}" if limit is not None else "")
        return s.call("GET", q, key=key)

    def payload(self, env):
        return json.loads(base64.b64decode(env["payload"]))

    def test_off_by_default_nothing_is_kept_or_signed(self):
        s = self.stack(on=False)
        check(s)
        self.assertTrue(all(r.get("account") is None for r in s.storage.signing_log()))
        self.close(s)
        code, out, _ = self.feed(s)
        self.assertEqual((code, out["items"]), (200, []), out)
        self.assertFalse(any(r["predicate_type"] == schemas.SEAL_CHARGE_TYPE for r in s.storage.signing_log()))

    def test_the_account_is_kept_at_sign_time(self):
        s = self.stack()
        out = check(s)
        row = [r for r in s.storage.signing_log() if r["payload_id"] == out["record_id"]][0]
        self.assertEqual(row["account"], "acct_a")

    def test_one_signed_statement_per_record_then_the_account_is_cleared(self):
        s = self.stack()
        a, b = check(s), check(s, quote="a judge of truth")
        self.close(s)
        code, out, _ = self.feed(s)
        self.assertEqual(code, 200, out)
        self.assertEqual(len(out["items"]), 2)
        self.assertEqual([i["seq"] for i in out["items"]], sorted(i["seq"] for i in out["items"]))
        self.assertEqual(len({i["seq"] for i in out["items"]}), 2)
        seal = s.call("GET", f"/v1/records/{a['record_id']}/seal")[1]
        bid = seal["batch_header"]["batch_id"]
        by_record = {}
        for item in out["items"]:
            env = item["envelope"]
            self.assertEqual(env["payloadType"], dsse.PAYLOAD_TYPE)
            self.assertEqual(env["signatures"][0]["keyid"], s.key_id)
            self.assertTrue(crypto.ed25519_verify(crypto.ed25519_public(s.seed), base64.b64decode(env["signatures"][0]["sig"]),
                                                  dsse.pae(env["payloadType"], base64.b64decode(env["payload"]))))
            stmt = self.payload(env)
            self.assertEqual(stmt["predicateType"], schemas.SEAL_CHARGE_TYPE)
            p = stmt["predicate"]
            self.assertEqual(item["charge_id"], ids.sha256_hex((bid + p["record_id"]).encode()))
            by_record[p["record_id"]] = p
        self.assertEqual(set(by_record), {a["record_id"], b["record_id"]})
        p = by_record[a["record_id"]]
        anchor = [x for x in seal["notary"]["anchors"] if x["chain"] == "base"][0]
        self.assertEqual(p["account"], "acct_a")
        self.assertEqual(p["batch_id"], bid)
        self.assertEqual(p["leaves"], seal["batch_header"]["size"])
        self.assertEqual((p["chain"], p["tx_hash"], p["block"], p["block_time"]),
                         ("base", anchor["tx_hash"], anchor["block"], anchor["block_time"]))
        self.assertEqual(p["total_wei"], str(GAS * PRICE + L1))
        self.assertEqual(p["rate"], anchor["rate"])
        self.assertEqual((p["credits"], p["usd"], p["share_wei"], p["reason"]),
                         (seal["charge"]["credits"], seal["charge"]["usd"], seal["charge"]["share_wei"], seal["charge"]["reason"]))
        self.assertEqual(p["witness"], {"id": s.witness_id, "key_id": s.key_id, "key_list_seq": 1})
        for r in s.storage.signing_log():
            if r["payload_id"] in by_record:
                self.assertIsNone(r["account"], "the account is cleared once its statement is signed")

    def test_a_statement_is_a_leaf_and_never_charged_so_it_cannot_loop(self):
        s = self.stack()
        check(s)
        self.close(s)
        n = len(self.feed(s)[1]["items"])
        self.assertEqual(n, 1)
        stmts = [r for r in s.storage.signing_log() if r["predicate_type"] == schemas.SEAL_CHARGE_TYPE]
        self.assertEqual(len(stmts), 1)
        self.assertTrue(stmts[0]["leaf"])
        self.assertIsNone(stmts[0].get("account"))
        for _ in range(3):  # the statement's batch (and the header leaves after it) close and anchor: no new charge
            self.close(s)
        self.assertEqual(len(self.feed(s)[1]["items"]), 1)
        self.assertIsNotNone(s.witness.sealer.seal_view(stmts[0]["payload_id"]))

    def test_ticks_and_repeats_never_sign_or_store_twice(self):
        s = self.stack()
        check(s)
        self.close(s)
        for _ in range(3):
            s.witness.sealer.tick()
        self.assertEqual(len(self.feed(s)[1]["items"]), 1)
        self.assertEqual(len([r for r in s.storage.signing_log() if r["predicate_type"] == schemas.SEAL_CHARGE_TYPE]), 1)

    def test_base_sepolia_charges_nothing_and_clears_the_account(self):
        self.rpc.chain_id = 84532
        s = self.stack(chains=("lab-qbft", "base-sepolia"))
        out = check(s)
        self.close(s)
        self.assertEqual(self.feed(s)[1]["items"], [])
        self.assertIsNone([r for r in s.storage.signing_log() if r["payload_id"] == out["record_id"]][0]["account"])

    def test_a_pending_batch_waits(self):
        s = self.stack()
        self.notary.final = False
        out = check(s)
        self.close(s)
        self.assertEqual(self.feed(s)[1]["items"], [])
        self.assertEqual([r for r in s.storage.signing_log() if r["payload_id"] == out["record_id"]][0]["account"], "acct_a")
        self.notary.final = True
        s.witness.sealer.tick()
        self.assertEqual(len(self.feed(s)[1]["items"]), 1)

    def test_a_pending_batch_never_holds_up_a_later_anchored_one(self):
        """trilix 081fd49e: the sweep reads at most CHARGE_SWEEP_ROWS rows, so rows of a pending batch must not fill that
        window. With a window of 1 row, an older pending batch's row and a newer anchored batch's row: the newer one is
        charged now, the older one keeps its account."""
        s = self.stack()
        self.notary.final = False
        a = check(s)
        self.close(s)
        over_a = self.notary.calls[-1]
        seal = self.notary.seal

        def a_stays_pending(over_hex):
            res = seal(over_hex)
            if over_hex == over_a:
                for x in res["anchors"]:
                    x["final"] = False
            return res

        self.notary.seal = a_stays_pending
        self.notary.final = True
        b = check(s, quote="a judge of truth")
        with mock.patch("claim_witness.sealer.CHARGE_SWEEP_ROWS", 1):
            self.close(s)
        bid_a = s.call("GET", f"/v1/records/{a['record_id']}/seal")[1]["batch_header"]["batch_id"]
        self.assertEqual(s.storage.get_batch(bid_a)["state"], "pending")
        items = self.feed(s)[1]["items"]
        self.assertEqual([self.payload(i["envelope"])["predicate"]["record_id"] for i in items], [b["record_id"]])
        self.assertEqual([r for r in s.storage.signing_log() if r["payload_id"] == a["record_id"]][0]["account"], "acct_a")

    def test_uncharged_rows_leave_out_pending_batches(self):
        s = self.stack()
        self.notary.final = False
        a = check(s)
        self.close(s)
        self.assertEqual([r for r in s.storage.uncharged_rows(500) if r["payload_id"] == a["record_id"]], [])
        self.notary.final = True  # the next tick re-asks the notary; the batch is then anchored
        with mock.patch("claim_witness.sealer.CHARGE_SWEEP_ROWS", 0):  # the sweep reads nothing, so the account stays
            s.witness.sealer.tick()
        self.assertEqual([r["payload_id"] for r in s.storage.uncharged_rows(500)], [a["record_id"]])

    def test_a_record_deleted_before_anchoring_is_still_charged(self):
        s = self.stack()
        self.notary.final = False
        out = check(s, visibility="private")  # an owner delete is for private records
        code, kept, _ = s.call("POST", f"/v1/records/{out['record_id']}/keep",
                               {"envelope": out["envelope"], "disclosure": out["disclosure"]})
        self.assertEqual(code, 200, kept)
        code, gone, _ = s.call("DELETE", f"/v1/records/{out['record_id']}")
        self.assertEqual(code, 200, gone)
        self.close(s)
        self.notary.final = True
        s.witness.sealer.tick()
        items = self.feed(s)[1]["items"]
        self.assertEqual([self.payload(i["envelope"])["predicate"]["record_id"] for i in items], [out["record_id"]])

    def test_only_claim_records_with_an_account_are_charged(self):
        s = self.stack()
        out = check(s)
        row = [r for r in s.storage.signing_log() if r["payload_id"] == out["record_id"]][0]
        s.storage.clear_log_account(row["seq"])  # as a row from before migration 012
        self.close(s)
        self.assertEqual(self.feed(s)[1]["items"], [])

    def test_paging_after_and_limit(self):
        s = self.stack()
        for q in ("one quote", "two quote", "three quote"):
            check(s, quote=q)
        self.close(s)
        full = self.feed(s)[1]
        seqs = [i["seq"] for i in full["items"]]
        self.assertEqual(len(seqs), 3)
        first = self.feed(s, limit=2)[1]
        self.assertEqual([i["seq"] for i in first["items"]], seqs[:2])
        self.assertEqual(first["next"], seqs[1])
        rest = self.feed(s, after=first["next"], limit=2)[1]
        self.assertEqual([i["seq"] for i in rest["items"]], seqs[2:])
        self.assertEqual(self.feed(s, after=seqs[-1])[1], {"items": [], "next": seqs[-1]})

    def test_operator_only_and_bad_queries(self):
        s = self.stack()
        self.assertEqual(self.feed(s, key=None)[0], 401)
        self.assertEqual(self.feed(s, key="dev-key-a-0123456789abcdef")[0], 403)
        for bad in ("/v1/seal-charges?after=-1", "/v1/seal-charges?after=x", "/v1/seal-charges?limit=0",
                    "/v1/seal-charges?limit=501"):
            self.assertEqual(s.call("GET", bad, key=OP_KEY)[0], 422, bad)


class Schema(unittest.TestCase):
    def test_the_signer_refuses_a_bad_statement(self):
        s = h.Stack(serve=False)
        try:
            info = s.signer.info()
            w = {"id": s.witness_id, "key_id": info["key_id"], "key_list_seq": info["key_list_seq"]}
            good = schemas.seal_charge_statement({"record_id": "ab" * 32, "account": "acct_a", "batch_id": "cd" * 32,
                                                  "leaves": 3, "chain": "base", "tx_hash": "0x" + "ef" * 32, "block": 7,
                                                  "block_time": "2026-12-04T13:20:00Z", "total_wei": "5", "rate": None,
                                                  "credits": 1, "usd": None, "share_wei": None, "reason": "no-rate",
                                                  "at": h.iso(s.clock()), "witness": w})
            s.signer.sign(schemas.SEAL_CHARGE_TYPE, good)
            for k, v in (("credits", 0), ("credits", "1"), ("account", ""), ("chain", "base-sepolia"), ("leaves", 0),
                         ("reason", "because")):
                bad = json.loads(json.dumps(good))
                bad["predicate"][k] = v
                bad["subject"][0]["digest"]["sha256"] = ids.sha256_hex(jcs.canonical(bad["predicate"]))
                with self.assertRaises(Exception, msg=(k, v)):
                    s.signer.sign(schemas.SEAL_CHARGE_TYPE, bad)
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
