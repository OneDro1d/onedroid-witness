"""D6 seal charge input (trilix 3f13d5de point 1, under Michal's 28 Nov rule "3x the exact amount, with a 1 credit minimum"):
the charge stays uncoded in this PR, but what it needs is recorded. Each landed anchor on a public chain whose RPC the witness
is given (WITNESS_CHAIN_RPC, "CHAIN=URL" comma-separated, the chains of verify.PUBLIC_CHAINS) gets its transaction receipt's
gasUsed, effectiveGasPrice and l1Fee (Base receipts carry it), and the total wei (gasUsed x effectiveGasPrice + l1Fee), kept with
the seal (the batch's notary result) and so shown in the seal view. Amounts are decimal strings (wei overflows a JSON double).

A receipt that cannot be read (RPC down, an RPC for another chain, no receipt yet, a receipt for another transaction) is
`receipt: null` with `receipt_error` saying why, and never holds the seal back: the state is the notary's alone. A receipt read
once is kept on the next notary repeat (the same chain and transaction) and not read again; an error is read again.

Every test runs with no network: the fake JSON-RPC server of test_verify_chain answers eth_chainId and eth_getTransactionReceipt."""
import pathlib
import unittest

from claim_witness import receipts, service
from tests_claim import helpers as h
from tests_claim.fake_seal import FakeNotary
from tests_claim.test_sealer import check
from tests_claim.test_verify_chain import FakeRpc

ROOT = pathlib.Path(__file__).resolve().parent.parent
GAS, PRICE, L1 = 23932, 1_200_000, 196_000_000_000  # about 0.000000225 ETH, an anchor's cost on Base today


def receipt(tx_hash, gas=GAS, price=PRICE, l1=L1):
    out = {"transactionHash": tx_hash, "status": "0x1", "gasUsed": hex(gas), "effectiveGasPrice": hex(price),
           "blockNumber": "0x3e9"}
    if l1 is not None:
        out["l1Fee"] = hex(l1)
    return out


class Setting(unittest.TestCase):
    def test_unset_or_empty_is_no_reader(self):
        self.assertEqual(receipts.settings({}), {})
        self.assertEqual(receipts.settings({"WITNESS_CHAIN_RPC": "  "}), {})
        self.assertIsNone(receipts.from_env({}))

    def test_chain_equals_url_pairs_for_the_public_chains(self):
        env = {"WITNESS_CHAIN_RPC": " base=https://mainnet.base.org , base-sepolia=https://sepolia.base.org "}
        self.assertEqual(receipts.settings(env), {"base": "https://mainnet.base.org",
                                                  "base-sepolia": "https://sepolia.base.org"})
        self.assertEqual(receipts.from_env(env).chains, ["base", "base-sepolia"])

    def test_a_bad_value_stops_the_start(self):
        for bad in ("https://sepolia.base.org",  # a bare URL: the service names the chain, always
                    "lab-qbft=https://x.example",  # the operator's own chain is never read for a charge
                    "ethereum=https://x.example", "base=ftp://x.example", "base=https://a.example,base=https://b.example",
                    "base="):
            with self.assertRaises(ValueError, msg=bad):
                receipts.settings({"WITNESS_CHAIN_RPC": bad})

    def test_config_carries_it(self):
        self.assertIsNone(service.Config(witness_id="w", attempt_key=b"A" * 32, master_key=b"M" * 32).receipts)
        reader = receipts.ReceiptReader({"base": "https://mainnet.base.org"})
        cfg = service.Config(witness_id="w", attempt_key=b"A" * 32, master_key=b"M" * 32, receipts=reader)
        self.assertIs(cfg.receipts, reader)


class Wiring(unittest.TestCase):
    def test_run_api_builds_it_and_names_the_chains(self):
        text = (ROOT / "claim_witness" / "__main__.py").read_text()
        self.assertIn("receipts=receipts.from_env(env)", text)
        self.assertIn("WITNESS_CHAIN_RPC", text.split('"""', 2)[1])  # documented with the other settings
        self.assertIn("anchor receipts", text)

    def test_dev_reads_base_sepolia_receipts(self):
        text = (ROOT / "k8s" / "claim-dev.yaml").read_text()
        self.assertIn('{name: WITNESS_CHAIN_RPC, value: "base-sepolia=https://sepolia.base.org"}', text)

    def test_readme_decision(self):
        text = (ROOT / "README_CLAIM.md").read_text()
        dec = text.split("256. **Base mainnet is a public chain", 1)[1].split("\n257. ", 1)[0]
        for part in ("WITNESS_CHAIN_RPC", "gas_used", "effective_gas_price", "l1_fee", "total_wei", "receipt_error"):
            self.assertIn(part, dec)


class Receipts(unittest.TestCase):
    def setUp(self):
        self.rpc = FakeRpc()  # answers chain id 84532 (base-sepolia)
        self.notary = None

    def tearDown(self):
        self.rpc.close()

    def stack(self, chains=("base-sepolia",), rpcs=None, final=True):
        clock = h.Clock()
        self.notary = FakeNotary(clock, chains=list(chains), final=final)
        reader = receipts.ReceiptReader(rpcs if rpcs is not None else {"base-sepolia": self.rpc.url})
        return h.Stack(clock=clock, config_overrides={"notary": self.notary, "batch_interval_s": 3600, "receipts": reader})

    def close_batch(self, s):
        out = check(s)
        s.clock.advance(3601)
        s.witness.sealer.tick()
        code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
        self.assertEqual(code, 200, seal)
        return seal

    def serve_all(self, **kw):
        """Answer a receipt for whatever hash is asked (the fake notary's hash depends on the header, known only at seal time)."""
        rpc = self.rpc

        class Any(dict):
            def get(self, key, default=None):
                return receipt(key, **kw)

        rpc.receipts = Any()

    def anchor(self, seal, chain="base-sepolia"):
        return [a for a in seal["notary"]["anchors"] if a["chain"] == chain][0]

    def test_a_landed_anchor_carries_its_receipt_in_the_seal_view(self):
        self.serve_all()
        s = self.stack()
        try:
            seal = self.close_batch(s)
            self.assertEqual(seal["state"], "anchored")
            a = self.anchor(seal)
            self.assertEqual(a["receipt"], {"gas_used": str(GAS), "effective_gas_price": str(PRICE), "l1_fee": str(L1),
                                            "total_wei": str(GAS * PRICE + L1)})
            self.assertNotIn("receipt_error", a)
            methods = [m for m, _ in self.rpc.calls]
            self.assertEqual(methods, ["eth_chainId", "eth_getTransactionReceipt"])
            self.assertEqual(self.rpc.calls[1][1], [a["tx_hash"]])
        finally:
            s.close()

    def test_a_receipt_without_l1_fee_is_the_l2_cost_alone(self):
        self.serve_all(l1=None)
        s = self.stack()
        try:
            a = self.anchor(self.close_batch(s))
            self.assertEqual(a["receipt"], {"gas_used": str(GAS), "effective_gas_price": str(PRICE), "l1_fee": None,
                                            "total_wei": str(GAS * PRICE)})
        finally:
            s.close()

    def test_an_rpc_for_another_chain_is_never_read_as_this_one(self):
        self.serve_all()
        self.rpc.chain_id = 8453
        s = self.stack()
        try:
            seal = self.close_batch(s)
            self.assertEqual(seal["state"], "anchored")  # the seal is never held back by a receipt
            a = self.anchor(seal)
            self.assertIsNone(a["receipt"])
            self.assertIn("8453", a["receipt_error"])
            self.assertNotIn("eth_getTransactionReceipt", [m for m, _ in self.rpc.calls])
        finally:
            s.close()

    def test_an_rpc_that_is_down_leaves_the_seal_anchored_and_names_no_url_path(self):
        self.rpc.error = "http"
        s = self.stack(rpcs={"base-sepolia": self.rpc.url + "/v2/SECRET-API-KEY"})
        try:
            seal = self.close_batch(s)
            self.assertEqual(seal["state"], "anchored")
            a = self.anchor(seal)
            self.assertIsNone(a["receipt"])
            self.assertTrue(a["receipt_error"], a)
            self.assertNotIn("SECRET-API-KEY", a["receipt_error"])
        finally:
            s.close()

    def test_no_receipt_yet(self):
        s = self.stack()  # the fake RPC knows no receipt: a real node answers null for a transaction not yet mined
        try:
            a = self.anchor(self.close_batch(s))
            self.assertIsNone(a["receipt"])
            self.assertIn("no receipt", a["receipt_error"])
        finally:
            s.close()

    def test_a_receipt_for_another_transaction_is_refused(self):
        rpc = self.rpc

        class Other(dict):
            def get(self, key, default=None):
                return receipt("0x" + "ee" * 32)

        rpc.receipts = Other()
        s = self.stack()
        try:
            a = self.anchor(self.close_batch(s))
            self.assertIsNone(a["receipt"])
            self.assertIn("another transaction", a["receipt_error"])
        finally:
            s.close()

    def test_an_unreadable_receipt_is_refused(self):
        rpc = self.rpc

        class Junk(dict):
            def get(self, key, default=None):
                return dict(receipt(key), gasUsed="lots")

        rpc.receipts = Junk()
        s = self.stack()
        try:
            a = self.anchor(self.close_batch(s))
            self.assertIsNone(a["receipt"])
            self.assertTrue(a["receipt_error"])
        finally:
            s.close()

    def test_a_chain_without_an_rpc_and_the_own_chain_get_no_receipt_field(self):
        self.serve_all()
        s = self.stack(chains=("lab-qbft", "base-sepolia", "base"))
        try:
            seal = self.close_batch(s)
            self.assertNotIn("receipt", self.anchor(seal, "lab-qbft"))
            self.assertNotIn("receipt", self.anchor(seal, "base"))  # no RPC given for base
            self.assertEqual(self.anchor(seal, "base-sepolia")["receipt"]["total_wei"], str(GAS * PRICE + L1))
        finally:
            s.close()

    def test_a_receipt_read_once_is_kept_on_the_next_notary_repeat(self):
        self.serve_all()
        s = self.stack(final=False)  # base-sepolia answers final:false at write time: the batch stays pending, asked again
        try:
            seal = self.close_batch(s)
            self.assertEqual(seal["state"], "pending")
            first = self.anchor(seal)["receipt"]
            self.assertIsNotNone(first)
            self.notary.final = True
            s.witness.sealer.tick()
            bid = seal["batch_header"]["batch_id"]
            again = s.storage.get_batch(bid)["notary"]
            self.assertEqual(again["anchors"][0]["receipt"], first)
            self.assertEqual([m for m, _ in self.rpc.calls].count("eth_getTransactionReceipt"), 1)
        finally:
            s.close()

    def test_an_error_is_read_again_on_the_next_repeat(self):
        self.rpc.error = "http"
        s = self.stack(final=False)
        try:
            seal = self.close_batch(s)
            self.assertIsNone(self.anchor(seal)["receipt"])
            self.rpc.error = None
            self.serve_all()
            self.notary.final = True
            s.witness.sealer.tick()
            again = s.storage.get_batch(seal["batch_header"]["batch_id"])["notary"]
            self.assertEqual(again["anchors"][0]["receipt"]["gas_used"], str(GAS))
            self.assertNotIn("receipt_error", again["anchors"][0])
        finally:
            s.close()

    def test_a_failed_notary_answer_reads_nothing(self):
        s = self.stack()
        try:
            self.notary.fail = True
            seal = self.close_batch(s)
            self.assertEqual(seal["notary"]["status"], "failed")
            self.assertEqual(self.rpc.calls, [])
        finally:
            s.close()

    def test_a_reader_that_raises_never_fails_the_seal(self):
        class Broken(receipts.ReceiptReader):
            def add_receipts(self, result, previous=None):
                raise RuntimeError("boom")

        clock = h.Clock()
        s = h.Stack(clock=clock, config_overrides={"notary": FakeNotary(clock), "batch_interval_s": 3600,
                                                   "receipts": Broken({"base-sepolia": self.rpc.url})})
        try:
            seal = self.close_batch(s)
            self.assertEqual((seal["state"], seal["notary"]["status"]), ("anchored", "landed"))
            self.assertNotIn("receipt", seal["notary"]["anchors"][0])
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
