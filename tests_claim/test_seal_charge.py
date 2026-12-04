"""The seal charge (D6 follow-up; Michal 28 Nov 2026: "zero until mainnet, 3x the exact amount, with a 1 credit minimum"; trilix
3f13d5de point 3 and 4 Dec 2026). A record sealed in a batch whose Base MAINNET anchor landed costs

    credits = max(1, ceil(3 x usd / 0.001)),   usd = (total_wei / leaves) x answer / 10^decimals / 10^18

in decimal arithmetic, where total_wei is the anchor's receipt (decision 256), leaves is the batch's size and answer/decimals is
the Chainlink ETH / USD feed on Base (Shared SVR 0x50015f8b17fb2C290Dde41fDc246ed0dcEE93a8b, from Chainlink's own docs), read
with eth_call at the anchor's own block through the same RPC, so anyone can read the same figure again. The anchor keeps the
reading as `rate: {feed, round_id, answer, decimals, updated_at}`. The 1-credit minimum, with a reason, when: the anchor has no
receipt (`no-receipt`, no backfill), no rate (`no-rate`), no block time (`no-block-time`), an answer older than 2 x the
feed's heartbeat (2400 s) at the anchor's block time (`rate-stale`), or an answer <= 0 (`rate-invalid`). Base Sepolia,
lab-qbft and own batches cost nothing: no `charge`. The seal is never withheld, whatever the charge.

Every test runs with no network: the fake JSON-RPC server of test_verify_chain answers eth_call for the feed."""
import pathlib
import unittest
from decimal import Decimal

from claim_witness import receipts, seal_charge
from tests_claim import helpers as h
from tests_claim.fake_seal import FakeNotary
from tests_claim.test_anchor_receipts import GAS, L1, PRICE, receipt
from tests_claim.test_sealer import check
from tests_claim.test_verify_chain import FakeRpc

ROOT = pathlib.Path(__file__).resolve().parent.parent
FEED = "0x50015f8b17fb2C290Dde41fDc246ed0dcEE93a8b"
ANSWER = 157526000000  # 1575.26 US$ per ETH, 8 decimals: the reading of 4 Dec 2026 13:18:42Z (runs/2026-12-04-chainlink-...)
UPDATED = 1796390322  # 2026-12-04T13:18:42Z
ROUND = 18446744073709571877


def word(n):
    return (n % (1 << 256)).to_bytes(32, "big").hex()  # two's complement for a negative int256


def round_data(answer=ANSWER, updated=UPDATED, round_id=ROUND):
    return "0x" + word(round_id) + word(answer) + word(updated) + word(updated) + word(round_id)


def rate(answer=ANSWER, decimals=8, updated="2026-12-04T13:18:42Z", round_id=ROUND):
    return {"feed": FEED, "round_id": str(round_id), "answer": str(answer), "decimals": decimals, "updated_at": updated}


def batch(anchors, size=1):
    return {"size": size, "state": "anchored", "header": {"size": size},
            "notary": {"status": "landed", "anchors": anchors}}


def base_anchor(total_wei=GAS * PRICE + L1, r="default", block_time="2026-12-04T13:20:00Z", **kw):
    a = {"chain": "base", "state": "landed", "tx_hash": "0x" + "ab" * 32, "block": 66000000, "block_time": block_time,
         "final": True, "receipt": None if total_wei is None else {"gas_used": "1", "effective_gas_price": "1",
                                                                   "l1_fee": None, "total_wei": str(total_wei)}}
    a["rate"] = rate() if r == "default" else r
    a.update(kw)
    return a


class Constants(unittest.TestCase):
    def test_the_rule_and_the_feed(self):
        self.assertEqual(seal_charge.FEED, FEED)
        self.assertEqual(seal_charge.CHAIN, "base")
        self.assertEqual(seal_charge.MARKUP, 3)
        self.assertEqual(seal_charge.MIN_CREDITS, 1)
        self.assertEqual(seal_charge.CREDIT_USD, Decimal("0.001"))
        self.assertEqual(seal_charge.STALE_S, 2400)


class Charge(unittest.TestCase):
    """charge_of(batch): pure, from the stored batch alone."""

    def test_three_times_the_exact_share_rounded_up(self):
        # 0.001 ETH over 4 leaves = 0.00025 ETH x 1575.26 = 0.393815 US$; x3 = 1.181445 US$ = 1181.445 -> 1182 credits
        c = seal_charge.charge_of(batch([base_anchor(total_wei=10 ** 15)], size=4))
        self.assertEqual(c, {"credits": 1182, "usd": "0.393815", "share_wei": "250000000000000", "chain": "base",
                             "tx_hash": "0x" + "ab" * 32, "block": 66000000, "rate": rate(), "reason": None})

    def test_integer_edges_exactly_one_credit_one_wei_more_and_zero(self):
        # trilix change 1: credits = max(1, ceil(3 x total x answer x 1000 / (leaves x 10^(decimals + 18)))) in integers.
        # At 1 US$ per ETH over 3 leaves, 10^15 wei is exactly 1 credit (3 x 10^15 x 10^8 x 1000 = 3 x 10^26 = 3 x 10^26)
        one = rate(answer=100000000)
        self.assertEqual(seal_charge.charge_of(batch([base_anchor(total_wei=10 ** 15, r=one)], size=3))["credits"], 1)
        self.assertEqual(seal_charge.charge_of(batch([base_anchor(total_wei=10 ** 15 + 1, r=one)], size=3))["credits"], 2)
        self.assertEqual(seal_charge.charge_of(batch([base_anchor(total_wei=2 * 10 ** 15, r=one)], size=3))["credits"], 2)
        self.assertEqual(seal_charge.charge_of(batch([base_anchor(total_wei=2 * 10 ** 15 + 1, r=one)], size=3))["credits"], 3)
        zero = seal_charge.charge_of(batch([base_anchor(total_wei=0, r=one)], size=3))
        self.assertEqual((zero["credits"], zero["reason"], zero["usd"], zero["share_wei"]), (1, None, "0", "0"))

    def test_a_share_that_does_not_divide_is_still_exact(self):
        # 10^15 + 2 wei over 3 leaves at 1 US$: 3 x (10^15 + 2) x 10^11 / (3 x 10^26) = 1.000000000000002 -> 2, never 1
        c = seal_charge.charge_of(batch([base_anchor(total_wei=10 ** 15 + 2, r=rate(answer=100000000))], size=3))
        self.assertEqual(c["credits"], 2)

    def test_the_row_names_the_anchor_block(self):
        c = seal_charge.charge_of(batch([base_anchor(block=12345, total_wei=None)]))
        self.assertEqual(c["block"], 12345)

    def test_an_anchor_today_is_the_minimum(self):
        # 2.25e-7 ETH (the test receipt) over 100 leaves x 1575.26 x 3 is far under 1 credit
        c = seal_charge.charge_of(batch([base_anchor()], size=100))
        self.assertEqual((c["credits"], c["reason"]), (1, None))
        self.assertEqual(c["share_wei"], str(Decimal(GAS * PRICE + L1) / 100))

    def test_exact_decimal_never_a_float(self):
        # 3 wei over 3 leaves at 1.00000001 US$ (8 decimals) is 1e-18 x 1.00000001 US$: exact in the usd string
        c = seal_charge.charge_of(batch([base_anchor(total_wei=3, r=rate(answer=100000001))], size=3))
        self.assertEqual(c["usd"], "1.00000001E-18")
        self.assertEqual(c["credits"], 1)

    def test_a_credit_boundary_is_not_rounded_up_twice(self):
        # 1 credit = 0.001 US$; x3 lands exactly on 3 credits when usd = 0.001
        wei = 10 ** 18 // 1000  # 0.001 ETH at 1 US$ per ETH (8 decimals) = 0.001 US$
        c = seal_charge.charge_of(batch([base_anchor(total_wei=wei, r=rate(answer=100000000))], size=1))
        self.assertEqual((c["usd"], c["credits"]), ("0.001", 3))

    def test_no_receipt_is_the_minimum_and_says_so(self):
        c = seal_charge.charge_of(batch([base_anchor(total_wei=None, receipt_error="no receipt yet")]))
        self.assertEqual((c["credits"], c["reason"], c["usd"], c["share_wei"]), (1, "no-receipt", None, None))

    def test_no_rate_is_the_minimum_and_says_so(self):
        for r in (None, "absent"):
            a = base_anchor(r=None if r is None else "default")
            if r == "absent":
                del a["rate"]
            c = seal_charge.charge_of(batch([a]))
            self.assertEqual((c["credits"], c["reason"]), (1, "no-rate"), r)
            self.assertIsNone(c["rate"])

    def test_stale_is_older_than_2400_s_at_the_block_time(self):
        at = "2026-12-04T13:58:42Z"  # 13:18:42 + 2400 s: not older than the bound
        self.assertIsNone(seal_charge.charge_of(batch([base_anchor(block_time=at)]))["reason"])
        c = seal_charge.charge_of(batch([base_anchor(block_time="2026-12-04T13:58:43Z")]))
        self.assertEqual((c["credits"], c["reason"]), (1, "rate-stale"))
        self.assertEqual(c["rate"], rate())  # the reading is kept even when it is not used

    def test_an_answer_newer_than_the_block_is_not_stale(self):
        self.assertIsNone(seal_charge.charge_of(batch([base_anchor(block_time="2026-12-04T13:00:00Z")]))["reason"])

    def test_an_answer_at_or_below_zero_is_the_minimum(self):
        for ans in (0, -1):
            c = seal_charge.charge_of(batch([base_anchor(total_wei=10 ** 18, r=rate(answer=ans))]))
            self.assertEqual((c["credits"], c["reason"]), (1, "rate-invalid"), ans)

    def test_no_block_time_is_the_minimum(self):
        c = seal_charge.charge_of(batch([base_anchor(block_time=None)]))
        self.assertEqual((c["credits"], c["reason"]), (1, "no-block-time"))

    def test_an_unreadable_rate_or_receipt_is_the_minimum_never_an_error(self):
        for a in (base_anchor(r=dict(rate(), answer="lots")), base_anchor(r=dict(rate(), decimals="8")),
                  base_anchor(r=dict(rate(), updated_at="yesterday")), dict(base_anchor(), receipt={"total_wei": "x"})):
            c = seal_charge.charge_of(batch([a]))
            self.assertEqual(c["credits"], 1, a)
            self.assertIsNotNone(c["reason"], a)

    def test_no_charge_without_a_landed_base_anchor(self):
        sepolia = dict(base_anchor(), chain="base-sepolia")
        qbft = dict(base_anchor(), chain="lab-qbft")
        for b in (batch([sepolia]), batch([qbft, sepolia]), batch([dict(base_anchor(), state="pending")]),
                  batch([dict(base_anchor(), tx_hash=None)]), batch([]),
                  dict(batch([base_anchor()]), notary={"status": "failed", "anchors": [base_anchor()]}),
                  dict(batch([base_anchor()]), notary=None), dict(batch([base_anchor()]), state="unanchored")):
            self.assertIsNone(seal_charge.charge_of(b), b)

    def test_the_first_landed_base_anchor_is_the_one_charged(self):
        two = [base_anchor(total_wei=10 ** 15), dict(base_anchor(total_wei=2 * 10 ** 15), tx_hash="0x" + "cd" * 32)]
        self.assertEqual(seal_charge.charge_of(batch(two, size=4))["tx_hash"], "0x" + "ab" * 32)

    def test_a_pending_batch_whose_base_anchor_landed_is_charged(self):
        # the batch waits for every anchor to be final; the base anchor landed and has its receipt and rate
        self.assertEqual(seal_charge.charge_of(dict(batch([base_anchor(total_wei=10 ** 15)], size=4), state="pending"))[
            "credits"], 1182)


class ReadRate(unittest.TestCase):
    def setUp(self):
        self.rpc = FakeRpc()
        self.rpc.chain_id = 8453
        self.addCleanup(self.rpc.close)

    def serve(self, data=None, decimals=8):
        self.rpc.eth_calls[(FEED.lower(), seal_charge.SEL_LATEST)] = data or round_data()
        self.rpc.eth_calls[(FEED.lower(), seal_charge.SEL_DECIMALS)] = "0x" + word(decimals)

    def test_reads_at_the_anchor_block(self):
        self.serve()
        r = seal_charge.read_rate(self.rpc.url, 66000000)
        self.assertEqual(r, rate())
        calls = [p for m, p in self.rpc.calls if m == "eth_call"]
        self.assertEqual(sorted(c[0]["data"] for c in calls), sorted([seal_charge.SEL_DECIMALS, seal_charge.SEL_LATEST]))
        for c in calls:
            self.assertEqual(c[0]["to"], FEED)
            self.assertEqual(c[1], hex(66000000))

    def test_a_negative_answer_is_read_as_negative(self):
        self.serve(round_data(answer=-5))
        self.assertEqual(seal_charge.read_rate(self.rpc.url, 1)["answer"], "-5")

    def test_errors_are_rate_errors(self):
        self.serve("0x1234")  # too short to be five words
        with self.assertRaises(seal_charge.RateError):
            seal_charge.read_rate(self.rpc.url, 1)
        self.rpc.eth_calls.clear()  # the RPC answers an error for an unknown call
        with self.assertRaises(seal_charge.RateError):
            seal_charge.read_rate(self.rpc.url, 1)
        self.rpc.error = "http"
        with self.assertRaises(seal_charge.RateError):
            seal_charge.read_rate(self.rpc.url, 1)


class Sealed(unittest.TestCase):
    """The sealer keeps the rate on the base anchor; the seal view carries the charge."""

    def setUp(self):
        self.rpc = FakeRpc()
        self.rpc.chain_id = 8453
        self.addCleanup(self.rpc.close)
        rpc = self.rpc

        class Any(dict):
            def get(self, key, default=None):
                return receipt(key)

        rpc.receipts = Any()
        rpc.eth_calls[(FEED.lower(), seal_charge.SEL_LATEST)] = round_data()
        rpc.eth_calls[(FEED.lower(), seal_charge.SEL_DECIMALS)] = "0x" + word(8)

    def stack(self, chains=("lab-qbft", "base"), final=True, rpcs=None):
        # the batch closes 3601 s on and the fake notary's block time is 60 s after the clock: 61 s after the feed's answer
        clock = h.Clock(UPDATED - 3600)
        self.notary = FakeNotary(clock, chains=list(chains), final=final,
                                 profile="hash/1-base" if "base" in chains else "hash/1")
        reader = receipts.ReceiptReader(rpcs if rpcs is not None else {"base": self.rpc.url})
        return h.Stack(clock=clock, config_overrides={"notary": self.notary, "batch_interval_s": 3600, "receipts": reader})

    def seal(self, s):
        out = check(s)
        s.clock.advance(3601)
        s.witness.sealer.tick()
        code, seal, _ = s.call("GET", f"/v1/records/{out['record_id']}/seal")
        self.assertEqual(code, 200, seal)
        return seal

    def base(self, seal):
        return [a for a in seal["notary"]["anchors"] if a["chain"] == "base"][0]

    def test_the_base_anchor_keeps_its_rate_and_the_seal_view_has_the_charge(self):
        s = self.stack()
        try:
            seal = self.seal(s)
            self.assertEqual(seal["state"], "anchored")
            a = self.base(seal)
            self.assertEqual(a["rate"], dict(rate(), updated_at="2026-12-04T13:18:42Z"))
            self.assertEqual(seal["charge"]["credits"], 1)
            self.assertIsNone(seal["charge"]["reason"])
            self.assertEqual(seal["charge"]["tx_hash"], a["tx_hash"])
            self.assertEqual(seal["charge"]["share_wei"], str(Decimal(GAS * PRICE + L1) / seal["batch_header"]["size"]))
            self.assertNotIn("rate", [x for x in seal["notary"]["anchors"] if x["chain"] == "lab-qbft"][0])
        finally:
            s.close()

    def test_base_sepolia_has_no_rate_and_no_charge(self):
        self.rpc.chain_id = 84532
        s = self.stack(chains=("lab-qbft", "base-sepolia"), rpcs={"base-sepolia": self.rpc.url})
        try:
            seal = self.seal(s)
            a = [x for x in seal["notary"]["anchors"] if x["chain"] == "base-sepolia"][0]
            self.assertIn("receipt", a)
            self.assertNotIn("rate", a)
            self.assertNotIn("charge", seal)
            self.assertNotIn("eth_call", [m for m, _ in self.rpc.calls])
        finally:
            s.close()

    def test_a_rate_that_cannot_be_read_leaves_the_seal_anchored_at_the_minimum(self):
        self.rpc.eth_calls.clear()
        s = self.stack()
        try:
            seal = self.seal(s)
            self.assertEqual(seal["state"], "anchored")
            a = self.base(seal)
            self.assertIsNone(a["rate"])
            self.assertTrue(a["rate_error"])
            self.assertIsNotNone(a["receipt"])  # the receipt does not depend on the rate
            self.assertEqual((seal["charge"]["credits"], seal["charge"]["reason"]), (1, "no-rate"))
        finally:
            s.close()

    def test_a_rate_read_once_is_kept_and_an_error_read_again(self):
        s = self.stack(final=False)
        try:
            seal = self.seal(s)
            self.assertEqual(seal["state"], "pending")
            first = self.base(seal)["rate"]
            self.assertIsNotNone(first)
            n = [m for m, _ in self.rpc.calls].count("eth_call")
            self.notary.final = True
            s.witness.sealer.tick()
            again = s.storage.get_batch(seal["batch_header"]["batch_id"])["notary"]
            self.assertEqual([x for x in again["anchors"] if x["chain"] == "base"][0]["rate"], first)
            self.assertEqual([m for m, _ in self.rpc.calls].count("eth_call"), n)
        finally:
            s.close()
        self.rpc.eth_calls.clear()
        self.rpc.calls.clear()
        s = self.stack(final=False)
        try:
            seal = self.seal(s)
            self.assertIsNone(self.base(seal)["rate"])
            self.rpc.eth_calls[(FEED.lower(), seal_charge.SEL_LATEST)] = round_data()
            self.rpc.eth_calls[(FEED.lower(), seal_charge.SEL_DECIMALS)] = "0x" + word(8)
            self.notary.final = True
            s.witness.sealer.tick()
            again = s.storage.get_batch(seal["batch_header"]["batch_id"])["notary"]
            b = [x for x in again["anchors"] if x["chain"] == "base"][0]
            self.assertEqual(b["rate"]["answer"], str(ANSWER))
            self.assertNotIn("rate_error", b)
        finally:
            s.close()

    def test_a_charge_that_raises_never_fails_the_seal_view(self):
        s = self.stack()
        orig = seal_charge.charge_of
        try:
            seal_charge.charge_of = lambda b: (_ for _ in ()).throw(RuntimeError("boom"))
            seal = self.seal(s)
            self.assertEqual(seal["state"], "anchored")
            self.assertNotIn("charge", seal)
        finally:
            seal_charge.charge_of = orig
            s.close()


class Docs(unittest.TestCase):
    def test_readme_decision(self):
        text = (ROOT / "README_CLAIM.md").read_text()
        dec = text.split("257. **The seal charge", 1)[1].split("\n258. ", 1)[0]
        for part in (FEED, "eth_call", "2400", "no-receipt", "no-rate", "no-block-time", "rate-stale", "rate-invalid",
                     "max(1, ceil(3", "never withheld", "tests_claim/test_seal_charge.py"):
            self.assertIn(part, dec)


if __name__ == "__main__":
    unittest.main()
