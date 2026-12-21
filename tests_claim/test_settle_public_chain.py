"""A public batch settles on its public chain (trilix, 21 Dec 2026, after the lab-qbft outage of 17:03Z: one of the three lab
nodes lost its peers, 8 notary transactions sat in its private pool, and every batch notarized 17:09-19:22Z stayed pending on
dev and prod although its Base anchor had landed and was final).

witness-verify checks the public chains only and SKIPs lab-qbft (the operator's own chain, not claimed as checked), so
holding a public batch for lab-qbft adds no proof a reader can check. Rule:
- a PUBLIC batch whose notary answer is not every chain landed, but whose public-chain anchors (base, base-sepolia) are all
  landed with a transaction and a block and final, is settled: status "landed", the chains still out named in
  `pending_chains`, the batch "anchored";
- a settled batch is asked again in the background (at most every SETTLED_RETRY_S); only an answer with every chain landed
  replaces its notary result, and it never goes back to pending;
- a public anchor not final, without a transaction, or missing keeps the batch pending as before; an OWN batch (lab-qbft is
  its only chain) is never settled this way."""
import io
import unittest

from claim_witness import notary as notary_mod, sealer, verify
from tests_claim import test_keep_api as k


def anchor(chain, state, tx=True, final=True, block=1000):
    return {"chain": chain, "state": state, "tx_hash": ("0x" + "ab" * 32) if tx else None,
            "block": block if state == "landed" else None,
            "block_time": "2026-12-21T17:19:54Z" if state == "landed" else None, "explorer_url": None,
            "final": final if state == "landed" else None}


class Scripted:
    """A notary whose next answers are set by `mode`: partial (lab-qbft in doubt, base-sepolia landed and final), nonfinal (the
    same with base-sepolia final:false), notx (base-sepolia landed with no transaction), full (both landed and final),
    failed (nothing)."""

    profile = "hash/1"

    def __init__(self, chain="base-sepolia"):
        self.mode, self.calls, self.attempts, self.chain = "partial", [], [], chain

    def seal(self, over_hex, max_attempts=10):
        self.calls.append(over_hex)
        self.attempts.append(max_attempts)
        base = {"profile": self.profile, "over": "sha256:" + over_hex, "key": over_hex}
        c = self.chain
        if self.mode == "failed":
            return dict(base, status="failed", anchors=[], reason="not_landed: fake")
        if self.mode == "full":
            return dict(base, status="landed", reason=None, anchors=[anchor("lab-qbft", "landed", block=7), anchor(c, "landed")])
        public = {"partial": anchor(c, "landed"), "nonfinal": anchor(c, "landed", final=False),
                  "notx": anchor(c, "landed", tx=False)}[self.mode]
        return dict(base, status="failed", anchors=[anchor("lab-qbft", "in_doubt", tx=False), public],
                    reason="not_landed: 10 attempt(s) in 60 s; the last: 202 (lab-qbft in_doubt, base-sepolia landed)")


class SettleOnPublicChain(k.Base, unittest.TestCase):
    ndim = False

    def setUp(self):
        super().setUp()
        self.fake = Scripted()
        self.s.witness.cfg.notary = self.fake

    def sealed(self, mode="partial"):
        self.fake.mode = mode
        out = self.check()
        self.keep(out)
        self.seal_all()
        return out["record_id"]

    def seal_of(self, rid):
        code, seal, _ = self.get(rid, suffix="/seal")
        self.assertEqual(code, 200, seal)
        return seal

    def test_a_final_public_anchor_settles_the_batch(self):
        seal = self.seal_of(self.sealed())
        self.assertEqual(seal["state"], "anchored", seal)
        self.assertEqual(seal["notary"]["status"], "landed")
        self.assertEqual(seal["notary"]["pending_chains"], ["lab-qbft"])
        self.assertEqual({a["chain"]: a["state"] for a in seal["notary"]["anchors"]},
                         {"lab-qbft": "in_doubt", "base-sepolia": "landed"})

    def test_a_settled_seal_verifies_offline(self):
        rid = self.sealed()
        code, data = self.raw_get(f"/v1/records/{rid}/bundle")
        self.assertEqual(code, 200, data[:200])
        d, _ = k.Bundles.unpack(self, data)  # the bundle helper, without inheriting Bundles' own tests
        buf = io.StringIO()
        self.assertEqual(verify.main(["--bundle", str(d)], out=buf), 0, buf.getvalue())
        self.assertIn("PASS seal", buf.getvalue())
        self.assertNotIn("FAIL", buf.getvalue())

    def test_a_public_anchor_not_final_keeps_it_pending(self):
        seal = self.seal_of(self.sealed("nonfinal"))
        self.assertEqual(seal["state"], "pending", seal)
        self.assertNotIn("pending_chains", seal["notary"])

    def test_a_public_anchor_without_a_transaction_keeps_it_pending(self):
        self.assertEqual(self.seal_of(self.sealed("notx"))["state"], "pending")

    def test_nothing_landed_keeps_it_pending(self):
        self.assertEqual(self.seal_of(self.sealed("failed"))["state"], "pending")

    def test_a_settled_batch_is_asked_again_and_a_full_landing_replaces_it(self):
        rid = self.sealed()
        n = len(self.fake.calls)
        self.s.witness.sealer.tick()  # inside SETTLED_RETRY_S: not asked yet
        self.assertEqual(len(self.fake.calls), n)
        self.fake.mode = "full"
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        self.assertEqual(len(self.fake.calls), n + 1)
        seal = self.seal_of(rid)
        self.assertEqual(seal["state"], "anchored")
        self.assertNotIn("pending_chains", seal["notary"])
        self.assertEqual({a["chain"]: a["state"] for a in seal["notary"]["anchors"]},
                         {"lab-qbft": "landed", "base-sepolia": "landed"})
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        self.assertEqual(len(self.fake.calls), n + 1)  # every chain landed: never asked again

    def verified(self, rid):
        code, data = self.raw_get(f"/v1/records/{rid}/bundle")
        self.assertEqual(code, 200, data[:200])
        d, _ = k.Bundles.unpack(self, data)
        buf = io.StringIO()
        self.assertEqual(verify.main(["--bundle", str(d)], out=buf), 0, buf.getvalue())
        return buf.getvalue()

    @staticmethod
    def anchored_at(out):
        line = next(x for x in out.splitlines() if x.startswith("PASS seal:"))
        return line.rsplit(" at ", 1)[1]

    def test_verify_says_the_pending_chain_and_the_time_never_moves(self):
        rid = self.sealed()
        before = self.verified(rid)
        self.assertIn("NOTE seal-pending: lab-qbft has not landed yet", before)
        self.fake.mode = "full"
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        after = self.verified(rid)
        self.assertNotIn("NOTE seal-pending", after)
        self.assertEqual(self.anchored_at(after), self.anchored_at(before))  # the public chain's time, before and after
        self.assertIn("RESULT: PASS", before)
        self.assertIn("RESULT: PASS", after)

    def test_settled_batches_ask_once_each_and_a_few_per_round(self):
        rids = [self.sealed() for _ in range(sealer.SETTLED_RETRY_BATCHES + 2)]
        self.assertEqual(len(set(rids)), 1)  # the same claim each time: one record, but each seal_all closed a new batch
        batches = [b["id"] for b in self.s.storage.batches("anchored") if (b.get("notary") or {}).get("pending_chains")]
        self.assertGreaterEqual(len(batches), sealer.SETTLED_RETRY_BATCHES + 1)
        n = len(self.fake.calls)
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        first = self.fake.calls[n:]
        self.assertEqual(len(first), sealer.SETTLED_RETRY_BATCHES)  # bounded per round
        self.assertEqual(set(self.fake.attempts[n:]), {1})  # one attempt each, never the 60 s loop
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        asked = set(first) | set(self.fake.calls[n + len(first):])
        self.assertEqual(len(asked), len(batches))  # the next round asks the ones left out first

    def test_a_second_tick_inside_the_window_asks_no_settled_batch(self):
        # trilix's gate of #86 at 365f1b8 (F1): the round gate keeps the cap of SETTLED_RETRY_BATCHES asks per window; without
        # it a tick 30 s later asked the batches the first round left out (5 vs up to every settled batch per 10 minutes)
        for _ in range(sealer.SETTLED_RETRY_BATCHES + 3):
            self.sealed()
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        n = len(self.fake.calls)
        self.clock.advance(30)
        self.s.witness.sealer.tick()
        self.assertEqual(self.fake.calls[n:], [])

    def test_a_settled_batch_is_no_longer_asked_after_retry_days(self):
        rid = self.sealed()
        old = self.seal_of(rid)["notary"]["key"]
        self.clock.advance(sealer.SETTLED_RETRY_DAYS * 86400 + 1)
        n = len(self.fake.calls)
        self.s.witness.sealer.tick()  # closes a new batch (the old one's header leaf), which settles and is not asked again
        self.assertNotIn(old, self.fake.calls[n:])
        self.assertEqual(len(self.fake.calls[n:]), len(set(self.fake.calls[n:])))  # nothing asked twice in one tick

    def test_a_settled_base_batch_is_charged_once_and_never_again(self):
        self.fake.chain = "base"
        self.s.witness.cfg.seal_charge = True
        self.sealed()
        self.s.witness.sealer.tick()
        self.assertEqual(len(self.s.storage.seal_charges(0, 100)), 1)  # charged at the Base settle
        self.fake.mode = "full"
        self.clock.advance(sealer.SETTLED_RETRY_S + 1)
        self.s.witness.sealer.tick()
        self.s.witness.sealer.tick()
        self.assertEqual(len(self.s.storage.seal_charges(0, 100)), 1)  # lab-qbft landing charges nothing

    def test_a_settled_batch_never_goes_back(self):
        rid = self.sealed()
        before = self.seal_of(rid)
        for mode in ("failed", "nonfinal", "partial"):
            self.fake.mode = mode
            self.clock.advance(sealer.SETTLED_RETRY_S + 1)
            self.s.witness.sealer.tick()
            self.assertEqual(self.seal_of(rid), before, mode)


class SettleRule(unittest.TestCase):
    def partial(self, **over):
        res = {"status": "failed", "profile": "hash/1", "over": "sha256:" + "00" * 32, "key": "00" * 32, "reason": "x",
               "anchors": [anchor("lab-qbft", "in_doubt", tx=False), anchor("base", "landed")]}
        res.update(over)
        return res

    def test_prod_base_mainnet_settles(self):
        out = sealer.settle_public(self.partial(), "public")
        self.assertEqual((out["status"], out["pending_chains"]), ("landed", ["lab-qbft"]))
        self.assertTrue(notary_mod.all_final(out))

    def test_an_own_batch_is_never_settled(self):
        res = self.partial(anchors=[anchor("lab-qbft", "in_doubt", tx=False)])
        self.assertEqual(sealer.settle_public(res, "own"), res)

    def test_an_own_batch_naming_a_public_chain_is_never_settled_either(self):
        res = self.partial()  # lab-qbft in doubt and base landed and final, but the batch is own (own_seal_guard's case)
        self.assertEqual(sealer.settle_public(res, "own"), res)

    def test_every_public_anchor_must_be_final(self):
        res = self.partial(anchors=[anchor("lab-qbft", "in_doubt", tx=False), anchor("base", "landed"),
                                    anchor("base-sepolia", "landed", final=False)])
        self.assertEqual(sealer.settle_public(res, "public"), res)

    def test_nothing_out_but_not_landed_is_unchanged(self):
        # a failed answer whose chains all landed (the notary's 200 was refused, e.g. for another key) is never settled here
        res = self.partial(anchors=[anchor("lab-qbft", "landed"), anchor("base", "landed")], reason="bad_answer: x")
        self.assertEqual(sealer.settle_public(res, "public"), res)
        only = self.partial(anchors=[anchor("base", "landed")], reason="bad_answer: x")
        self.assertEqual(sealer.settle_public(only, "public"), only)

    def test_a_result_with_no_public_chain_is_unchanged(self):
        res = self.partial(anchors=[anchor("lab-qbft", "in_doubt", tx=False)])
        self.assertEqual(sealer.settle_public(res, "public"), res)

    def test_a_full_landing_is_unchanged(self):
        res = self.partial(status="landed", reason=None, anchors=[anchor("lab-qbft", "landed"), anchor("base", "landed")])
        self.assertEqual(sealer.settle_public(res, "public"), res)

    def test_all_final_ignores_only_the_pending_chains(self):
        out = sealer.settle_public(self.partial(), "public")
        out["anchors"][0]["final"] = False  # a pending chain's own field never holds the batch
        self.assertTrue(notary_mod.all_final(out))
        out["anchors"][1]["final"] = False  # a settled public chain's still does
        self.assertFalse(notary_mod.all_final(out))


if __name__ == "__main__":
    unittest.main()
