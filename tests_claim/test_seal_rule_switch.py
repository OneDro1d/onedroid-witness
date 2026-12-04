"""The price list's seal sentence follows WITNESS_SEAL_CHARGE (decisions 257-259; trilix's launch gate, 4 Dec 2026).

Before, GET /v1/price said "Sealing costs 0 credits while records are anchored on Base Sepolia ... On Base mainnet a seal will
cost 3x ...", while production already anchors on Base mainnet (decision 256) and the charge starts when WITNESS_SEAL_CHARGE=1.
Now each state has one true sentence, and GET /v1/price (`seal`) and GET /v1/models (`seal`) serve the one in force:
- off: sealing costs 0 credits; once the charge is on, a public record sealed on Base mainnet will cost 3x its share of the
  anchor's gas fee, at least 1 credit (true on a Base Sepolia deployment too, so it names no chain the records are on);
- on: what is charged (a public record in a batch anchored on Base mainnet: 3x its exact share of the gas fee, at least 1
  credit, free-allowance checks included: service.py charges every public-tier record) and what is not (Base Sepolia only,
  OneDroid's own chain, own-tier records)."""
import unittest

from claim_witness import judge
from tests_claim import helpers as h

OFF = ("Sealing costs 0 credits: the seal charge is not switched on. Once it is, a public record sealed in a batch anchored on "
       "Base mainnet will cost 3x its exact share of the anchor's gas fee, at least 1 credit, and this line will say so.")
ON = ("A public record sealed in a batch anchored on Base mainnet costs 3x its exact share of the anchor's gas fee, at least 1 "
      "credit, including checks made under a free allowance. Records sealed only on Base Sepolia or on OneDroid's own chain, "
      "and own-tier records (your own model key), cost 0 for sealing.")


class Texts(unittest.TestCase):
    def test_the_two_sentences(self):
        self.assertEqual(judge.SEAL_RULE_OFF, OFF)
        self.assertEqual(judge.SEAL_RULE_ON, ON)
        self.assertEqual(judge.seal_rule(False), OFF)
        self.assertEqual(judge.seal_rule(True), ON)

    def test_the_old_sentence_is_gone(self):
        # it said records are anchored on Base Sepolia, false on production since decision 256
        self.assertFalse(hasattr(judge, "SEAL_RULE"))
        for t in (OFF, ON):
            self.assertNotIn("while records are anchored on Base Sepolia", t)


class Served(unittest.TestCase):
    def served(self, on):
        s = h.Stack(config_overrides={"seal_charge": on})
        self.addCleanup(s.close)
        code, pl, _ = s.call("GET", "/v1/price", key=None)
        self.assertEqual(code, 200, pl)
        code, doc, _ = s.call("GET", "/v1/models", key=None)
        self.assertEqual(code, 200, doc)
        return pl["seal"], doc["seal"]

    def test_switch_off_serves_the_off_sentence(self):
        self.assertEqual(self.served(False), (OFF, OFF))

    def test_switch_on_serves_the_on_sentence(self):
        self.assertEqual(self.served(True), (ON, ON))


if __name__ == "__main__":
    unittest.main()
