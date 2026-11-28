"""M-20261128-SIGNER-KEYS SPEC A6 (amendment after the Indie review) and the observe receipt:

A6a GET /v1/agent-keys answers {"witness_id", "keys"}, so an MCP-only agent learns the witness id it signs for.
A6b the `agent` block is not part of the Idempotency-Key request hash: a resend of the same check with the same
    Idempotency-Key and a FRESH agent block answers the first record (not 409), does nothing new, and does not use its nonce.
OBS a signed observe leaves a signed "observe" action receipt (target the URL, result the observation id) naming the agent,
    shown under the observation's "actions"; an unsigned observe leaves none. The observation payload is unchanged."""
import unittest

from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, obj_item, request
from tests_claim.test_agent_keys import WITNESS, v2_block


class ListNamesTheWitness(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack()

    def tearDown(self):
        self.s.close()

    def test_the_list_answers_the_witness_id(self):
        self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(h.seed(260)))})
        code, out, _ = self.s.call("GET", "/v1/agent-keys")
        self.assertEqual(code, 200, out)
        self.assertEqual(set(out), {"witness_id", "keys"})
        self.assertEqual(out["witness_id"], WITNESS)
        self.assertEqual(len(out["keys"]), 1)


class IdempotencyIgnoresTheAgent(k.Base, unittest.TestCase):
    ndim = False

    def setUp(self):
        super().setUp()
        self.seed = h.seed(261)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.seed))})
        self.kid = a["agent_key_id"]

    def test_a_resend_with_a_fresh_block_answers_the_first_record(self):
        c = claim("match.exact")
        ev = [obj_item("submitted", b"a6"), obj_item("target", b"a6")]
        first = h.agent_block(self.seed, self.kid, WITNESS, c, ev, "nonce-a6-first", h.iso(self.clock()))
        code, one, _ = self.s.witness_call(dict(request(c, ev, "private"), agent=first), headers={"Idempotency-Key": "idem-a6-1"})
        self.assertEqual(code, 200, one)
        n = self.s.log_count()
        self.s.clock.advance(5)
        fresh = h.agent_block(self.seed, self.kid, WITNESS, c, ev, "nonce-a6-fresh", h.iso(self.clock()))
        code, two, _ = self.s.witness_call(dict(request(c, ev, "private"), agent=fresh), headers={"Idempotency-Key": "idem-a6-1"})
        self.assertEqual(code, 200, two)
        self.assertEqual(two["record_id"], one["record_id"])
        self.assertEqual(self.s.log_count(), n)  # nothing new was signed
        # the fresh block's nonce was not used: it still signs a new check
        c2 = claim("match.exact")
        ev2 = [obj_item("submitted", b"a6-2"), obj_item("target", b"a6-2")]
        again = h.agent_block(self.seed, self.kid, WITNESS, c2, ev2, "nonce-a6-fresh", h.iso(self.clock()))
        code, three, _ = self.s.witness_call(dict(request(c2, ev2, "private"), agent=again))
        self.assertEqual(code, 200, three)

    def test_a_different_request_under_the_same_key_is_still_a_conflict(self):
        c = claim("match.exact")
        ev = [obj_item("submitted", b"a6c"), obj_item("target", b"a6c")]
        code, one, _ = self.s.witness_call(request(c, ev, "private"), headers={"Idempotency-Key": "idem-a6-2"})
        self.assertEqual(code, 200, one)
        ev2 = [obj_item("submitted", b"a6d"), obj_item("target", b"a6d")]
        code, two, _ = self.s.witness_call(request(c, ev2, "private"), headers={"Idempotency-Key": "idem-a6-2"})
        self.assertEqual((code, two["error"]), (409, "idempotency-conflict"))


class ObserveReceipt(unittest.TestCase):
    U = "https://agent-observe-receipt.example/p"

    def setUp(self):
        self.s, self.ff, _ = stack()
        self.ff.set(self.U, page())
        self.seed = h.seed(262)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.seed))})
        self.kid, self.agent = a["agent_key_id"], a["agent"]

    def tearDown(self):
        self.s.close()
        self.ff.close()

    def view(self, oid):
        code, out, _ = self.s.call("GET", f"/v1/observations/{oid}")
        self.assertEqual(code, 200, out)
        return out

    def test_a_signed_observe_leaves_a_signed_receipt_naming_the_agent(self):
        b = v2_block(self.seed, self.kid, "observe", self.U, "nonce-obsr-0001", h.iso(self.s.clock()))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public", "agent": b})
        self.assertEqual(code, 200, out)
        oid = out["observation_id"]
        acts = [h.payload_of(e)["predicate"] for e in self.view(oid)["actions"]]
        self.assertEqual(len(acts), 1, acts)
        a = acts[0]
        self.assertEqual((a["action"], a["target"], a["result"]), ("observe", self.U, oid))
        self.assertEqual(a["agent"], {"agent": self.agent, "agent_key_id": self.kid, "agent_sig": b["agent_sig"],
                                      "nonce": b["nonce"], "agent_time": b["agent_time"]})
        self.assertNotIn("agent", h.payload_of(out["envelope"])["predicate"])  # the observation payload is unchanged

    def test_an_unsigned_observe_leaves_no_receipt(self):
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public"})
        self.assertEqual(code, 200, out)
        self.assertEqual(self.view(out["observation_id"])["actions"], [])


if __name__ == "__main__":
    unittest.main()
