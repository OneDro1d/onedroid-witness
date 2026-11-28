"""M-20261128-SIGNER-KEYS SPEC A (agent keys, optional, per account), through the real HTTP API:

A1  a pasted private key is refused (422 private-key-pasted) wherever text is typed (public_key, label);
A3  POST /v1/agent-keys {public_key, label?}: same ids as before, re-registering answers the same ids and never un-revokes, at
    most 20 active keys per account (409 agent-key-limit); GET /v1/agent-keys lists the caller's keys newest first, revoked
    included; POST /v1/agent-keys/{id}/revoke {reason?} owner only (404 otherwise), idempotent; a revoked key's new signatures
    are refused 403 agent-key-revoked while records it signed before stay valid; GET /v1/agent-keys/{id} is open and names no
    account and no label;
A4  the agent block on every account action: v1 (unchanged) for a check, v2 = JCS {"v": 2, witness_id, action, target, nonce,
    agent_time} for observe, keep, share-create, share-revoke, takedown, delete, delete-evidence; the block in the JSON body
    field `agent` or in the X-OneDroid-Agent header (base64url, no padding, of the block's JCS bytes); both = 400 invalid-agent;
    one nonce table across all actions; a failed agent check refuses the action and does nothing;
A5  vectors: a v1 vector and a v2 vector per action, checked against the witness and witness-verify.

The message bytes are built here independently of claim_witness (from the SPEC's words), so a wrong message in the witness
fails these tests."""
import base64
import json
import unittest

from claim_witness import jcs, verify
from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, obj_item, request

OWNER, OTHER, OP = k.OWNER, k.OTHER, "dev-key-op-0123456789abcdef"
WITNESS = "witness:test"
V2_ACTIONS = ("observe", "keep", "share-create", "share-revoke", "takedown", "delete", "delete-evidence")


def v2_message(action, target, nonce, agent_time, witness_id=WITNESS):
    return jcs.canonical({"v": 2, "witness_id": witness_id, "action": action, "target": target, "nonce": nonce,
                          "agent_time": agent_time})


def v2_block(seed_bytes, agent_key_id, action, target, nonce, agent_time, witness_id=WITNESS):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sig = Ed25519PrivateKey.from_private_bytes(seed_bytes).sign(v2_message(action, target, nonce, agent_time, witness_id))
    return {"agent_key_id": agent_key_id, "agent_sig": h.b64(sig), "nonce": nonce, "agent_time": agent_time}


def header_of(block):
    return base64.urlsafe_b64encode(jcs.canonical(block)).decode("ascii").rstrip("=")


def hdr(block):
    return {"X-OneDroid-Agent": header_of(block)}


class Keys(unittest.TestCase):
    """A1 and A3: register, list, revoke, the open lookup, the 20-active limit."""

    def setUp(self):
        self.s = h.Stack()

    def tearDown(self):
        self.s.close()

    def register(self, n, label=None, key=OWNER):
        body = {"public_key": h.b64(h.public_of(h.seed(n)))}
        if label is not None:
            body["label"] = label
        return self.s.call("POST", "/v1/agent-keys", body, key=key)

    def test_register_with_label_then_list_newest_first(self):
        code, a, _ = self.register(200, label="laptop agent")
        self.assertEqual(code, 200, a)
        self.assertEqual(set(a), {"agent_key_id", "agent"})
        self.assertRegex(a["agent_key_id"], r"^ak_[0-9a-f]{32}$")
        self.assertRegex(a["agent"], r"^agt_[0-9a-f]{24}$")
        self.s.clock.advance(10)
        code, b, _ = self.register(201)
        self.assertEqual(code, 200, b)
        code, out, _ = self.s.call("GET", "/v1/agent-keys")
        self.assertEqual(code, 200, out)
        self.assertEqual([x["agent_key_id"] for x in out["keys"]], [b["agent_key_id"], a["agent_key_id"]])
        for x in out["keys"]:
            self.assertEqual(set(x), {"agent_key_id", "agent", "public_key", "label", "created_at", "revoked_at"})
            self.assertIsNone(x["revoked_at"])
        self.assertEqual(out["keys"][1]["label"], "laptop agent")
        self.assertIsNone(out["keys"][0]["label"])
        self.assertEqual(out["keys"][1]["public_key"], h.b64(h.public_of(h.seed(200))))
        self.assertEqual(out["keys"][1]["created_at"], h.iso(h.T0))
        self.assertEqual(out["keys"][0]["created_at"], h.iso(h.T0 + 10))

    def test_list_is_the_callers_own_and_needs_a_key(self):
        self.register(202)
        code, b_reg, _ = self.register(202, key=OTHER)
        self.assertEqual(code, 200, b_reg)
        code, out, _ = self.s.call("GET", "/v1/agent-keys", key=OTHER)
        self.assertEqual([x["agent_key_id"] for x in out["keys"]], [b_reg["agent_key_id"]])
        code, out, _ = self.s.call("GET", "/v1/agent-keys", key=None)
        self.assertEqual(code, 401, out)

    def test_same_key_same_ids_and_ids_unchanged_formula(self):
        import hashlib
        pub = h.public_of(h.seed(203))
        code, first, _ = self.register(203, label="one")
        code, again, _ = self.register(203, label="two")
        self.assertEqual(code, 200, again)
        self.assertEqual(again, first)
        tag = b"acct_a|" + pub
        self.assertEqual(first["agent_key_id"], "ak_" + hashlib.sha256(b"claim-witness/agent-key/1|" + tag).hexdigest()[:32])
        self.assertEqual(first["agent"], "agt_" + hashlib.sha256(b"claim-witness/agent/1|" + tag).hexdigest()[:24])

    def test_label_rules(self):
        for bad in ("", "x" * 65, "line\nbreak", "tab\there", 7, ["l"]):
            code, out, _ = self.register(204, label=bad)
            self.assertEqual(code, 400, (bad, out))
        code, out, _ = self.register(204, label="y" * 64)
        self.assertEqual(code, 200, out)
        code, out, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(h.seed(205))), "other": 1})
        self.assertEqual(code, 400, out)

    def test_a_pasted_private_key_is_refused(self):
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        code, out, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": pem})
        self.assertEqual(code, 422, out)
        self.assertEqual(out["error"], "private-key-pasted")
        code, out, _ = self.register(206, label="my PRIVATE KEY")
        self.assertEqual(code, 422, out)
        self.assertEqual(out["error"], "private-key-pasted")
        code, out, _ = self.s.call("GET", "/v1/agent-keys")
        self.assertEqual(out["keys"], [])

    def test_at_most_twenty_active_keys(self):
        regs = []
        for i in range(20):
            code, out, _ = self.register(300 + i)
            self.assertEqual(code, 200, out)
            regs.append(out)
        code, out, _ = self.register(399)
        self.assertEqual(code, 409, out)
        self.assertEqual(out["error"], "agent-key-limit")
        code, out, _ = self.register(305)  # an existing key is not a new one
        self.assertEqual((code, out), (200, regs[5]))
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/{regs[0]['agent_key_id']}/revoke", {})
        self.assertEqual(code, 200, out)
        code, out, _ = self.register(399)
        self.assertEqual(code, 200, out)
        code, out, _ = self.register(398, key=OTHER)  # per account
        self.assertEqual(code, 200, out)

    def test_revoke_owner_only_and_idempotent(self):
        code, a, _ = self.register(207, label="to revoke")
        kid = a["agent_key_id"]
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {}, key=OTHER)
        self.assertEqual(code, 404, out)
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {}, key=None)
        self.assertEqual(code, 401, out)
        self.s.clock.advance(5)
        code, first, _ = self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {"reason": "laptop lost"})
        self.assertEqual(code, 200, first)
        self.assertEqual(set(first), {"agent_key_id", "agent", "public_key", "label", "created_at", "revoked_at"})
        self.assertEqual(first["revoked_at"], h.iso(h.T0 + 5))
        self.assertEqual(first["label"], "to revoke")
        self.s.clock.advance(5)
        code, again, _ = self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {})
        self.assertEqual((code, again), (200, first))
        code, out, _ = self.s.call("GET", "/v1/agent-keys")
        self.assertEqual(out["keys"][0]["revoked_at"], h.iso(h.T0 + 5))
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/ak_{'0' * 32}/revoke", {})
        self.assertEqual(code, 404, out)
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {"reason": 5})
        self.assertIn(code, (400, 422), out)

    def test_reregistering_never_unrevokes(self):
        code, a, _ = self.register(208)
        self.s.call("POST", f"/v1/agent-keys/{a['agent_key_id']}/revoke", {})
        code, again, _ = self.register(208)
        self.assertEqual((code, again), (200, a))
        code, out, _ = self.s.call("GET", f"/v1/agent-keys/{a['agent_key_id']}", key=None)
        self.assertIsNotNone(out["revoked_at"])

    def test_open_lookup_names_no_account_and_no_label(self):
        code, a, _ = self.register(209, label="secret-ish label")
        code, out, _ = self.s.call("GET", f"/v1/agent-keys/{a['agent_key_id']}", key=None)
        self.assertEqual(code, 200, out)
        self.assertEqual(out, {"agent_key_id": a["agent_key_id"], "agent": a["agent"],
                               "public_key": h.b64(h.public_of(h.seed(209))), "created_at": h.iso(h.T0), "revoked_at": None})
        self.assertNotIn("acct_a", json.dumps(out))
        code, out, _ = self.s.call("GET", f"/v1/agent-keys/ak_{'1' * 32}", key=None)
        self.assertEqual(code, 404, out)


class RevokedKeyChecks(unittest.TestCase):
    """A3: a revoked key's NEW signatures are refused; what it signed before stays valid."""

    def setUp(self):
        self.s = h.Stack()
        self.seed = h.seed(210)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.seed))})
        self.kid, self.agent = a["agent_key_id"], a["agent"]

    def tearDown(self):
        self.s.close()

    def body(self, nonce, data=b"revoked bytes"):
        c = claim("match.exact")
        ev = [obj_item("submitted", data), obj_item("target", data)]
        b = request(c, ev, "public")
        b["agent"] = h.agent_block(self.seed, self.kid, WITNESS, c, ev, nonce, h.iso(self.s.clock()))
        return b

    def test_new_signature_refused_old_record_still_verifies(self):
        code, before, _ = self.s.witness_call(self.body("nonce-before-revoke"))
        self.assertEqual(code, 200, before)
        self.s.clock.advance(5)
        code, out, _ = self.s.call("POST", f"/v1/agent-keys/{self.kid}/revoke", {})
        self.assertEqual(code, 200, out)
        n = self.s.log_count()
        code, out, _ = self.s.witness_call(self.body("nonce-after-revoke", data=b"other bytes"))
        self.assertEqual(code, 403, out)
        self.assertEqual(out["error"], "agent-key-revoked")
        self.assertEqual(self.s.log_count(), n, "a refused check signs nothing")
        code, ak, _ = self.s.call("GET", f"/v1/agent-keys/{self.kid}", key=None)
        import io
        buf = io.StringIO()
        verify.run_checks(verify.Report(buf), before["envelope"], self.s.storage.latest_key_list()["envelope"], agent_key=ak)
        self.assertIn("PASS agent-signature", buf.getvalue())


class SignedActions(k.Base, unittest.TestCase):
    """A4: the v2 message on keep, shares, takedown, delete and delete-evidence, in the body or the header."""

    ndim = False

    def setUp(self):
        super().setUp()
        self.seed = h.seed(220)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.seed))})
        self.assertEqual(code, 200, a)
        self.kid, self.agent = a["agent_key_id"], a["agent"]
        self.n = 0

    def block(self, action, target, nonce=None, t=None, seed_bytes=None):
        self.n += 1
        return v2_block(seed_bytes or self.seed, self.kid, action, target, nonce or f"nonce-act-{self.n:04d}",
                        t or h.iso(self.clock()))

    def actions(self, rid, key=OWNER):
        code, out, _ = self.get(rid, key=key, suffix="/actions")
        self.assertEqual(code, 200, out)
        return [h.payload_of(e)["predicate"] for e in out["actions"]]

    def test_keep_with_the_body_field(self):
        out = self.check()
        rid = out["record_id"]
        b = self.block("keep", rid)
        code, got, _ = self.keep(out, agent=b)
        self.assertEqual(code, 200, got)
        acts = self.actions(rid)
        self.assertEqual([a["action"] for a in acts], ["keep"])
        self.assertEqual(acts[0]["agent"], {"agent": self.agent, "agent_key_id": self.kid, "agent_sig": b["agent_sig"],
                                            "nonce": b["nonce"], "agent_time": b["agent_time"]})

    def test_keep_with_the_header(self):
        out = self.check()
        rid = out["record_id"]
        b = self.block("keep", rid)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/keep", {"envelope": out["envelope"]}, headers=hdr(b))
        self.assertEqual(code, 200, got)
        self.assertEqual(self.actions(rid)[0]["agent"]["agent_sig"], b["agent_sig"])

    def test_body_and_header_both_400_and_nothing_kept(self):
        out = self.check()
        rid = out["record_id"]
        b = self.block("keep", rid)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/keep", {"envelope": out["envelope"], "agent": b}, headers=hdr(b))
        self.assertEqual(code, 400, got)
        self.assertEqual(got["error"], "invalid-agent")
        self.assertEqual(self.get(rid)[0], 404)

    def test_a_malformed_header_400(self):
        out = self.check()
        rid = out["record_id"]
        for bad in ("!!!not base64url!!!", base64.urlsafe_b64encode(b"[1, 2]").decode().rstrip("="),
                    header_of({"agent_key_id": self.kid})):
            code, got, _ = self.s.call("POST", f"/v1/records/{rid}/keep", {"envelope": out["envelope"]},
                                       headers={"X-OneDroid-Agent": bad})
            self.assertEqual(code, 400, (bad, got))
            self.assertEqual(got["error"], "invalid-agent")
        self.assertEqual(self.get(rid)[0], 404)

    def test_wrong_action_target_or_v1_message_401_and_nothing_done(self):
        out = self.check()
        rid = out["record_id"]
        for b in (self.block("takedown", rid), self.block("keep", "0" * 64), self.block("keep", rid, seed_bytes=h.seed(221))):
            code, got, _ = self.keep(out, agent=b)
            self.assertEqual(code, 401, got)
            self.assertEqual(got["error"], "bad-agent-signature")
        v1 = h.agent_block(self.seed, self.kid, WITNESS, claim("match.exact"), [], "nonce-v1-on-keep", h.iso(self.clock()))
        code, got, _ = self.keep(out, agent=v1)
        self.assertEqual(code, 401, got)
        self.assertEqual(self.get(rid)[0], 404)

    def test_one_nonce_table_across_actions_and_checks(self):
        out = self.check()
        rid = out["record_id"]
        code, got, _ = self.keep(out, agent=self.block("keep", rid, nonce="nonce-shared-0001"))
        self.assertEqual(code, 200, got)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {"agent": self.block("takedown", rid, nonce="nonce-shared-0001")})
        self.assertEqual(code, 401, got)
        self.assertEqual(got["error"], "nonce-reused")
        self.assertIsNone(self.get(rid)[1]["taken_down_at"])
        c = claim("match.exact")
        ev = [obj_item("submitted", b"n"), obj_item("target", b"n")]
        b = request(c, ev, "public")
        b["agent"] = h.agent_block(self.seed, self.kid, WITNESS, c, ev, "nonce-shared-0001", h.iso(self.clock()))
        code, got, _ = self.s.witness_call(b)
        self.assertEqual(code, 401, got)
        self.assertEqual(got["error"], "nonce-reused")

    def test_stale_time_other_account_and_revoked_key_refuse(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown",
                                   {"agent": self.block("takedown", rid, t=h.iso(self.clock() - 301))})
        self.assertEqual((code, got["error"]), (401, "stale-agent-time"))
        code, other, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(h.seed(222)))}, key=OTHER)
        foreign = v2_block(h.seed(222), other["agent_key_id"], "takedown", rid, "nonce-foreign-01", h.iso(self.clock()))
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {"agent": foreign})
        self.assertEqual((code, got["error"]), (403, "agent-key-not-yours"))
        self.s.call("POST", f"/v1/agent-keys/{self.kid}/revoke", {})
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {"agent": self.block("takedown", rid)})
        self.assertEqual((code, got["error"]), (403, "agent-key-revoked"))
        self.assertIsNone(self.get(rid)[1]["taken_down_at"])
        self.assertEqual([a["action"] for a in self.actions(rid)], ["keep"])

    def test_share_create_and_revoke_signed(self):
        out = self.private_check()
        rid = out["record_id"]
        self.keep(out)
        b = self.block("share-create", rid)
        code, sh, _ = self.s.call("POST", f"/v1/records/{rid}/shares", {"days": 3, "agent": b})
        self.assertEqual(code, 200, sh)
        target = f"{rid}/{sh['token_id']}"
        b2 = self.block("share-revoke", target)
        code, got, _ = self.s.call("DELETE", f"/v1/records/{rid}/shares/{sh['token_id']}", headers=hdr(b2))
        self.assertEqual(code, 200, got)
        acts = self.actions(rid)
        self.assertEqual([(a["action"], a["target"]) for a in acts], [("keep", rid), ("share-create", rid), ("share-revoke", target)])
        self.assertEqual(acts[1]["agent"]["agent_sig"], b["agent_sig"])
        self.assertEqual(acts[2]["agent"]["agent_sig"], b2["agent_sig"])
        self.assertIsNone(acts[0]["agent"])

    def test_takedown_signed_in_body(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        b = self.block("takedown", rid)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {"reason": "mine", "agent": b})
        self.assertEqual(code, 200, got)
        self.assertEqual(self.actions(rid)[-1]["agent"]["nonce"], b["nonce"])

    def test_delete_evidence_and_delete_signed_in_the_header(self):
        out = self.private_check()
        rid = out["record_id"]
        self.keep(out, keep_evidence_days=7, evidence=self.evidence(k.PRIVATE_SOURCE))
        b1 = self.block("delete-evidence", rid)
        code, got, _ = self.s.call("DELETE", f"/v1/records/{rid}/evidence", headers=hdr(b1))
        self.assertEqual(code, 200, got)
        b2 = self.block("delete", rid)
        code, got, _ = self.s.call("DELETE", f"/v1/records/{rid}", headers=hdr(b2))
        self.assertEqual(code, 200, got)
        acts = self.actions(rid)
        self.assertEqual([a["action"] for a in acts], ["keep", "delete-evidence", "delete"])
        self.assertEqual([(a["agent"] or {}).get("agent_sig") for a in acts], [None, b1["agent_sig"], b2["agent_sig"]])

    def test_a_delete_signed_for_another_record_is_refused(self):
        out = self.private_check()
        rid = out["record_id"]
        self.keep(out)
        code, got, _ = self.s.call("DELETE", f"/v1/records/{rid}", headers=hdr(self.block("delete", "f" * 64)))
        self.assertEqual(code, 401, got)
        self.assertIsNone(self.get(rid, key=OWNER)[1]["deleted_at"])

    def test_no_agent_block_is_todays_behaviour(self):
        out = self.check()
        rid = out["record_id"]
        code, got, _ = self.keep(out)
        self.assertEqual(code, 200, got)
        self.assertIsNone(self.actions(rid)[0]["agent"])

    def test_check_with_the_header_uses_the_v1_message(self):
        c = claim("match.exact")
        ev = [obj_item("submitted", b"hdr"), obj_item("target", b"hdr")]
        b = request(c, ev, "public")
        block = h.agent_block(self.seed, self.kid, WITNESS, c, ev, "nonce-check-hdr1", h.iso(self.clock()))
        code, out, _ = self.s.witness_call(b, headers=hdr(block))
        self.assertEqual(code, 200, out)
        sub = h.payload_of(out["envelope"])["predicate"]["submitter"]
        self.assertEqual(sub["agent_sig"], block["agent_sig"])
        self.assertEqual(sub["agent"], self.agent)
        b2 = dict(request(c, ev, "public"), agent=block)
        code, out, _ = self.s.witness_call(b2, headers=hdr(block))
        self.assertEqual((code, out["error"]), (400, "invalid-agent"))

    def test_unlist_takes_no_agent_block(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/unlist", {}, key=OP, headers=hdr(self.block("keep", rid)))
        self.assertEqual((code, got["error"]), (400, "invalid-agent"))


class SignedObserve(unittest.TestCase):
    """A4: observe with the v2 message, target the URL exactly as sent."""

    U = "https://agent-observe.example/p?x=1"

    def setUp(self):
        self.s, self.ff, _ = stack()
        self.ff.set(self.U, page())
        self.seed = h.seed(230)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.seed))})
        self.kid = a["agent_key_id"]

    def tearDown(self):
        self.s.close()
        self.ff.close()

    def test_observe_signed_in_body_and_header(self):
        b = v2_block(self.seed, self.kid, "observe", self.U, "nonce-obs-00001", h.iso(self.s.clock()))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public", "agent": b})
        self.assertEqual(code, 200, out)
        b = v2_block(self.seed, self.kid, "observe", self.U, "nonce-obs-00002", h.iso(self.s.clock()))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public"}, headers=hdr(b))
        self.assertEqual(code, 200, out)

    def test_observe_signed_for_another_url_signs_nothing(self):
        n = self.s.log_count()
        b = v2_block(self.seed, self.kid, "observe", "https://agent-observe.example/p", "nonce-obs-00003", h.iso(self.s.clock()))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public", "agent": b})
        self.assertEqual((code, out["error"]), (401, "bad-agent-signature"))
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": self.U, "visibility": "public", "agent": b}, headers=hdr(b))
        self.assertEqual((code, out["error"]), (400, "invalid-agent"))
        self.assertEqual(self.s.log_count(), n)
        self.assertEqual(self.ff.calls, [])


class Vectors(unittest.TestCase):
    """A5: claim_witness/vectors carries a v1 vector and a v2 vector per action with a fixed seed, nonce and time."""

    def setUp(self):
        self.doc = json.loads((h.ROOT / "claim_witness" / "vectors" / "vectors.json").read_text())

    def test_a_v1_and_a_v2_vector_per_action(self):
        am = self.doc.get("agent_messages")
        self.assertTrue(am, "no agent_messages vectors")
        self.assertEqual(sorted(v["action"] for v in am["v2"]), sorted(V2_ACTIONS))
        pub = base64.b64decode(am["public_b64"])
        self.assertEqual(len(bytes.fromhex(am["seed_hex"])), 32)
        v1 = am["v1"]
        refs = sorted(v1["evidence"])
        msg = jcs.canonical({"witness_id": am["witness_id"], "claim_id": h.sha(jcs.canonical(v1["claim"])), "evidence": refs,
                             "nonce": v1["nonce"], "agent_time": v1["agent_time"]})
        self.assertEqual(v1["message"], msg.decode())
        self.assertTrue(verify.ed25519_verify(pub, base64.b64decode(v1["agent_sig"]), msg))
        for v in am["v2"]:
            msg = v2_message(v["action"], v["target"], v["nonce"], v["agent_time"], am["witness_id"])
            self.assertEqual(v["message"], msg.decode(), v["action"])
            self.assertTrue(verify.ed25519_verify(pub, base64.b64decode(v["block"]["agent_sig"]), msg), v["action"])
            self.assertEqual(v["header"], header_of(v["block"]))

    def test_the_witness_and_verify_build_the_same_v2_message(self):
        from claim_witness import actions
        for v in self.doc["agent_messages"]["v2"]:
            for build in (actions.agent_message_v2, verify.agent_message_v2):
                self.assertEqual(build(self.doc["agent_messages"]["witness_id"], v["action"], v["target"], v["nonce"],
                                       v["agent_time"]).decode(), v["message"])

    def test_a_changed_v2_vector_fails_the_check(self):
        import pathlib
        import subprocess
        import sys
        import tempfile
        doc = json.loads(json.dumps(self.doc))
        doc.setdefault("agent_messages", {"v2": [{}]})
        doc["agent_messages"]["v2"][0]["target"] = "changed"
        p = pathlib.Path(tempfile.mkdtemp(prefix="cw-vec-")) / "vectors.json"
        p.write_text(json.dumps(doc))
        r = subprocess.run([sys.executable, "-m", "claim_witness.vectors", "--check", "--file", str(p)], cwd=str(h.ROOT),
                           capture_output=True, text=True, timeout=300)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAIL agent_messages", r.stdout)


if __name__ == "__main__":
    unittest.main()
