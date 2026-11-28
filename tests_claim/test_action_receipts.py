"""M-20261128-SIGNER-KEYS SPEC B: a signed receipt for every witness action.

B1  predicateType https://onedroid.ai/witness/action/v1, signed like a claim (DSSE, the witness block), schema-checked by the
    signer with the 300 s rule on `at`, appended to the signing log with a leaf (sealed in batches like the rest); predicate
    {action, target, account, agent, at, result, witness}; written for keep, share-create, share-revoke, takedown, delete,
    delete-evidence, unlist, agent-key-register, agent-key-revoke (witness-key-rotate: test_witness_key_rotation.py);
B2  sign first, then commit; when the commit fails the first receipt stays and a second receipt (result "not-committed") says
    so, and the answer is 500 commit-failed;
B3  GET /v1/records/{id}/actions (reader rule of GET /v1/records/{id}), GET /v1/agent-keys/{id}/actions (owner only), the
    bundle's actions/<n>.json, and witness-verify's checks of each receipt (witness signature against the key list; the agent's
    v2 signature when the agent key is given)."""
import base64
import io
import json
import pathlib
import tarfile
import tempfile
import unittest

from claim_witness import dsse, ids, jcs, schemas, signer, verify
from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim.test_agent_keys import hdr, v2_block

ACTION_TYPE = "https://onedroid.ai/witness/action/v1"
OWNER, OTHER, OP = k.OWNER, k.OTHER, "dev-key-op-0123456789abcdef"


def receipt_stmt(pred):
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "action", "digest": {"sha256": h.sha(jcs.canonical(pred))}}],
            "predicateType": ACTION_TYPE, "predicate": pred}


class Schema(unittest.TestCase):
    W = {"id": "witness:test", "key_id": "witness:test:2026a", "key_list_seq": 1}

    def pred(self, **kw):
        p = {"action": "keep", "target": "a" * 64, "account": "acct_a", "agent": None, "at": h.iso(h.T0), "result": "kept",
             "witness": dict(self.W)}
        p.update(kw)
        return p

    def test_the_type_is_signable_and_checked(self):
        self.assertEqual(schemas.ACTION_TYPE, ACTION_TYPE)
        self.assertIn(ACTION_TYPE, schemas.SIGNABLE)
        schemas.check(ACTION_TYPE, receipt_stmt(self.pred()), self.W)
        agent = {"agent": "agt_x", "agent_key_id": "ak_x", "agent_sig": "c2ln", "nonce": "nonce-0001", "agent_time": h.iso(h.T0)}
        schemas.check(ACTION_TYPE, receipt_stmt(self.pred(agent=agent)), self.W)
        for a in ("observe", "keep", "share-create", "share-revoke", "takedown", "delete", "delete-evidence", "unlist",
                  "agent-key-register", "agent-key-revoke", "witness-key-rotate"):
            schemas.check(ACTION_TYPE, receipt_stmt(self.pred(action=a)), self.W)

    def test_refusals(self):
        bad = [self.pred(action="check"), self.pred(action="watch"), self.pred(at="yesterday"), self.pred(result=""),
               self.pred(agent={"agent": "agt_x"}), self.pred(account=None), self.pred(target=""),
               dict(self.pred(), extra=1), self.pred(witness=dict(self.W, key_id="other"))]
        for p in bad:
            with self.assertRaises(schemas.SchemaError, msg=str(p)):
                schemas.check(ACTION_TYPE, receipt_stmt(p), self.W)
        stmt = receipt_stmt(self.pred())
        stmt["subject"][0]["digest"]["sha256"] = "0" * 64
        with self.assertRaises(schemas.SchemaError):
            schemas.check(ACTION_TYPE, stmt, self.W)

    def test_signer_signs_it_logs_a_leaf_and_applies_the_time_rule(self):
        st = __import__("claim_witness.storage", fromlist=["x"]).MemoryStorage()
        clock = h.Clock()
        signer.keylist_init(st, h.seed(1), "witness:test:2026a", "witness:test", clock=clock)
        core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", st, clock=clock)
        out = core.sign(ACTION_TYPE, receipt_stmt(self.pred()))
        raw = dsse.payload_bytes(out["envelope"])
        row = st.signing_log()[-1]
        self.assertEqual((row["predicate_type"], row["payload_id"], row["leaf"]), (ACTION_TYPE, ids.record_id(raw), ids.leaf_hash(raw)))
        with self.assertRaises(signer.Refused):
            core.sign(ACTION_TYPE, receipt_stmt(self.pred(at=h.iso(h.T0 + 301))))


class Receipts(k.Base, unittest.TestCase):
    ndim = False

    def acts(self, rid, key=OWNER, token=None):
        code, out, _ = self.get(rid, key=key, token=token, suffix="/actions")
        self.assertEqual(code, 200, out)
        return out["actions"]

    def preds(self, rid, key=OWNER):
        return [h.payload_of(e)["predicate"] for e in self.acts(rid, key)]

    def test_each_record_action_writes_one_signed_receipt_in_order(self):
        out = self.private_check()
        rid = out["record_id"]
        self.keep(out, keep_evidence_days=7, evidence=self.evidence(k.PRIVATE_SOURCE))
        self.clock.advance(1)
        code, sh, _ = self.s.call("POST", f"/v1/records/{rid}/shares", {})
        self.clock.advance(1)
        self.s.call("DELETE", f"/v1/records/{rid}/shares/{sh['token_id']}")
        self.clock.advance(1)
        self.s.call("DELETE", f"/v1/records/{rid}/evidence")
        self.clock.advance(1)
        code, d, _ = self.s.call("DELETE", f"/v1/records/{rid}")
        self.assertEqual(code, 200, d)
        envs = self.acts(rid)
        ps = [h.payload_of(e)["predicate"] for e in envs]
        self.assertEqual([p["action"] for p in ps], ["keep", "share-create", "share-revoke", "delete-evidence", "delete"])
        self.assertEqual([p["target"] for p in ps], [rid, rid, f"{rid}/{sh['token_id']}", rid, rid])
        self.assertEqual([p["at"] for p in ps], [h.iso(h.T0 + i) for i in range(5)])
        for p, e in zip(ps, envs):
            self.assertEqual(p["account"], "acct_a")
            self.assertIsNone(p["agent"])
            self.assertTrue(isinstance(p["result"], str) and p["result"])
            self.assertEqual(p["witness"], {"id": "witness:test", "key_id": "witness:test:2026a", "key_list_seq": 1})
            self.assertEqual(h.payload_of(e)["predicateType"], ACTION_TYPE)
            self.assertTrue(dsse.verify(e, {"witness:test:2026a": h.public_of(h.seed(1))}))
            self.assertIn(ids.record_id(dsse.payload_bytes(e)), [r["payload_id"] for r in self.s.storage.signing_log()])
        self.assertNotIn(sh["token"], json.dumps(envs))

    def test_takedown_and_unlist_receipts_name_the_caller(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/unlist", {}, key=OP)
        self.assertEqual(code, 200, got)
        code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {}, key=OP)
        self.assertEqual(code, 200, got)
        ps = self.preds(rid, key=OWNER)
        self.assertEqual([(p["action"], p["account"]) for p in ps], [("keep", "acct_a"), ("unlist", "acct_op"), ("takedown", "acct_op")])

    def test_receipts_are_sealed_like_the_rest(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        e = self.acts(rid)[0]
        pid = ids.record_id(dsse.payload_bytes(e))
        self.seal_all()
        seal = self.s.witness.sealer.seal_view(pid)
        self.assertIsNotNone(seal)
        self.assertEqual(seal["state"], "anchored")

    def test_reader_rule(self):
        pub = self.check()
        self.keep(pub)
        code, out, _ = self.get(pub["record_id"], suffix="/actions")
        self.assertEqual(code, 200, out)  # a public record: anyone
        priv = self.private_check()
        rid = priv["record_id"]
        self.keep(priv)
        for key in (None, OTHER):
            code, out, _ = self.get(rid, key=key, suffix="/actions")
            self.assertEqual(code, 403, (key, out))
        code, sh, _ = self.s.call("POST", f"/v1/records/{rid}/shares", {})
        self.assertEqual(len(self.acts(rid, key=None, token=sh["token"])), 2)
        self.s.call("POST", f"/v1/records/{pub['record_id']}/takedown", {})
        code, out, _ = self.get(pub["record_id"], suffix="/actions")
        self.assertEqual(code, 410, out)  # taken down: the owner only, as GET /v1/records/{id}
        self.assertEqual(len(self.acts(pub["record_id"], key=OWNER)), 2)
        code, out, _ = self.get("e" * 64, suffix="/actions")
        self.assertEqual(code, 404, out)

    def test_agent_key_receipts_owner_only(self):
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(h.seed(240))), "label": "x"})
        kid = a["agent_key_id"]
        self.s.call("POST", f"/v1/agent-keys/{kid}/revoke", {})
        code, out, _ = self.s.call("GET", f"/v1/agent-keys/{kid}/actions")
        self.assertEqual(code, 200, out)
        ps = [h.payload_of(e)["predicate"] for e in out["actions"]]
        self.assertEqual([(p["action"], p["target"], p["account"]) for p in ps],
                         [("agent-key-register", kid, "acct_a"), ("agent-key-revoke", kid, "acct_a")])
        self.assertEqual(self.s.call("GET", f"/v1/agent-keys/{kid}/actions", key=OTHER)[0], 404)
        self.assertEqual(self.s.call("GET", f"/v1/agent-keys/{kid}/actions", key=None)[0], 401)

    def test_a_refused_action_signs_no_receipt(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        n = self.s.log_count()
        self.assertEqual(self.s.call("POST", f"/v1/records/{rid}/takedown", {}, key=OTHER)[0], 403)
        self.assertEqual(self.s.call("POST", f"/v1/records/{rid}/shares", {})[0], 422)  # public record
        self.assertEqual(self.s.call("DELETE", f"/v1/records/{rid}")[0], 422)  # public record: use takedown
        self.assertEqual(self.s.log_count(), n)

    def test_b2_a_failed_commit_leaves_the_receipt_and_a_second_one_says_so(self):
        out = self.check()
        rid = out["record_id"]
        self.keep(out)
        st = self.s.storage
        real = st.update_kept

        def broken(record_id, **fields):
            if "taken_down_at" in fields:
                raise RuntimeError("disk full")
            return real(record_id, **fields)

        st.update_kept = broken
        try:
            code, got, _ = self.s.call("POST", f"/v1/records/{rid}/takedown", {})
        finally:
            st.update_kept = real
        self.assertEqual(code, 500, got)
        self.assertEqual(got["error"], "commit-failed")
        self.assertIsNone(self.get(rid)[1]["taken_down_at"])
        ps = self.preds(rid)
        self.assertEqual([(p["action"], p["result"]) for p in ps][1:], [("takedown", "taken-down"), ("takedown", "not-committed")])
        types = [r["predicate_type"] for r in st.signing_log()]
        self.assertEqual(types.count(ACTION_TYPE), 3)


class BundleAndVerify(k.Base, unittest.TestCase):
    """B3: the bundle's actions/<n>.json and witness-verify's receipt checks."""

    ndim = False

    def setUp(self):
        super().setUp()
        self.aseed = h.seed(250)
        code, a, _ = self.s.call("POST", "/v1/agent-keys", {"public_key": h.b64(h.public_of(self.aseed))})
        self.kid = a["agent_key_id"]

    def bundle_dir(self, rid, key=OWNER):
        code, data = self.raw_get(f"/v1/records/{rid}/bundle", key=key)
        self.assertEqual(code, 200, data[:200])
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-bundle-"))
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(d, filter="data")
        return d

    def run_verify(self, *args):
        buf = io.StringIO()
        code = verify.main([str(a) for a in args], out=buf)
        return code, buf.getvalue()

    def signed_check(self, visibility):
        c = h.claim("quote.in-source", {"quote": "not a judge of truth"})
        ev = [h.obj_item("source", k.SOURCE, name="source.txt")]
        body = h.request(c, ev, visibility)
        body["agent"] = h.agent_block(self.aseed, self.kid, "witness:test", c, ev, f"nonce-bundle-{visibility}", h.iso(self.clock()))
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        return out

    def test_public_bundle_carries_actions_and_verify_passes_them(self):
        out = self.signed_check("public")
        rid = out["record_id"]
        b = v2_block(self.aseed, self.kid, "keep", rid, "nonce-bundle-keep", h.iso(self.clock()))
        self.assertEqual(self.keep(out, agent=b)[0], 200)
        d = self.bundle_dir(rid)
        self.assertTrue((d / "actions" / "1.json").is_file())
        ak = json.loads((d / "agent_key.json").read_text())
        self.assertEqual(set(ak), {"agent_key_id", "agent", "public_key", "revoked_at"})
        code, text = self.run_verify("--bundle", d)
        self.assertEqual(code, 0, text)
        self.assertIn("PASS agent-signature", text)
        self.assertIn("PASS action-signature", text)
        self.assertIn("PASS action-agent-signature", text)
        env = json.loads((d / "actions" / "1.json").read_text())
        st = h.payload_of(env)
        st["predicate"]["result"] = "forged"
        env["payload"] = base64.b64encode(jcs.canonical(st)).decode()
        (d / "actions" / "1.json").write_text(json.dumps(env))
        code, text = self.run_verify("--bundle", d)
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL action-signature", text)

    def test_private_bundle_signed_check_signed_keep_unsigned_delete(self):
        out = self.signed_check("private")
        rid = out["record_id"]
        b = v2_block(self.aseed, self.kid, "keep", rid, "nonce-bundle-pkeep", h.iso(self.clock()))
        code, kept, _ = self.keep(out, agent=b)
        self.assertEqual(code, 200, kept)
        self.clock.advance(1)
        self.assertEqual(self.s.call("DELETE", f"/v1/records/{rid}")[0], 200)
        d = self.bundle_dir(rid)
        self.assertFalse((d / "agent_key.json").exists())  # a private bundle carries no agent key (TS-24)
        self.assertEqual(sorted(p.name for p in (d / "actions").iterdir()), ["1.json", "2.json"])
        code, ak, _ = self.s.call("GET", f"/v1/agent-keys/{self.kid}", key=None)
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="cw-ak-"))
        (tmp / "agent_key.json").write_text(json.dumps(ak))
        (tmp / "disclosure.json").write_text(json.dumps(out["disclosure"]))
        code, text = self.run_verify("--bundle", d, "--agent-key", tmp / "agent_key.json", "--disclosure", tmp / "disclosure.json")
        self.assertEqual(code, 0, text)
        self.assertIn("PASS agent-signature", text)
        self.assertEqual(text.count("PASS action-signature"), 2)
        self.assertEqual(text.count("PASS action-agent-signature"), 1)
        self.assertIn("SKIP action-agent-signature", text)  # the delete was not signed by an agent
        (tmp / "out.txt").write_text(text)

    def test_a_wrong_agent_signature_on_a_receipt_fails(self):
        out = self.signed_check("public")
        rid = out["record_id"]
        b = v2_block(self.aseed, self.kid, "keep", rid, "nonce-bundle-k2", h.iso(self.clock()))
        self.keep(out, agent=b)
        d = self.bundle_dir(rid)
        ak = json.loads((d / "agent_key.json").read_text())
        ak["public_key"] = h.b64(h.public_of(h.seed(251)))
        (d / "agent_key.json").write_text(json.dumps(ak))
        code, text = self.run_verify("--bundle", d)
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL action-agent-signature", text)

    def receipt_files(self, seal=True):
        """A public signed check, an agent-signed keep, the batch sealed: the keep receipt, its seal, the key list and the agent
        key as files, the way a reader gets them (bundle actions/1.json, GET /v1/records/{receipt id}/seal)."""
        out = self.signed_check("public")
        rid = out["record_id"]
        b = v2_block(self.aseed, self.kid, "keep", rid, "nonce-receipt-seal", h.iso(self.clock()))
        self.assertEqual(self.keep(out, agent=b)[0], 200)
        if seal:
            self.seal_all()
        d = self.bundle_dir(rid)
        env = json.loads((d / "actions" / "1.json").read_text())
        receipt_id = verify.sha256_hex(base64.b64decode(env["payload"]))
        files = {"envelope": d / "actions" / "1.json", "keys": d / "keys.json", "agent": d / "agent_key.json"}
        if seal:
            code, s, _ = self.s.call("GET", f"/v1/records/{receipt_id}/seal", key=None)
            self.assertEqual((code, s["state"]), (200, "anchored"), s)
            (d / "receipt-seal.json").write_text(json.dumps(s))
            files["seal"] = d / "receipt-seal.json"
        return receipt_id, files

    def test_a_sealed_receipt_verifies_alone_with_its_seal(self):
        # Seen live on dev 28 Nov: --envelope <receipt> --seal read the time from witnessed_at (a record's field), found none
        # and failed key-validity, so a receipt's seal could not be checked at all.
        receipt_id, f = self.receipt_files()
        code, text = self.run_verify("--envelope", f["envelope"], "--keys", f["keys"], "--seal", f["seal"],
                                     "--agent-key", f["agent"])
        self.assertEqual(code, 0, text)
        self.assertIn(f"receipt id: {receipt_id}", text)
        self.assertIn("PASS action-signature", text)
        self.assertIn("PASS action-agent-signature", text)
        self.assertIn("PASS seal", text)
        self.assertIn("PASS key-validity", text)
        self.assertNotIn("FAIL", text)
        self.assertNotIn("claim-id", text)  # record-only checks do not run on a receipt

    def test_an_unsealed_receipt_verifies_by_the_unsealed_rule(self):
        receipt_id, f = self.receipt_files(seal=False)
        code, text = self.run_verify("--envelope", f["envelope"], "--keys", f["keys"])
        self.assertEqual(code, 0, text)
        self.assertIn("SKIP seal", text)
        self.assertIn("PASS key-validity", text)
        self.assertIn("SKIP action-agent-signature", text)  # no agent key given

    def test_a_forged_receipt_with_a_real_seal_fails(self):
        receipt_id, f = self.receipt_files()
        env = json.loads(f["envelope"].read_text())
        st = h.payload_of(env)
        st["predicate"]["result"] = "forged"
        env["payload"] = base64.b64encode(jcs.canonical(st)).decode()
        f["envelope"].write_text(json.dumps(env))
        code, text = self.run_verify("--envelope", f["envelope"], "--keys", f["keys"], "--seal", f["seal"])
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL action-signature", text)
        self.assertIn("FAIL seal", text)


if __name__ == "__main__":
    unittest.main()
