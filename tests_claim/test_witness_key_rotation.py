"""M-20261128-SIGNER-KEYS SPEC C: witness key rotation from the admin page (one key per witness agent type: claim-witness).

C2  signer op "rotate" {reason?, revoke}: a new seed made inside the signer, key id "<witness_id>:<YYYYMMDD>-<n>", key list n+1
    signed by the outgoing and the incoming key (revoke_reason when revoke), the seed stored sealed under the wrap key
    (crypto.seal_box(wrap, "signer-key/1|" + key_id)) in signer_keys, then the switch; a failure before the key list leaves
    the old key current; no wrap key = refused "rotation is not configured"; the seed is never logged or returned;
C3  signer start: the sealed seed when signer_keys holds the latest key list's current key, else the key file (which must be
    current); a sealed current key and no wrap key = refuse to start, clearly;
C4  POST /v1/admin/witness-keys/rotate and GET /v1/admin/witness-keys for operator accounts only (403 not-operator); the
    witness-key-rotate receipt is signed by the NEW key; two rotations at once never make two key lists with one seq;
C5  records signed before stay valid under every later key list."""
import base64
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from claim_witness import crypto, dsse, signer, storage as storage_mod, verify
from tests_claim import helpers as h

WRAP = bytes(range(32))
ACTION_TYPE = "https://onedroid.ai/witness/action/v1"
OP = "dev-key-op-0123456789abcdef"
NEW_ID = "witness:test:20261125-1"


def seed_needles(seed):
    return [base64.b64encode(seed).decode(), base64.urlsafe_b64encode(seed).decode().rstrip("="), seed.hex(),
            base64.b64encode(seed + crypto.ed25519_public(seed)).decode()]


class Core(unittest.TestCase):
    def setUp(self):
        self.clock = h.Clock()
        self.st = storage_mod.MemoryStorage()
        signer.keylist_init(self.st, h.seed(1), "witness:test:2026a", "witness:test", clock=self.clock)
        self.core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", self.st, clock=self.clock, wrap_key=WRAP)

    def latest(self):
        return json.loads(dsse.payload_bytes(self.st.latest_key_list()["envelope"]))["predicate"]

    def test_rotate_makes_a_sealed_key_and_key_list_two_signed_by_both(self):
        self.clock.advance(60)
        out = self.core.rotate()
        self.assertEqual(out["key_id"], NEW_ID)
        self.assertEqual(out["key_list_seq"], 2)
        self.assertNotIn("seed", json.dumps(out).lower())
        env = self.st.latest_key_list()["envelope"]
        self.assertEqual(out["key_list"], env)
        self.assertEqual(sorted(s["keyid"] for s in env["signatures"]), sorted(["witness:test:2026a", NEW_ID]))
        r = verify.Report(io.StringIO())
        kl, keys = verify.check_key_list(r, env, True)
        self.assertIsNotNone(kl)
        self.assertEqual(keys["witness:test:2026a"]["valid_to"], h.iso(h.T0 + 60))
        self.assertIsNone(keys["witness:test:2026a"]["revoked_at"])
        row = self.st.get_signer_key(NEW_ID)
        self.assertEqual((row["key_id"], row["witness_id"]), (NEW_ID, "witness:test"))
        new_seed = crypto.open_box(WRAP, "signer-key/1|" + NEW_ID, row["sealed"])
        self.assertEqual(base64.b64encode(crypto.ed25519_public(new_seed)).decode(), keys[NEW_ID]["public"])
        for n in seed_needles(new_seed):
            self.assertNotIn(n, json.dumps(out))
            self.assertNotIn(n, repr(row["sealed"]))
        self.assertEqual(self.core.info()["key_id"], NEW_ID)
        self.assertEqual(self.core.info()["key_list_seq"], 2)

    def test_second_rotation_the_same_day_is_n_2_and_revoke_names_a_reason(self):
        self.core.rotate()
        out = self.core.rotate(reason="laptop stolen", revoke=True)
        self.assertEqual(out["key_id"], "witness:test:20261125-2")
        keys = {x["key_id"]: x for x in self.latest()["keys"]}
        self.assertEqual(keys[NEW_ID]["revoked_at"], h.iso(h.T0))
        self.assertEqual(keys[NEW_ID]["revoke_reason"], "laptop stolen")
        out = self.core.rotate(revoke=True)
        keys = {x["key_id"]: x for x in self.latest()["keys"]}
        self.assertTrue(keys["witness:test:20261125-2"]["revoke_reason"])

    def test_without_a_wrap_key_rotation_is_refused_and_nothing_changes(self):
        core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", self.st, clock=self.clock)
        with self.assertRaises(signer.Refused) as e:
            core.rotate()
        self.assertIn("rotation is not configured", str(e.exception))
        self.assertEqual(self.latest()["seq"], 1)
        out = signer.LocalSignerClient(core)
        with self.assertRaises(signer.Refused):
            out.rotate()

    def test_a_failure_before_the_key_list_leaves_the_old_key_current(self):
        real = self.st.put_signer_key
        self.st.put_signer_key = lambda row: (_ for _ in ()).throw(RuntimeError("db down"))
        with self.assertRaises(Exception):
            self.core.rotate()
        self.st.put_signer_key = real
        self.assertEqual(self.latest()["seq"], 1)
        self.assertEqual(self.core.info()["key_id"], "witness:test:2026a")
        real_kl = self.st.put_key_list
        self.st.put_key_list = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("db down"))
        with self.assertRaises(Exception):
            self.core.rotate()
        self.st.put_key_list = real_kl
        self.assertEqual(self.latest()["seq"], 1)
        self.assertEqual(self.core.info()["key_id"], "witness:test:2026a")
        self.core.sign(*_claim_payload(self.core))  # still signs with the old key

    def test_two_rotations_at_once_never_share_a_seq(self):
        outs, errs = [], []

        def go():
            try:
                outs.append(self.core.rotate())
            except signer.Refused as e:
                errs.append(e)

        ts = [threading.Thread(target=go) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        seqs = [o["key_list_seq"] for o in outs]
        self.assertEqual(len(seqs), len(set(seqs)))
        self.assertEqual(sorted(self.st.key_lists), list(range(1, 2 + len(outs))))
        self.assertEqual(self.core.info()["key_list_seq"], max(seqs))

    def test_the_op_over_the_socket_protocol(self):
        out = self.core.handle({"op": "rotate", "reason": "scheduled", "revoke": False})
        self.assertEqual(out["key_id"], NEW_ID)
        self.assertEqual(self.core.handle({"op": "rotate", "revoke": "yes"})["error"], "bad-request")
        core = signer.SignerCore(self.core.seed, self.core.key_id, "witness:test", self.st, clock=self.clock)
        self.assertEqual(core.handle({"op": "rotate"})["error"], "refused")


def _claim_payload(core):
    """A minimal valid claim statement for the core's current key (via the record builder)."""
    from claim_witness import attempts, record, tarball
    from claim_witness.service import RUNTIME, iso
    c = {"method": "match.exact", "method_major": 1, "params": {}, "assertion": True, "statement": None}
    info = core.info()
    pred = record.public_predicate(c, "s", [], {"id": "match.exact", "version": "1.0.0", "code_sha256": tarball.methods_code_sha256(),
                                                "runtime": RUNTIME}, "match", "match", {}, "l",
                                   attempts.attempt_field({"SUPPORTED": 0, "NOT_SUPPORTED": 0, "CANNOT_WITNESS": 0}),
                                   {"account": "acct_a"}, {"accept_untrusted": False, "allow_provider": False, "panel": 1},
                                   iso(core.clock()), {"id": "witness:test", "key_id": info["key_id"],
                                                       "key_list_seq": info["key_list_seq"]})
    stmt, _ = record.build(pred, "public")
    from claim_witness.schemas import CLAIM_TYPE
    return CLAIM_TYPE, stmt


class Start(unittest.TestCase):
    """C3: which seed the signer starts with."""

    def setUp(self):
        self.clock = h.Clock()
        self.st = storage_mod.MemoryStorage()
        signer.keylist_init(self.st, h.seed(1), "witness:test:2026a", "witness:test", clock=self.clock)

    def test_no_sealed_key_uses_the_key_file(self):
        seed, kid = signer.load_signing_key(self.st, "witness:test", None, h.seed(1), "witness:test:2026a")
        self.assertEqual((seed, kid), (h.seed(1), "witness:test:2026a"))

    def test_after_a_rotation_the_sealed_key_is_used(self):
        core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", self.st, clock=self.clock, wrap_key=WRAP)
        core.rotate()
        seed, kid = signer.load_signing_key(self.st, "witness:test", WRAP, h.seed(1), "witness:test:2026a")
        self.assertEqual(kid, NEW_ID)
        self.assertEqual(seed, core.seed)
        signer.SignerCore(seed, kid, "witness:test", self.st, clock=self.clock)  # current: starts

    def test_a_sealed_current_key_without_the_wrap_key_refuses_to_start(self):
        signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", self.st, clock=self.clock, wrap_key=WRAP).rotate()
        with self.assertRaises(SystemExit) as e:
            signer.load_signing_key(self.st, "witness:test", None, h.seed(1), "witness:test:2026a")
        self.assertIn("WITNESS_SIGNER_WRAP_KEY_FILE", str(e.exception))
        with self.assertRaises(SystemExit):
            signer.load_signing_key(self.st, "witness:test", bytes(32), h.seed(1), "witness:test:2026a")

    def test_the_wrap_key_file(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-wrap-"))
        (d / "key").write_text(base64.b64encode(WRAP).decode() + "\n")
        self.assertEqual(signer.read_wrap_key(str(d / "key")), WRAP)
        self.assertIsNone(signer.read_wrap_key(str(d / "absent")))
        self.assertIsNone(signer.read_wrap_key(""))
        (d / "short").write_text(base64.b64encode(b"x" * 16).decode())
        with self.assertRaises(SystemExit):
            signer.read_wrap_key(str(d / "short"))


class RealSignerProcess(unittest.TestCase):
    """C2 and C3 in the real `python -m claim_witness signer serve` process (file storage): a rotation over the socket, then a
    restart on the sealed key; neither run prints the seed in any form."""

    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp(prefix="cws"))
        (self.d / "seed").write_text(base64.b64encode(h.seed(1)).decode())
        (self.d / "wrap").write_text(base64.b64encode(WRAP).decode())
        self.env = dict(os.environ, WITNESS_STORAGE_FILE=str(self.d / "st.json"), WITNESS_SIGNER_SOCKET=str(self.d / "s.sock"),
                        WITNESS_SIGNING_KEY_FILE=str(self.d / "seed"), WITNESS_KEY_ID="witness:test:2026a",
                        WITNESS_ID="witness:test", WITNESS_SIGNER_BOOTSTRAP="1",
                        WITNESS_SIGNER_WRAP_KEY_FILE=str(self.d / "wrap"))
        self.env.pop("WITNESS_DATABASE_URL", None)

    def run_signer(self, during):
        p = subprocess.Popen([sys.executable, "-m", "claim_witness", "signer", "serve"], cwd=str(h.ROOT), env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            client = signer.SocketSignerClient(str(self.d / "s.sock"))
            deadline = time.time() + 30
            while True:
                try:
                    client.info()
                    break
                except signer.SignerUnavailable:
                    if time.time() > deadline or p.poll() is not None:
                        raise
                    time.sleep(0.1)
            result = during(client)
        finally:
            p.terminate()
            out, _ = p.communicate(timeout=30)
        return result, out.decode("utf-8", "replace")

    def test_rotate_then_restart_on_the_sealed_key_and_no_seed_in_any_output(self):
        answer, out1 = self.run_signer(lambda c: c.rotate(reason="scheduled"))
        kid = answer["key_id"]
        self.assertRegex(kid, r"^witness:test:\d{8}-1$")
        info, out2 = self.run_signer(lambda c: c.info())
        self.assertEqual((info["key_id"], info["key_list_seq"]), (kid, 2))
        st = storage_mod.FileStorage(str(self.d / "st.json"))
        new_seed = crypto.open_box(WRAP, "signer-key/1|" + kid, st.get_signer_key(kid)["sealed"])
        text = out1 + out2 + json.dumps(answer) + json.dumps(info)
        for n in seed_needles(new_seed) + seed_needles(h.seed(1)) + [base64.b64encode(WRAP).decode(), WRAP.hex()]:
            self.assertNotIn(n, text)
        self.assertIn(kid, out2)


class AdminRoutes(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack(config_overrides={"operator_accounts": ["acct_op"]})
        self.s.auth.dev_keys.mapping[OP] = "acct_op"
        self.s.core.wrap_key = WRAP

    def tearDown(self):
        self.s.close()

    def test_get_shape_and_operator_only(self):
        code, out, _ = self.s.call("GET", "/v1/admin/witness-keys", key=OP)
        self.assertEqual(code, 200, out)
        self.assertEqual(len(out["agent_types"]), 1)
        t = out["agent_types"][0]
        self.assertEqual(set(t), {"type", "witness_id", "current_key_id", "key_list_seq", "keys"})
        self.assertEqual((t["type"], t["witness_id"], t["current_key_id"], t["key_list_seq"]),
                         ("claim-witness", "witness:test", "witness:test:2026a", 1))
        self.assertEqual([x["key_id"] for x in t["keys"]], ["witness:test:2026a"])
        code, out, _ = self.s.call("GET", "/v1/admin/witness-keys")
        self.assertEqual((code, out["error"]), (403, "not-operator"))
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {})
        self.assertEqual((code, out["error"]), (403, "not-operator"))
        self.assertEqual(self.s.call("GET", "/v1/admin/witness-keys", key=None)[0], 401)

    def test_rotate_answers_the_new_list_and_a_receipt_signed_by_the_new_key(self):
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {"reason": "scheduled"}, key=OP)
        self.assertEqual(code, 200, out)
        t = out["agent_types"][0]
        self.assertEqual((t["current_key_id"], t["key_list_seq"]), (NEW_ID, 2))
        self.assertEqual(out["key_list"], self.s.storage.latest_key_list()["envelope"])
        rec = out["receipt"]
        p = h.payload_of(rec)
        self.assertEqual(p["predicateType"], ACTION_TYPE)
        pr = p["predicate"]
        self.assertEqual((pr["action"], pr["account"], pr["target"], pr["agent"]), ("witness-key-rotate", "acct_op", NEW_ID, None))
        self.assertEqual(pr["witness"], {"id": "witness:test", "key_id": NEW_ID, "key_list_seq": 2})
        self.assertEqual([s["keyid"] for s in rec["signatures"]], [NEW_ID])
        pub = base64.b64decode([x for x in t["keys"] if x["key_id"] == NEW_ID][0]["public"])
        self.assertTrue(dsse.verify(rec, {NEW_ID: pub}))
        self.assertIn(h.sha(dsse.payload_bytes(rec)), [r["payload_id"] for r in self.s.storage.signing_log()])
        # a check after the rotation is signed by the new key and verifies under the new list
        code, chk, _ = self.s.witness_call(h.exact_request(b"after rotation"))
        self.assertEqual(code, 200, chk)
        self.assertEqual(chk["envelope"]["signatures"][0]["keyid"], NEW_ID)
        buf = io.StringIO()
        verify.run_checks(verify.Report(buf), chk["envelope"], out["key_list"])
        self.assertNotIn("FAIL", buf.getvalue())

    def test_c5_a_record_from_before_stays_valid(self):
        code, before, _ = self.s.witness_call(h.exact_request(b"before rotation"))
        self.s.clock.advance(30)
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {}, key=OP)
        self.assertEqual(code, 200, out)
        buf = io.StringIO()
        verify.run_checks(verify.Report(buf), before["envelope"], out["key_list"])
        self.assertIn("PASS key-validity", buf.getvalue())
        self.assertNotIn("FAIL", buf.getvalue())

    def test_rotate_with_revoke_and_body_rules(self):
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {"revoke": True, "reason": "compromised"}, key=OP)
        self.assertEqual(code, 200, out)
        old = [x for x in out["agent_types"][0]["keys"] if x["key_id"] == "witness:test:2026a"][0]
        self.assertEqual(old["revoke_reason"], "compromised")
        for bad in ({"revoke": "yes"}, {"reason": 5}, {"other": 1}, {"reason": "x" * 501}):
            code, got, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", bad, key=OP)
            self.assertEqual(code, 422, (bad, got))

    def test_not_configured_is_503(self):
        self.s.core.wrap_key = None
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {}, key=OP)
        self.assertEqual((code, out["error"]), (503, "rotation-not-configured"))
        self.assertEqual(self.s.storage.latest_key_list()["seq"], 1)

    def test_two_rotations_at_once(self):
        res = []

        def go():
            res.append(self.s.call("POST", "/v1/admin/witness-keys/rotate", {}, key=OP))

        ts = [threading.Thread(target=go) for _ in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        ok = [r[1] for r in res if r[0] == 200]
        self.assertTrue(ok)
        seqs = [o["agent_types"][0]["key_list_seq"] for o in ok]
        self.assertEqual(len(seqs), len(set(seqs)))
        for o in ok:
            p = h.payload_of(o["receipt"])["predicate"]
            self.assertEqual(p["witness"]["key_list_seq"], o["agent_types"][0]["key_list_seq"])


if __name__ == "__main__":
    unittest.main()
