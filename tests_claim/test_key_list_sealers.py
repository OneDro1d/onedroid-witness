"""W-9 (Argus, prod): the key list names who may send the Base Sepolia anchor (`sealers`), so witness-verify checks the sender.

S1  signer op "rotate" takes `sealers` (optional): key list n+1 carries exactly that list (it replaces the old one); without it
    the old list is carried over unchanged.
S2  a sealer entry is exactly {chain, address, valid_from, valid_to}: chain base-sepolia or lab-qbft, address 0x + 40
    lowercase hex, valid_from a UTC time (YYYY-MM-DDTHH:MM:SSZ), valid_to null or a UTC time not before valid_from; at most
    16 entries. Anything else is refused and nothing changes (no new key, no new key list).
S3  POST /v1/admin/witness-keys/rotate takes {sealers?} too (operator only, 422 on a bad list).
S4  the operator command `python -m claim_witness signer rotate --sealers-file F [--reason R]`, run inside the pod, asks the
    running signer over its socket (WITNESS_SIGNER_SOCKET) and prints the new key id, the key list seq and the sealers, never a
    seed.
S5  witness-verify judges the anchor's sender against the new list: a listed address inside its window passes, an address
    outside its window fails."""
import base64
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from claim_witness import dsse, signer, storage as storage_mod, verify
from tests_claim import helpers as h

WRAP = bytes(range(32))
OP = "dev-key-op-0123456789abcdef"
OLD = "0x9c26a33d30275541afef12e5787eae76bca37aff"
NEW = "0x00000000000000000000000000000000000000aa"
SEALERS = [{"chain": "base-sepolia", "address": OLD, "valid_from": "2026-11-01T00:00:00Z", "valid_to": "2026-11-30T16:00:00Z"},
           {"chain": "base-sepolia", "address": NEW, "valid_from": "2026-11-30T16:00:00Z", "valid_to": None}]


def predicate(st):
    return json.loads(dsse.payload_bytes(st.latest_key_list()["envelope"]))["predicate"]


class Core(unittest.TestCase):
    def setUp(self):
        self.clock = h.Clock()
        self.st = storage_mod.MemoryStorage()
        signer.keylist_init(self.st, h.seed(1), "witness:test:2026a", "witness:test", clock=self.clock)
        self.core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", self.st, clock=self.clock, wrap_key=WRAP)

    def test_s1_rotate_with_sealers_puts_them_in_key_list_two(self):
        out = self.core.rotate(reason="prod notary", sealers=SEALERS)
        self.assertEqual(out["key_list_seq"], 2)
        self.assertEqual(predicate(self.st)["sealers"], SEALERS)
        r = verify.Report(io.StringIO())
        kl, _ = verify.check_key_list(r, out["key_list"], True)
        self.assertEqual(kl["sealers"], SEALERS)
        self.assertEqual(verify._sealers_for(kl, ()), SEALERS)

    def test_s1_rotate_without_sealers_carries_the_list_over(self):
        self.core.rotate(sealers=SEALERS)
        self.core.rotate()
        self.assertEqual(predicate(self.st)["seq"], 3)
        self.assertEqual(predicate(self.st)["sealers"], SEALERS)
        self.core.rotate(sealers=[])
        self.assertEqual(predicate(self.st)["sealers"], [])

    def test_s2_bad_lists_are_refused_and_nothing_changes(self):
        good = dict(SEALERS[1])
        bad_lists = [
            "0xabc", {"chain": "base-sepolia"}, [dict(good, chain="ethereum")], [dict(good, address=NEW.upper().replace("0X", "0x"))],
            [dict(good, address="0x1234")], [dict(good, valid_from="2026-11-30 16:00:00")],
            [dict(good, valid_to="2026-11-29T00:00:00Z")], [dict(good, extra=1)], [{k: v for k, v in good.items() if k != "valid_to"}],
            [good] * 17, [5],
        ]
        for bad in bad_lists:
            with self.assertRaises(signer.Refused, msg=repr(bad)):
                self.core.rotate(sealers=bad)
        self.assertEqual(predicate(self.st)["seq"], 1)
        self.assertEqual(self.core.info()["key_id"], "witness:test:2026a")
        self.assertIsNone(self.st.get_signer_key("witness:test:20261125-1"))

    def test_s1_the_op_over_the_socket_protocol(self):
        out = self.core.handle({"op": "rotate", "reason": "prod notary", "sealers": SEALERS})
        self.assertEqual(out["key_list_seq"], 2, out)
        self.assertEqual(predicate(self.st)["sealers"], SEALERS)
        self.assertEqual(self.core.handle({"op": "rotate", "sealers": [{"chain": "x"}]})["error"], "refused")
        self.assertEqual(signer.LocalSignerClient(self.core).rotate(sealers=[])["key_list_seq"], 3)


class AdminRoute(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack(config_overrides={"operator_accounts": ["acct_op"]})
        self.s.auth.dev_keys.mapping[OP] = "acct_op"
        self.s.core.wrap_key = WRAP

    def tearDown(self):
        self.s.close()

    def test_s3_rotate_with_sealers(self):
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {"reason": "prod notary", "sealers": SEALERS}, key=OP)
        self.assertEqual(code, 200, out)
        self.assertEqual(predicate(self.s.storage)["sealers"], SEALERS)
        code, wk, _ = self.s.call("GET", "/v1/witness/keys")
        if code == 200:
            self.assertEqual(wk["sealers"], SEALERS)
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {"sealers": [{"chain": "x"}]}, key=OP)
        self.assertEqual((code, out["error"]), (422, "invalid-request"))
        self.assertEqual(predicate(self.s.storage)["seq"], 2)

    def test_an_unknown_field_is_refused_and_the_answer_names_sealers(self):
        """The 422 for a body with an unknown field lists every field a rotation takes, sealers included (W-9)."""
        code, out, _ = self.s.call("POST", "/v1/admin/witness-keys/rotate", {"reason": "x", "sealer": SEALERS}, key=OP)
        self.assertEqual((code, out["error"]), (422, "invalid-request"), out)
        self.assertIn("sealers?", out["detail"])
        self.assertEqual(predicate(self.s.storage)["seq"], 1)


class OperatorCommand(unittest.TestCase):
    def test_s4_signer_rotate_over_the_socket(self):
        clock = h.Clock()
        st = storage_mod.MemoryStorage()
        signer.keylist_init(st, h.seed(1), "witness:test:2026a", "witness:test", clock=clock)
        core = signer.SignerCore(h.seed(1), "witness:test:2026a", "witness:test", st, clock=clock, wrap_key=WRAP)
        with tempfile.TemporaryDirectory() as d:
            sock = os.path.join(d, "signer.sock")
            srv = signer.make_socket_server(sock, core)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                f = os.path.join(d, "sealers.json")
                with open(f, "w") as fh:
                    json.dump(SEALERS, fh)
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = signer.main(["rotate", "--sealers-file", f, "--reason", "prod notary"],
                                     env={"WITNESS_SIGNER_SOCKET": sock, "WITNESS_ID": "witness:test"})
            finally:
                srv.shutdown()
                srv.server_close()
        self.assertEqual(rc, 0)
        text = buf.getvalue()
        self.assertIn("key list 2", text)
        self.assertIn(NEW, text)
        self.assertEqual(predicate(st)["sealers"], SEALERS)
        seed = st.get_signer_key(core.key_id)
        self.assertNotIn(base64.b64encode(core.seed).decode(), text)
        self.assertIsNotNone(seed)


class Verify(unittest.TestCase):
    def _tx(self, sender, stamp):
        return sender, stamp

    def test_s5_sender_judged_against_the_window(self):
        kl = {"sealers": SEALERS}
        listed = verify._sealers_for(kl, ())
        anchor = {"chain": "base-sepolia", "tx_hash": "0x" + "11" * 32, "block": 7, "block_time": "2026-11-30T17:00:00Z"}
        over = "sha256:" + "ab" * 32
        data = json.dumps({"mode": "hash", "payload": {"over": over}}).encode().hex()

        def rpc_for(sender, ts):
            def fake(rpc, method, params, timeout):
                if method == "eth_getTransactionByHash":
                    return {"to": verify.ZERO_ADDRESS, "blockNumber": "0x7", "input": "0x" + data, "blockHash": "0xbb", "from": sender}
                return {"hash": "0xbb", "number": "0x7", "timestamp": hex(ts)}
            return fake

        import calendar
        import time as _t
        ts = calendar.timegm(_t.strptime("2026-11-30T17:00:00Z", "%Y-%m-%dT%H:%M:%SZ"))
        with mock.patch.object(verify, "_rpc_call", rpc_for(NEW, ts)):
            ok, text = verify.check_anchor_tx("https://sepolia.base.org", anchor, over, listed)
        self.assertTrue(ok, text)
        self.assertIn("listed sealer", text)
        with mock.patch.object(verify, "_rpc_call", rpc_for(OLD, ts)):
            ok, text = verify.check_anchor_tx("https://sepolia.base.org", anchor, over, listed)
        self.assertFalse(ok)
        self.assertIn("not a sealer", text)


if __name__ == "__main__":
    unittest.main()
