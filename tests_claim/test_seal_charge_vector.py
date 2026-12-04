"""Decision 258: the cross-language seal-charge vector (claim_witness/vectors/seal_charge.json) reproduces from the code, and
verifies the way a verifier in another language must check it: the envelope's keyid is a key of the key list it names, and
Ed25519 over PAE holds, checked with witness-verify's own pure-Python Ed25519 (claim_witness/verify.py), not the signer's."""
import base64
import json
import unittest

from claim_witness import verify
from claim_witness.vectors import seal_charge as vec


class Vector(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(vec.FILE.read_text(encoding="utf-8"))

    def test_the_file_reproduces(self):
        self.assertEqual(vec.main(["--check"]), 0)

    def test_it_verifies_with_the_pure_verifier(self):
        env, kl = self.doc["envelope"], self.doc["key_list"]
        payload = base64.b64decode(env["payload"])
        keys = json.loads(base64.b64decode(kl["payload"]))["predicate"]["keys"]
        key = [k for k in keys if k["key_id"] == env["signatures"][0]["keyid"]][0]
        self.assertEqual(key["public"], self.doc["public_key_b64"])
        pae = verify.pae(env["payloadType"], payload)
        self.assertEqual(pae.hex(), self.doc["pae_hex"])
        pub, sig = base64.b64decode(key["public"]), base64.b64decode(env["signatures"][0]["sig"])
        self.assertTrue(verify.ed25519_verify_pure(pub, sig, pae))
        self.assertFalse(verify.ed25519_verify_pure(pub, sig, pae + b"x"))
        stmt = json.loads(payload)
        self.assertEqual(stmt, self.doc["statement"])
        self.assertEqual(stmt["predicateType"], "https://onedroid.ai/witness/seal-charge/v1")
        self.assertEqual(stmt["predicate"]["witness"]["key_list_seq"], self.doc["key_list_seq"])
        self.assertEqual(json.loads(base64.b64decode(kl["payload"]))["predicate"]["seq"], self.doc["key_list_seq"])


if __name__ == "__main__":
    unittest.main()
