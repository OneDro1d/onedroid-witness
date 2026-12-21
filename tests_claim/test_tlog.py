"""Rekor v2 beside Base (trilix's option A, 21 Dec 2026): the pure, offline check of a transparency-log entry
(claim_witness/tlog.py), on a REAL entry of Sigstore's staging Rekor v2 log (tests_claim/fixtures/rekor_v2/README.md).

An entry is kept as {origin, log_index, tree_size, root_hash (b64), hashes [b64], checkpoint (signed-note text),
canonicalized_body (b64)}, the fields of the TransparencyLogEntry Rekor v2 returns (tlog.from_log_entry). It verifies when:
  1. leaf = sha256(0x00 || canonicalized_body) and the RFC 9162 path gives root_hash at log_index in tree_size;
  2. the checkpoint is a C2SP signed note "origin\\nsize\\nroot\\n" signed by the pinned log key (Ed25519, key id
     sha256(origin || 0x0A || 0x01 || key)[:4]) under the pinned origin;
  3. the checkpoint's size and root are the proof's;
  4. when asked, the body's digest is the expected one, and its verifier key is the expected one.
Each failure names its reason; nothing here touches the network."""
import base64
import copy
import json
import pathlib
import unittest

from claim_witness import tlog

FIX = pathlib.Path(__file__).parent / "fixtures" / "rekor_v2"
ORIGIN = "log2025-alpha1.rekor.sigstage.dev"
DIGEST = "15f67246115921bb7c1de0e7e9e9275c8016dc254a0c009888944b7ed3644aaa"  # sha256 of sigstore-python's staging-rekor-v2.txt


def bundle_entry():
    return json.loads((FIX / "staging-rekor-v2.txt.sigstore.json").read_text())["verificationMaterial"]["tlogEntries"][0]


def pinned(origin=ORIGIN):
    root = json.loads((FIX / "sigstage-trusted_root.json").read_text())
    spki = next(base64.b64decode(t["publicKey"]["rawBytes"]) for t in root["tlogs"] if t["baseUrl"] == "https://" + origin)
    return tlog.log_key_from_spki(origin, spki)


class FromTheLog(unittest.TestCase):
    def test_a_transparency_log_entry_becomes_the_kept_entry(self):
        e = tlog.from_log_entry(bundle_entry(), ORIGIN)
        self.assertEqual((e["origin"], e["log_index"], e["tree_size"], len(e["hashes"])), (ORIGIN, 645, 646, 4))
        self.assertTrue(e["checkpoint"].startswith(ORIGIN + "\n646\n"))
        self.assertEqual(set(e), {"origin", "log_index", "tree_size", "root_hash", "hashes", "checkpoint", "canonicalized_body"})

    def test_the_log_key_comes_from_its_spki(self):
        k = pinned()
        self.assertEqual((k["origin"], len(k["ed25519"])), (ORIGIN, 32))
        with self.assertRaises(ValueError):
            tlog.log_key_from_spki(ORIGIN, b"\x30\x59" + b"\x00" * 89)  # an ECDSA SPKI is not a v2 checkpoint key


class RealEntry(unittest.TestCase):
    def setUp(self):
        self.e = tlog.from_log_entry(bundle_entry(), ORIGIN)

    def test_the_real_entry_verifies_offline(self):
        ok, reasons, info = tlog.verify_entry(self.e, pinned(), expect_digest_hex=DIGEST)
        self.assertTrue(ok, reasons)
        self.assertEqual(reasons, [])
        self.assertEqual((info["log_index"], info["tree_size"], info["kind"]), (645, 646, "hashedrekord 0.0.2"))

    def test_a_changed_checkpoint_fails_on_its_signature(self):
        bad = dict(self.e, checkpoint=self.e["checkpoint"].replace("\n646\n", "\n647\n", 1))
        ok, reasons, _ = tlog.verify_entry(bad, pinned())
        self.assertFalse(ok)
        self.assertIn("checkpoint-signature", reasons)

    def test_a_changed_checkpoint_signature_fails(self):
        ck = self.e["checkpoint"]
        i = ck.rindex(" ") + 10
        bad = dict(self.e, checkpoint=ck[:i] + ("A" if ck[i] != "A" else "B") + ck[i + 1:])
        self.assertIn("checkpoint-signature", tlog.verify_entry(bad, pinned())[1])

    def test_a_changed_proof_fails_inclusion(self):
        bad = copy.deepcopy(self.e)
        h = bytearray(base64.b64decode(bad["hashes"][0]))
        h[0] ^= 1
        bad["hashes"][0] = base64.b64encode(bytes(h)).decode()
        ok, reasons, _ = tlog.verify_entry(bad, pinned())
        self.assertFalse(ok)
        self.assertIn("inclusion", reasons)

    def test_a_changed_body_fails_inclusion(self):
        body = base64.b64decode(self.e["canonicalized_body"]).replace(b"SHA2_256", b"SHA2_384")
        bad = dict(self.e, canonicalized_body=base64.b64encode(body).decode())
        self.assertIn("inclusion", tlog.verify_entry(bad, pinned())[1])

    def test_another_logs_key_or_origin_fails(self):
        other = pinned("log2025-alpha2.rekor.sigstage.dev")
        self.assertIn("checkpoint-signature", tlog.verify_entry(self.e, dict(other, origin=ORIGIN))[1])
        self.assertIn("origin", tlog.verify_entry(self.e, other)[1])

    def test_a_proof_of_another_size_than_the_checkpoint_fails(self):
        bad = dict(self.e, tree_size=645, log_index=644)
        reasons = tlog.verify_entry(bad, pinned())[1]
        self.assertIn("checkpoint-mismatch", reasons)

    def test_the_expected_digest_and_key_are_checked(self):
        self.assertIn("digest", tlog.verify_entry(self.e, pinned(), expect_digest_hex="00" * 32)[1])
        self.assertIn("verifier", tlog.verify_entry(self.e, pinned(), expect_key_der=b"\x30\x59" + b"\x01" * 89)[1])

    def test_a_malformed_entry_is_refused_not_raised(self):
        for bad in ({}, dict(self.e, hashes="x"), dict(self.e, log_index=-1), dict(self.e, checkpoint="no note"),
                    dict(self.e, canonicalized_body="!!")):
            ok, reasons, _ = tlog.verify_entry(bad, pinned())
            self.assertFalse(ok, bad.keys())
            self.assertTrue(reasons)


if __name__ == "__main__":
    unittest.main()
