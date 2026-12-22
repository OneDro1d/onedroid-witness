"""An outside tester's finding F3 (22 Dec 2026): a bundle's key list is signed only by the keys inside it, so a forged bundle
with the forger's own key verifies unless the reader pins the witness's key from somewhere else. README decision 278.

- witness-verify says so whenever the key list is not pinned (--keys or a bundle's keys.json): a NOTE key-list line naming
  --trust and where witness:onedroid's lists are published. With --trust there is no such NOTE.
- The published lists: trust/witness-onedroid-key-list-seq<N>.json in this repository, byte for byte as the prod witness serves
  GET /v1/key-lists/<N>; each is a valid key list of witness:onedroid (signed as decision 178 requires)."""
import io
import json
import pathlib
import unittest

from claim_witness import verify
from tests_claim import test_verify as tv

ROOT = pathlib.Path(__file__).resolve().parent.parent


class NotPinnedNote(tv.Fixture):
    def test_a_list_from_keys_is_named_not_pinned(self):
        code, out = tv.run_verify("--envelope", self.dir / "public.json", "--keys", self.dir / "keys.json")
        self.assertEqual(code, 0, out)
        self.assertIn("NOTE key-list: not pinned", out)
        self.assertIn("--trust", out)

    def test_a_trusted_list_has_no_such_note(self):
        code, out = tv.run_verify("--envelope", self.dir / "public.json", "--trust", self.dir / "keys.json")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS key-list: trusted list", out)
        self.assertNotIn("NOTE key-list: not pinned", out)


class PublishedLists(unittest.TestCase):
    def test_each_published_list_is_a_valid_key_list_of_the_prod_witness(self):
        files = sorted((ROOT / "trust").glob("witness-onedroid-key-list-seq*.json"))
        self.assertTrue(files)
        for f in files:
            buf = io.StringIO()
            kl, keys = verify.check_key_list(verify.Report(buf), json.loads(f.read_text()), True)
            self.assertIsNotNone(kl, buf.getvalue())
            self.assertEqual(kl["witness"], "witness:onedroid")
            self.assertEqual(f.name, f"witness-onedroid-key-list-seq{kl['seq']}.json")
            self.assertIn("witness:onedroid:20261204-1", keys)
