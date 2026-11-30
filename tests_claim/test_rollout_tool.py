"""W-16 (Argus, 30 Nov): WITNESS_IMAGE_DIGEST stayed at an older image (dev-50c4fb8) through three rollouts, so
match.screenshot's code_sha256 named an image that was not running. tools/rollout_claim.py makes one patch that sets the
image of both containers (api, signer) and WITNESS_IMAGE_DIGEST from the same pinned reference, so they cannot drift."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("rollout_claim", ROOT / "tools" / "rollout_claim.py")
rollout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollout)

REF = "acrpwwpoland.azurecr.io/claim-witness:dev-abc1234@sha256:" + "6d" * 32


class Patch(unittest.TestCase):
    def test_one_patch_sets_both_images_and_the_digest(self):
        p = rollout.patch_for(REF)
        cs = {c["name"]: c for c in p["spec"]["template"]["spec"]["containers"]}
        self.assertEqual(set(cs), {"api", "signer"})
        self.assertEqual(cs["api"]["image"], REF)
        self.assertEqual(cs["signer"]["image"], REF)
        self.assertEqual(cs["api"]["env"], [{"name": "WITNESS_IMAGE_DIGEST", "value": "sha256:" + "6d" * 32}])
        self.assertNotIn("env", cs["signer"])

    def test_a_reference_without_a_pinned_digest_is_refused(self):
        for bad in ("acrpwwpoland.azurecr.io/claim-witness:dev-abc1234", REF[:-2], REF.replace("sha256:", "sha512:"), ""):
            with self.assertRaises(SystemExit, msg=bad):
                rollout.patch_for(bad)


if __name__ == "__main__":
    unittest.main()
