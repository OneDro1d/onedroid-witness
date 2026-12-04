"""W-16 (Argus, 30 Nov): WITNESS_IMAGE_DIGEST stayed at an older image (dev-50c4fb8) through three rollouts, so
match.screenshot's code_sha256 named an image that was not running. tools/rollout_claim.py makes one patch that sets the
image of both containers (api, signer) and WITNESS_IMAGE_DIGEST from the same pinned reference, so they cannot drift.

Brief FBID (trilix ask 9dfc5cd3, 4 Dec): the same for the fetcher. `--deployment claim-fetcher` makes one patch that sets the
`fetcher` container's image and its FETCHER_IMAGE_DIGEST (copied into every manifest's fetcher.image) from one reference.
`--dry-run` prints the patch and the kubectl command and runs nothing; `--server-dry-run` asks the API server to check it."""
import importlib.util
import io
import json
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("rollout_claim", ROOT / "tools" / "rollout_claim.py")
rollout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollout)

REF = "acrpwwpoland.azurecr.io/claim-witness:dev-abc1234@sha256:" + "6d" * 32
FETCHER_DIGEST = "sha256:7d37e01ad116cbcb8fb405fb1204c0f2b097fddefe67de9d5ee9cec7517e08ef"
FETCHER_REF = "acrpwwpoland.azurecr.io/claim-fetcher:dev-ff2a71f@" + FETCHER_DIGEST
UNPINNED = ("acrpwwpoland.azurecr.io/claim-witness:dev-abc1234", REF[:-2], REF.replace("sha256:", "sha512:"), "")


class Patch(unittest.TestCase):
    def test_one_patch_sets_both_images_and_the_digest(self):
        p = rollout.patch_for(REF)
        cs = {c["name"]: c for c in p["spec"]["template"]["spec"]["containers"]}
        self.assertEqual(set(cs), {"api", "signer"})
        self.assertEqual(cs["api"]["image"], REF)
        self.assertEqual(cs["signer"]["image"], REF)
        self.assertEqual(cs["api"]["env"], [{"name": "WITNESS_IMAGE_DIGEST", "value": "sha256:" + "6d" * 32}])
        self.assertNotIn("env", cs["signer"])

    def test_the_witness_patch_is_unchanged_when_named(self):
        self.assertEqual(rollout.patch_for(REF, "claim-witness"), rollout.patch_for(REF))

    def test_a_reference_without_a_pinned_digest_is_refused(self):
        for bad in UNPINNED:
            with self.assertRaises(SystemExit, msg=bad):
                rollout.patch_for(bad)


class FetcherPatch(unittest.TestCase):
    def test_one_patch_sets_the_fetcher_image_and_its_digest(self):
        p = rollout.patch_for(FETCHER_REF, "claim-fetcher")
        self.assertEqual(p, {"spec": {"template": {"spec": {"containers": [
            {"name": "fetcher", "image": FETCHER_REF,
             "env": [{"name": "FETCHER_IMAGE_DIGEST", "value": FETCHER_DIGEST}]}]}}}})

    def test_the_digest_is_one_the_fetcher_accepts(self):
        sys.path.insert(0, str(ROOT))
        from claim_fetcher import capture
        env = rollout.patch_for(FETCHER_REF, "claim-fetcher")["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertEqual(capture.Settings.from_env({e["name"]: e["value"] for e in env}).image_digest, FETCHER_DIGEST)

    def test_an_unpinned_fetcher_reference_is_refused(self):
        for bad in [u.replace("claim-witness", "claim-fetcher") for u in UNPINNED]:
            with self.assertRaises(SystemExit, msg=bad):
                rollout.patch_for(bad, "claim-fetcher")

    def test_an_unknown_deployment_is_refused(self):
        for name in ("claim-fetcher2", "claims-mcp", "", "fetcher"):
            with self.assertRaises(SystemExit, msg=name):
                rollout.patch_for(FETCHER_REF, name)


class Main(unittest.TestCase):
    def run_main(self, *argv):
        calls = []

        def fake_run(cmd, check=False):
            calls.append(cmd)
            return mock.Mock(returncode=0)

        out = io.StringIO()
        with mock.patch.object(rollout.subprocess, "run", fake_run), mock.patch("sys.stdout", out):
            rc = rollout.main(list(argv))
        return rc, calls, out.getvalue()

    def test_dry_run_prints_the_patch_and_runs_nothing(self):
        rc, calls, printed = self.run_main("--context", "prov-poland-aks", "--namespace", "witness-dev",
                                           "--deployment", "claim-fetcher", "--dry-run", FETCHER_REF)
        self.assertEqual((rc, calls), (0, []))
        self.assertIn(json.dumps(rollout.patch_for(FETCHER_REF, "claim-fetcher")), printed)
        self.assertIn("patch deployment claim-fetcher", printed)

    def test_one_kubectl_patch_for_the_fetcher(self):
        rc, calls, _ = self.run_main("--context", "c", "--namespace", "witness-dev", "--deployment", "claim-fetcher",
                                     FETCHER_REF)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [["kubectl", "--context", "c", "-n", "witness-dev", "patch", "deployment", "claim-fetcher",
                                  "--type", "strategic", "-p", json.dumps(rollout.patch_for(FETCHER_REF, "claim-fetcher"))]])

    def test_server_dry_run_asks_the_api_server(self):
        rc, calls, _ = self.run_main("--context", "c", "--namespace", "n", "--server-dry-run", REF)
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0][-1], "--dry-run=server")
        self.assertIn("claim-witness", calls[0])


if __name__ == "__main__":
    unittest.main()
