#!/usr/bin/env python3
"""Roll a claim-witness or claim-fetcher Deployment to a pinned image, keeping its image-digest setting equal to it.

claim-witness (W-16): match.screenshot names the running image as its code_sha256 (README_CLAIM "match.screenshot"), read from
WITNESS_IMAGE_DIGEST. Setting the image alone leaves that variable naming an older image. This tool makes ONE strategic-merge
patch that sets the image of both containers (api, signer) and the api's WITNESS_IMAGE_DIGEST from the same reference, so one
rollout changes both.

claim-fetcher (brief FBID): every manifest's fetcher.image, signed into each observation, is read from FETCHER_IMAGE_DIGEST
(README_FETCHER "Configuration"). `--deployment claim-fetcher` makes ONE strategic-merge patch that sets the `fetcher`
container's image and its FETCHER_IMAGE_DIGEST from the same reference.

usage: python3 tools/rollout_claim.py --context CTX --namespace NS [--deployment claim-witness|claim-fetcher]
                                      IMAGE@sha256:<64 hex> [--dry-run | --server-dry-run]
  --dry-run          print the patch and the kubectl command; run nothing
  --server-dry-run   run the kubectl patch with --dry-run=server (the API server checks it, nothing changes)
"""
import argparse
import json
import re
import shlex
import subprocess
import sys

REF = re.compile(r"^[a-z0-9.\-]+(?::\d+)?/[a-z0-9._/\-]+(?::[A-Za-z0-9._\-]+)?@(sha256:[0-9a-f]{64})$")
DEPLOYMENTS = ("claim-witness", "claim-fetcher")


def patch_for(image_ref, deployment="claim-witness"):
    """The patch for a pinned reference (registry/name[:tag]@sha256:<64 hex>) and one of DEPLOYMENTS; SystemExit otherwise."""
    if deployment not in DEPLOYMENTS:
        raise SystemExit(f"--deployment: one of {', '.join(DEPLOYMENTS)}, not {deployment!r}")
    m = REF.match(image_ref or "")
    if not m:
        raise SystemExit(f"not a pinned image reference (registry/name[:tag]@sha256:<64 hex>): {image_ref!r}")
    if deployment == "claim-fetcher":
        return {"spec": {"template": {"spec": {"containers": [
            {"name": "fetcher", "image": image_ref, "env": [{"name": "FETCHER_IMAGE_DIGEST", "value": m.group(1)}]}]}}}}
    return {"spec": {"template": {"spec": {"containers": [
        {"name": "api", "image": image_ref, "env": [{"name": "WITNESS_IMAGE_DIGEST", "value": m.group(1)}]},
        {"name": "signer", "image": image_ref}]}}}}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rollout_claim")
    ap.add_argument("--context", required=True)
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--deployment", default="claim-witness", help=" or ".join(DEPLOYMENTS))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print the patch and the kubectl command; run nothing")
    mode.add_argument("--server-dry-run", action="store_true", help="kubectl patch --dry-run=server")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    patch = json.dumps(patch_for(a.image, a.deployment))
    cmd = ["kubectl", "--context", a.context, "-n", a.namespace, "patch", "deployment", a.deployment, "--type", "strategic",
           "-p", patch]
    if a.dry_run:
        print(f"patch: {patch}")
        print(f"command: {shlex.join(cmd)}")
        return 0
    if a.server_dry_run:
        cmd.append("--dry-run=server")
    return subprocess.run(cmd, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
