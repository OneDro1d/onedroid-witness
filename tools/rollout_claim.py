#!/usr/bin/env python3
"""Roll a claim-witness Deployment to a pinned image, keeping WITNESS_IMAGE_DIGEST equal to it (W-16).

match.screenshot names the running image as its code_sha256 (README_CLAIM "match.screenshot"), read from WITNESS_IMAGE_DIGEST.
Setting the image alone leaves that variable naming an older image. This tool makes ONE strategic-merge patch that sets the
image of both containers (api, signer) and the api's WITNESS_IMAGE_DIGEST from the same reference, so one rollout changes both.

usage: python3 tools/rollout_claim.py --context CTX --namespace NS IMAGE@sha256:<64 hex> [--dry-run]
"""
import argparse
import json
import re
import subprocess
import sys

REF = re.compile(r"^[a-z0-9.\-]+(?::\d+)?/[a-z0-9._/\-]+(?::[A-Za-z0-9._\-]+)?@(sha256:[0-9a-f]{64})$")


def patch_for(image_ref):
    """The patch for a pinned reference (registry/name[:tag]@sha256:<64 hex>); SystemExit otherwise."""
    m = REF.match(image_ref or "")
    if not m:
        raise SystemExit(f"not a pinned image reference (registry/name[:tag]@sha256:<64 hex>): {image_ref!r}")
    return {"spec": {"template": {"spec": {"containers": [
        {"name": "api", "image": image_ref, "env": [{"name": "WITNESS_IMAGE_DIGEST", "value": m.group(1)}]},
        {"name": "signer", "image": image_ref}]}}}}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rollout_claim")
    ap.add_argument("--context", required=True)
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--deployment", default="claim-witness")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    patch = json.dumps(patch_for(a.image))
    cmd = ["kubectl", "--context", a.context, "-n", a.namespace, "patch", "deployment", a.deployment, "--type", "strategic",
           "-p", patch]
    if a.dry_run:
        cmd.append("--dry-run=server")
    return subprocess.run(cmd, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
