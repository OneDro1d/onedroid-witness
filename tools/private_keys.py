#!/usr/bin/env python3
"""private_keys.py: make every Secret a PRIVATE Evidence instance needs, fresh, in one namespace (docs/PRIVATE_INSTANCE.md).

    python3 tools/private_keys.py --context CTX --namespace NS --keys-out ~/ns-api-keys.json [--accounts acct_a,acct_b] [--dry-run]

Each Secret is made with `kubectl create -f -` and the manifest on stdin, so no value is ever on a command line or printed,
and an existing Secret is never replaced (create, not apply): a signing key is never rotated by accident. The formats are the
ones README_CLAIM.md "Secrets" names and the service reads (signer.read_seed, signer.read_wrap_key, service.read_key_file,
api.DevKeys.from_file):

    claim-witness-signing-key  key            standard base64 of a 32-byte Ed25519 seed (signer container only)
    claim-witness-attempt-key  key            base64 of 32 random bytes (the attempt table's HMAC key)
    claim-witness-master-key   key            base64 of 32 random bytes (wraps stored job answers)
    claim-witness-signer-wrap  key            base64 of 32 random bytes (seals keys an admin rotation makes)
    claim-witness-dev-keys     dev-keys.json  {"<api key>": "<account>"}: the instance's API keys (its whole caller auth)
    claim-pg-credentials       username, password, database, url (postgresql://witness:...@claim-pg.<NS>.svc...:5432/claim_witness)
    claim-fetcher-secret       secret         the shared secret the witness sends the page fetcher

The API keys (43 base64url characters each, never odk_: the claims MCP's direct mode takes them as given) are written ONCE to
--keys-out, mode 0600, which must not exist yet; nothing is made when it does. Hand each key to its caller and delete the file.
If a create fails, the tool stops there and names the Secret: delete the ones it made (kubectl -n NS delete secret NAME) or the
namespace, and run it again."""
import argparse
import base64
import json
import os
import re
import secrets
import subprocess
import sys

DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
ACCOUNT = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")  # claim_witness/api.py ACCOUNT: DevKeys drops any other account silently
PG_USER, PG_DB = "witness", "claim_witness"


def _b64_32():
    return base64.b64encode(os.urandom(32)) + b"\n"


def api_key():
    while True:
        k = secrets.token_urlsafe(32)
        if not k.lower().startswith("odk_"):
            return k


def make_secrets(namespace, accounts):
    """({secret name: {key: bytes}}, [(api key, account)]) for a fresh instance in `namespace`."""
    if not isinstance(namespace, str) or not DNS_LABEL.match(namespace):
        raise SystemExit(f"--namespace: {namespace!r} is not a DNS label (a-z, 0-9 and -, at most 63)")
    if not accounts:
        raise SystemExit("--accounts: name at least one account")
    for a in accounts:
        if not isinstance(a, str) or not ACCOUNT.match(a):
            raise SystemExit(f"--accounts: {a!r} is not an account id (1-128 of A-Z a-z 0-9 _ . : @ -)")
    keys = [(api_key(), a) for a in accounts]
    password = secrets.token_urlsafe(24)
    url = f"postgresql://{PG_USER}:{password}@claim-pg.{namespace}.svc.cluster.local:5432/{PG_DB}"
    out = {
        "claim-witness-signing-key": {"key": _b64_32()},
        "claim-witness-attempt-key": {"key": _b64_32()},
        "claim-witness-master-key": {"key": _b64_32()},
        "claim-witness-signer-wrap": {"key": _b64_32()},
        "claim-witness-dev-keys": {"dev-keys.json": json.dumps({k: a for k, a in keys}, indent=1).encode() + b"\n"},
        "claim-pg-credentials": {"username": PG_USER.encode(), "password": password.encode(), "database": PG_DB.encode(),
                                 "url": url.encode()},
        "claim-fetcher-secret": {"secret": secrets.token_urlsafe(32).encode()},
    }
    return out, keys


def manifest(name, namespace, data):
    return {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
            "metadata": {"name": name, "namespace": namespace, "labels": {"app.kubernetes.io/part-of": "evidence-private"}},
            "data": {k: base64.b64encode(v).decode("ascii") for k, v in data.items()}}


def write_keys(path, namespace, keys):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"namespace": namespace, "keys": [{"key": k, "account": a} for k, a in keys]}, f, indent=1)
        f.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--context", required=True, help="the kubectl context of the cluster")
    ap.add_argument("--namespace", required=True, help="the instance's namespace (it must exist)")
    ap.add_argument("--keys-out", required=True, help="where the API keys are written once (mode 0600; must not exist)")
    ap.add_argument("--accounts", default="acct_operator", help="comma-separated account ids, one API key each")
    ap.add_argument("--dry-run", action="store_true", help="name the Secrets that would be made; make nothing")
    a = ap.parse_args(argv)
    accounts = [x.strip() for x in a.accounts.split(",") if x.strip()]
    made, keys = make_secrets(a.namespace, accounts)
    if a.dry_run:
        for name, data in made.items():
            print(f"would create secret {a.namespace}/{name} keys {sorted(data)}")
        print(f"would write {len(keys)} API key(s) to {a.keys_out}")
        return 0
    if os.path.lexists(a.keys_out):
        raise SystemExit(f"--keys-out: {a.keys_out} exists; nothing was made")
    for name, data in made.items():
        r = subprocess.run(["kubectl", "--context", a.context, "create", "-f", "-"],
                           input=json.dumps(manifest(name, a.namespace, data)), capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"secret {a.namespace}/{name} was not made: {(r.stderr or r.stdout).strip()[:300]}")
        print(f"created secret {a.namespace}/{name}")
    write_keys(a.keys_out, a.namespace, keys)
    print(f"wrote {len(keys)} API key(s) for {', '.join(acct for _, acct in keys)} to {a.keys_out} (mode 0600): hand them "
          f"out, then delete the file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
