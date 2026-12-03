"""Private Evidence instance (mission indie-evidence-ready, option C; trilix 74301072 condition c): tools/private_keys.py makes
every Secret a private instance needs, fresh, in the formats this service reads (README_CLAIM.md "Secrets"), through
`kubectl create -f -` (never apply: an existing Secret, the signing key above all, is never replaced), never printing a value,
and hands the API keys to the operator once, in a 0600 file it refuses to overwrite.

Each generated value is loaded with the service's own reader (signer.read_seed, signer.read_wrap_key, service.read_key_file,
api.DevKeys.from_file), so a format drift fails here and not on the cluster."""
import base64
import importlib.util
import json
import os
import pathlib
import re
import stat
import tempfile
import unittest
from unittest import mock

from claim_witness import api, signer
from claim_witness.service import read_key_file

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("private_keys", ROOT / "tools" / "private_keys.py")
pk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pk)

NS = "evidence-private-test"
NAMES = {"claim-witness-signing-key", "claim-witness-attempt-key", "claim-witness-master-key", "claim-witness-signer-wrap",
         "claim-witness-dev-keys", "claim-pg-credentials", "claim-fetcher-secret"}
# the claims MCP direct mode's key form (onedroid-claims-mcp claims_mcp.py DIRECT_KEY_RE)
DIRECT_KEY_RE = re.compile(r"[A-Za-z0-9._~+/-]{16,512}=*")


def write(tmp, name, data):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


class Values(unittest.TestCase):
    def setUp(self):
        self.secrets, self.keys = pk.make_secrets(NS, ["acct_alpha", "acct_beta"])
        self.tmp = tempfile.mkdtemp()

    def test_exactly_the_secrets_the_manifest_names(self):
        self.assertEqual(set(self.secrets), NAMES)

    def test_each_value_loads_with_the_services_own_reader(self):
        s = self.secrets
        self.assertEqual(len(signer.read_seed(write(self.tmp, "seed", s["claim-witness-signing-key"]["key"]))), 32)
        self.assertEqual(len(signer.read_wrap_key(write(self.tmp, "wrap", s["claim-witness-signer-wrap"]["key"]))), 32)
        for name in ("claim-witness-attempt-key", "claim-witness-master-key"):
            self.assertEqual(len(read_key_file(write(self.tmp, name, s[name]["key"]), name)), 32, name)
        dk = api.DevKeys.from_file(write(self.tmp, "dev-keys.json", s["claim-witness-dev-keys"]["dev-keys.json"]))
        self.assertEqual(sorted(dk.mapping.values()), ["acct_alpha", "acct_beta"])
        for k, acct in self.keys:
            self.assertEqual(dk.account(k), acct)

    def test_every_value_is_fresh(self):
        again, keys2 = pk.make_secrets(NS, ["acct_alpha", "acct_beta"])
        for name in ("claim-witness-signing-key", "claim-witness-attempt-key", "claim-witness-master-key",
                     "claim-witness-signer-wrap", "claim-fetcher-secret"):
            for k in self.secrets[name]:
                self.assertNotEqual(self.secrets[name][k], again[name][k], name)
        self.assertNotEqual(self.secrets["claim-pg-credentials"]["password"], again["claim-pg-credentials"]["password"])
        self.assertFalse({k for k, _ in self.keys} & {k for k, _ in keys2})

    def test_api_keys_fit_the_claims_mcp_direct_mode_and_are_never_odk(self):
        for k, _ in self.keys:
            self.assertTrue(DIRECT_KEY_RE.fullmatch(k), k[:4])
            self.assertGreaterEqual(len(k), 32)
            self.assertFalse(k.lower().startswith("odk_"))

    def test_the_database_url_names_the_namespace(self):
        pg = {k: v.decode() for k, v in self.secrets["claim-pg-credentials"].items()}
        self.assertEqual((pg["username"], pg["database"]), ("witness", "claim_witness"))
        self.assertEqual(pg["url"], f"postgresql://witness:{pg['password']}@claim-pg.{NS}.svc.cluster.local:5432/claim_witness")
        self.assertRegex(pg["password"], r"^[A-Za-z0-9_-]{32}$")  # url-safe: no escaping needed in the url

    def test_an_account_the_service_would_drop_is_refused(self):
        for bad in (["acct a"], [""], ["x" * 129], ["acct/1"]):
            with self.assertRaises(SystemExit, msg=bad):
                pk.make_secrets(NS, bad)

    def test_a_namespace_that_is_not_a_dns_label_is_refused(self):
        for bad in ("Evidence", "a_b", "-a", "a" * 64, ""):
            with self.assertRaises(SystemExit, msg=bad):
                pk.make_secrets(bad, ["acct_a"])


class Main(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, "keys.json")
        self.calls = []

    def fake_run(self, argv, input=None, capture_output=None, text=None):
        self.calls.append((argv, input))
        return mock.Mock(returncode=0, stdout="secret/x created", stderr="")

    def run_main(self, *extra):
        with mock.patch.object(pk.subprocess, "run", self.fake_run), mock.patch("sys.stdout") as so:
            rc = pk.main(["--context", "prov-poland-aks", "--namespace", NS, "--keys-out", self.out, *extra])
        printed = "".join(str(c.args[0]) for c in so.write.call_args_list if c.args)
        return rc, printed

    def test_one_kubectl_create_per_secret_in_the_namespace_and_never_apply(self):
        rc, _ = self.run_main()
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.calls), len(NAMES))
        made = set()
        for argv, stdin in self.calls:
            self.assertEqual(argv, ["kubectl", "--context", "prov-poland-aks", "create", "-f", "-"])
            m = json.loads(stdin)
            self.assertEqual((m["kind"], m["metadata"]["namespace"], m["type"]), ("Secret", NS, "Opaque"))
            made.add(m["metadata"]["name"])
        self.assertEqual(made, NAMES)

    def test_no_value_is_printed_and_the_keys_file_is_0600(self):
        rc, printed = self.run_main("--accounts", "acct_alpha")
        self.assertEqual(rc, 0)
        doc = json.load(open(self.out))
        self.assertEqual(doc["namespace"], NS)
        self.assertEqual([e["account"] for e in doc["keys"]], ["acct_alpha"])
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o600)
        values = [doc["keys"][0]["key"]]
        for _, stdin in self.calls:  # every secret value (the username and database name are not secrets)
            values += [base64.b64decode(v).decode("utf-8", "replace") for k, v in json.loads(stdin)["data"].items()
                       if k not in ("username", "database")]
        for v in values:
            self.assertNotIn(v.strip(), printed)

    def test_an_existing_keys_file_is_refused_before_anything_is_made(self):
        open(self.out, "w").close()
        with self.assertRaises(SystemExit):
            self.run_main()
        self.assertEqual(self.calls, [])

    def test_a_failed_create_stops_and_says_which_secret(self):
        def failing(argv, input=None, capture_output=None, text=None):
            self.calls.append((argv, input))
            return mock.Mock(returncode=1, stdout="", stderr='Error from server (AlreadyExists): secrets "x" already exists')
        with mock.patch.object(pk.subprocess, "run", failing), mock.patch("sys.stdout"):
            with self.assertRaises(SystemExit) as cm:
                pk.main(["--context", "c", "--namespace", NS, "--keys-out", self.out])
        self.assertEqual(len(self.calls), 1)
        self.assertIn("already exists", str(cm.exception))
        self.assertFalse(os.path.exists(self.out))  # no keys handed out for an instance that was not made

    def test_dry_run_calls_nothing_and_names_the_secrets_only(self):
        rc, printed = self.run_main("--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(self.out))
        for n in NAMES:
            self.assertIn(n, printed)


if __name__ == "__main__":
    unittest.main()
