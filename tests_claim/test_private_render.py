"""Private Evidence instance (mission indie-evidence-ready, option C; trilix 74301072 condition c): tools/private_render.py
prints the whole instance as ONE kubectl JSON List: Postgres 16 + pgvector with its nightly backup, the witness (api +
signer), the page fetcher and the claims MCP server in direct mode. Namespaced objects only (no Namespace, no cluster-scoped
object, no Ingress: a private instance is reached by port-forward or the operator's own ingress), every container with
requests and limits, every Secret it names one tools/private_keys.py makes (or optional), images pinned by digest."""
import importlib.util
import json
import pathlib
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pr, pk = load("private_render"), load("private_keys")

NS = "evidence-private-test"
D = "sha256:" + "ab" * 32
W = "registry.example/claim-witness:v1@" + D
F = "registry.example/claim-fetcher:v1@sha256:" + "cd" * 32
M = "registry.example/onedroid-claims-mcp:v1@sha256:" + "ef" * 32
CIDRS = "10.244.0.0/16,10.0.0.0/16,10.224.0.0/12"
NAMESPACED = {"Service", "StatefulSet", "Deployment", "PersistentVolumeClaim", "CronJob", "ConfigMap"}


def render(**kw):
    args = dict(namespace=NS, witness_image=W, fetcher_image=F, mcp_image=M, cluster_cidrs=CIDRS)
    args.update(kw)
    return pr.render(**args)


def objs(lst):
    return {(o["kind"], o["metadata"]["name"]): o for o in lst["items"]}


def pod_spec(o):
    if o["kind"] == "CronJob":
        return o["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    return o["spec"]["template"]["spec"]


def containers(o):
    s = pod_spec(o)
    return s.get("initContainers", []) + s["containers"]


def env(c):
    return {e["name"]: e.get("value", e.get("valueFrom")) for e in c.get("env", [])}


class Shape(unittest.TestCase):
    def setUp(self):
        self.lst = render()
        self.o = objs(self.lst)

    def test_one_list_of_namespaced_objects_and_nothing_else(self):
        self.assertEqual((self.lst["apiVersion"], self.lst["kind"]), ("v1", "List"))
        self.assertLessEqual({k for k, _ in self.o}, NAMESPACED)
        for (kind, name), o in self.o.items():
            self.assertEqual(o["metadata"]["namespace"], NS, (kind, name))
        self.assertEqual(set(self.o) >= {("StatefulSet", "claim-pg"), ("Service", "claim-pg"), ("CronJob", "pg-backup"),
                                         ("PersistentVolumeClaim", "pg-backups"), ("Deployment", "claim-witness"),
                                         ("Service", "claim-witness"), ("Deployment", "claim-fetcher"),
                                         ("Service", "claim-fetcher"), ("Deployment", "claims-mcp"),
                                         ("Service", "claims-mcp")}, True)
        self.assertNotIn("PLACEHOLDER", json.dumps(self.lst))

    def test_every_container_has_requests_and_limits(self):
        for key, o in self.o.items():
            if o["kind"] in ("Deployment", "StatefulSet", "CronJob"):
                for c in containers(o):
                    r = c.get("resources", {})
                    self.assertTrue(r.get("requests", {}).get("memory") and r.get("limits", {}).get("memory"), (key, c["name"]))
                    self.assertTrue(r.get("requests", {}).get("cpu") and r.get("limits", {}).get("cpu"), (key, c["name"]))

    def test_witness_fetcher_and_mcp_run_locked_down(self):
        for name in ("claim-witness", "claim-fetcher", "claims-mcp"):
            o = self.o[("Deployment", name)]
            self.assertIs(pod_spec(o)["securityContext"]["runAsNonRoot"], True, name)
            for c in containers(o):
                sc = c["securityContext"]
                self.assertEqual((sc["allowPrivilegeEscalation"], sc["readOnlyRootFilesystem"], sc["capabilities"]["drop"]),
                                 (False, True, ["ALL"]), (name, c["name"]))

    def test_every_workload_runs_locked_down_the_database_too(self):
        # trilix's review of #24 (3 Dec): claim-pg, the container that holds every record, had no securityContext at all
        workloads = [(k, n) for (k, n) in self.o if k in ("Deployment", "StatefulSet", "CronJob")]
        self.assertIn(("StatefulSet", "claim-pg"), workloads)
        for key in workloads:
            ps = pod_spec(self.o[key])
            self.assertIs(ps["securityContext"].get("runAsNonRoot"), True, key)
            for c in containers(self.o[key]):
                sc = c.get("securityContext", {})
                self.assertEqual((sc.get("allowPrivilegeEscalation"), sc.get("readOnlyRootFilesystem"),
                                  (sc.get("capabilities") or {}).get("drop")), (False, True, ["ALL"]), (key, c["name"]))

    def test_postgres_has_writable_run_and_tmp_and_keeps_its_data_on_the_volume(self):
        sts = self.o[("StatefulSet", "claim-pg")]
        ps = pod_spec(sts)
        self.assertEqual((ps["securityContext"]["runAsUser"], ps["securityContext"]["fsGroup"]), (999, 999))
        mounts = {m["mountPath"]: m["name"] for m in containers(sts)[0]["volumeMounts"]}
        empty = {v["name"] for v in ps["volumes"] if "emptyDir" in v}
        for path in ("/var/run/postgresql", "/tmp"):
            self.assertIn(mounts.get(path), empty, path)
        self.assertEqual(mounts["/var/lib/postgresql/data"], "pgdata")

    def test_every_container_image_is_pinned_by_digest(self):
        for key, o in self.o.items():
            if key[0] in ("Deployment", "StatefulSet", "CronJob"):
                for c in containers(o):
                    self.assertRegex(c["image"], r"@sha256:[0-9a-f]{64}$", (key, c["name"]))

    def test_every_pod_but_the_fetcher_has_the_runtime_default_seccomp_profile(self):
        for key, o in self.o.items():
            if key[0] in ("Deployment", "StatefulSet", "CronJob"):
                prof = (pod_spec(o)["securityContext"].get("seccompProfile") or {}).get("type")
                if key == ("Deployment", "claim-fetcher"):  # Chromium's own sandbox needs unshare (README_FETCHER.md)
                    self.assertIsNone(prof, key)
                else:
                    self.assertEqual(prof, "RuntimeDefault", key)

    def test_a_pod_that_mounts_a_secret_file_can_read_it(self):
        # Secret files are mode 0440, owned by root and the pod's fsGroup: without fsGroup the non-root user cannot read
        # them (the fetcher refused to start on the first deploy into evidence-private-test, 3 Dec: Errno 13)
        for (kind, name), o in self.o.items():
            if kind not in ("Deployment", "StatefulSet", "CronJob"):
                continue
            ps = pod_spec(o)
            modes = [v["secret"].get("defaultMode", 0o644) for v in ps.get("volumes", []) if "secret" in v]
            if not modes or all(m & 0o004 for m in modes):
                continue
            sc = ps["securityContext"]
            self.assertEqual(sc.get("fsGroup"), sc["runAsGroup"], name)

    def test_every_secret_named_is_one_private_keys_makes_or_is_optional(self):
        made, _ = pk.make_secrets(NS, ["acct_a"])
        named = []
        for o in self.o.values():
            if o["kind"] not in ("Deployment", "StatefulSet", "CronJob"):
                continue
            s = pod_spec(o)
            for v in s.get("volumes", []):
                if "secret" in v:
                    named.append((v["secret"]["secretName"], v["secret"].get("optional", False)))
            for c in containers(o):
                for e in c.get("env", []):
                    ref = (e.get("valueFrom") or {}).get("secretKeyRef")
                    if ref:
                        self.assertIn(ref["key"], made.get(ref["name"], {}), ref)
                        named.append((ref["name"], ref.get("optional", False)))
        self.assertTrue(named)
        for name, optional in named:
            self.assertTrue(name in made or optional, name)

    def test_images_are_the_ones_given(self):
        self.assertEqual({c["image"] for c in containers(self.o[("Deployment", "claim-witness")])}, {W})
        self.assertEqual({c["image"] for c in containers(self.o[("Deployment", "claim-fetcher")])}, {F})
        self.assertEqual({c["image"] for c in containers(self.o[("Deployment", "claims-mcp")])}, {M})
        self.assertEqual({c["image"] for c in containers(self.o[("StatefulSet", "claim-pg")])}, {pr.PG_IMAGE})


class Witness(unittest.TestCase):
    def setUp(self):
        o = objs(render())
        self.cs = {c["name"]: c for c in containers(o[("Deployment", "claim-witness")])}
        self.api, self.signer = env(self.cs["api"]), env(self.cs["signer"])

    def test_unanchored_bootstrapped_and_no_bff(self):
        self.assertEqual(self.api["WITNESS_SEALER"], "0")  # no notary token: records are signed, not anchored on a chain
        self.assertEqual(self.signer["WITNESS_SIGNER_BOOTSTRAP"], "1")  # the first start signs key list 1
        self.assertNotIn("WITNESS_CALLER_KEYS_URL", self.api)  # the keys file is the only caller auth
        self.assertEqual(self.api["WITNESS_DEV_KEYS_FILE"], "/etc/claim-witness/dev-keys/dev-keys.json")

    def test_ids_digest_links_and_fetcher(self):
        self.assertEqual(self.api["WITNESS_ID"], f"witness:{NS}")
        self.assertEqual(self.signer["WITNESS_ID"], f"witness:{NS}")
        self.assertEqual(self.signer["WITNESS_KEY_ID"], f"witness:{NS}:1")
        self.assertEqual(self.api["WITNESS_IMAGE_DIGEST"], D)
        self.assertEqual(self.api["WITNESS_LINK_BASE"], "http://localhost:8081")  # never the public evidence site
        self.assertEqual(self.api["FETCHER_URL"], f"http://claim-fetcher.{NS}.svc.cluster.local")

    def test_named_witness_id_and_link_base(self):
        o = objs(render(witness_id="witness:acme-evidence", public_url="https://evidence.acme.example"))
        cs = {c["name"]: env(c) for c in containers(o[("Deployment", "claim-witness")])}
        self.assertEqual((cs["api"]["WITNESS_ID"], cs["signer"]["WITNESS_KEY_ID"]), ("witness:acme-evidence", "witness:acme-evidence:1"))
        self.assertEqual(cs["api"]["WITNESS_LINK_BASE"], "https://evidence.acme.example")
        mcp = env(containers(o[("Deployment", "claims-mcp")])[0])
        self.assertEqual(mcp["CLAIMS_PUBLIC_URL"], "https://evidence.acme.example")

    def test_the_signing_key_is_mounted_into_the_signer_alone(self):
        def mounts(c):
            return {m["name"] for m in c.get("volumeMounts", [])}
        self.assertIn("signing-key", mounts(self.cs["signer"]))
        self.assertNotIn("signing-key", mounts(self.cs["api"]))


class FetcherMcpBackup(unittest.TestCase):
    def setUp(self):
        self.o = objs(render())

    def test_fetcher_blocks_the_cluster_and_has_no_token(self):
        o = self.o[("Deployment", "claim-fetcher")]
        self.assertIs(pod_spec(o)["automountServiceAccountToken"], False)
        self.assertIs(pod_spec(o)["enableServiceLinks"], False)
        self.assertEqual(env(containers(o)[0])["FETCHER_BLOCKED_CIDRS"], CIDRS)

    def test_mcp_runs_in_direct_mode_against_this_witness(self):
        e = env(containers(self.o[("Deployment", "claims-mcp")])[0])
        self.assertEqual(e["CLAIMS_WITNESS_DIRECT_URL"], f"http://claim-witness.{NS}.svc.cluster.local")
        self.assertEqual(e["CLAIMS_PUBLIC_URL"], "http://localhost:8081")
        for absent in ("CLAIMS_BFF_URL", "CLAIMS_AUDIT_URL", "CLAIMS_W1_URL", "CLAIMS_WITNESS_URL", "CLAIMS_OAUTH_SECRET_FILE"):
            self.assertNotIn(absent, e)

    def test_backup_dumps_nightly_to_its_own_volume_and_keeps_14_days(self):
        cj = self.o[("CronJob", "pg-backup")]
        self.assertEqual(cj["spec"]["schedule"], "40 2 * * *")
        self.assertEqual(cj["spec"]["concurrencyPolicy"], "Forbid")
        script = " ".join(containers(cj)[0]["command"] + containers(cj)[0].get("args", []))
        self.assertIn("pg_dumpall", script)
        self.assertIn("-mtime +14", script)
        vols = {v["name"]: v for v in pod_spec(cj)["volumes"]}
        self.assertEqual(vols["backups"]["persistentVolumeClaim"]["claimName"], "pg-backups")

    def test_services_expose_one_port_each(self):
        for name, target in (("claim-witness", 8080), ("claim-fetcher", "api"), ("claims-mcp", 8080), ("claim-pg", 5432)):
            ports = self.o[("Service", name)]["spec"]["ports"]
            self.assertEqual(len(ports), 1, name)
            self.assertEqual(ports[0]["targetPort"], target, name)


class Refusals(unittest.TestCase):
    def test_an_image_without_a_pinned_digest_is_refused(self):
        for k in ("witness_image", "fetcher_image", "mcp_image"):
            for bad in ("registry.example/x:v1", "registry.example/x@sha256:abc", ""):
                with self.assertRaises(SystemExit, msg=(k, bad)):
                    render(**{k: bad})

    def test_the_postgres_image_is_pinned_and_a_tag_alone_is_refused(self):
        pg = "registry.example/pgvector:pg16@sha256:" + "12" * 32
        o = objs(render(pg_image=pg))
        self.assertEqual(containers(o[("StatefulSet", "claim-pg")])[0]["image"], pg)
        self.assertEqual(containers(o[("CronJob", "pg-backup")])[0]["image"], pg)
        with self.assertRaises(SystemExit):
            render(pg_image="pgvector/pgvector:pg16")
        self.assertRegex(pr.PG_IMAGE, r"^pgvector/pgvector:pg16@sha256:[0-9a-f]{64}$")

    def test_the_restore_pod_uses_the_pinned_postgres_image_and_runs_locked_down(self):
        pod = json.loads((ROOT / "deploy" / "private" / "pg-restore-pod.json").read_text())
        c = pod["spec"]["containers"][0]
        self.assertEqual(c["image"], pr.PG_IMAGE)
        sc = pod["spec"]["securityContext"]
        self.assertEqual((sc["runAsNonRoot"], sc["runAsUser"], sc["seccompProfile"]["type"]), (True, 999, "RuntimeDefault"))
        self.assertEqual(c["securityContext"], pr.LOCKED)

    def test_cidrs_must_parse_and_a_namespace_must_be_a_dns_label(self):
        for bad in ("", "CLUSTER_CIDRS_PLACEHOLDER", "10.0.0.0/33", "10.0.0.0/16,nonsense"):
            with self.assertRaises(SystemExit, msg=bad):
                render(cluster_cidrs=bad)
        for bad in ("Evidence", "a_b", ""):
            with self.assertRaises(SystemExit, msg=bad):
                render(namespace=bad)

    def test_main_prints_the_list_as_json(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pr.main(["--namespace", NS, "--witness-image", W, "--fetcher-image", F, "--mcp-image", M, "--cluster-cidrs", CIDRS])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["kind"], "List")

    def test_only_prints_the_objects_of_one_kind(self):
        # the restore recreates claim-pg alone (trilix's guide run, 3 Dec: the guide gave no command for it)
        import contextlib
        import io
        base = ["--namespace", NS, "--witness-image", W, "--fetcher-image", F, "--mcp-image", M, "--cluster-cidrs", CIDRS]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pr.main(base + ["--only", "StatefulSet"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["kind"], "List")
        self.assertEqual([(o["kind"], o["metadata"]["name"]) for o in out["items"]], [("StatefulSet", "claim-pg")])
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                pr.main(base + ["--only", "Ingress"])  # a kind the list does not hold is an error, never an empty list


class JudgeCheckModel(unittest.TestCase):
    """Since judge.supports 1.15.0 a quote-less judged-contradicted needs the check model's reader: without
    WITNESS_JUDGE_CHECK_MODEL the witness answers CANNOT_WITNESS (contradicted-check-not-configured) for every
    decision-model contradiction (from 1.17.0 only with WITNESS_JUDGE_CONTRADICTED_CHECK=on; off by default). The render
    sets it in the claim-witness API container, next to the other WITNESS_JUDGE_*: it is still the exception check's model."""

    def dev_manifest_model(self):
        import re
        text = (ROOT / "k8s" / "claim-dev.yaml").read_text()
        m = re.search(r'\{name: WITNESS_JUDGE_CHECK_MODEL, value: "([^"]+)"\}', text)
        self.assertTrue(m)
        return m.group(1)

    def api_env(self, **kw):
        o = objs(render(**kw))
        return env({c["name"]: c for c in containers(o[("Deployment", "claim-witness")])}["api"])

    def test_the_default_is_the_model_the_hosted_witness_uses(self):
        self.assertEqual(self.api_env().get("WITNESS_JUDGE_CHECK_MODEL"), self.dev_manifest_model())

    def test_an_explicit_model_is_set_next_to_the_other_judge_settings(self):
        e = self.api_env(judge_check_model="acme/some-model")
        self.assertEqual(e.get("WITNESS_JUDGE_CHECK_MODEL"), "acme/some-model")
        names = list(e)
        self.assertEqual(names.index("WITNESS_JUDGE_CHECK_MODEL"), names.index("WITNESS_JUDGE_MODELS_FILE") + 1)

    def test_the_signer_does_not_get_it(self):
        o = objs(render())
        signer = env({c["name"]: c for c in containers(o[("Deployment", "claim-witness")])}["signer"])
        self.assertNotIn("WITNESS_JUDGE_CHECK_MODEL", signer)

    def test_a_value_judge_py_refuses_is_refused_by_the_render(self):
        for bad in ("", "   ", "openrouter/auto", "acme/model:free", "acme/model:nitro", "no-slash", "a b/c"):
            with self.assertRaises(SystemExit, msg=bad):
                render(judge_check_model=bad)

    def test_the_render_uses_judge_pys_own_rule(self):
        from claim_witness import judge
        for mid in ("google/gemma-4-31b-it", "openrouter/auto", "acme/model:free", "acme/x:nitro"):
            try:
                judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": mid})
                ok = True
            except SystemExit:
                ok = False
            if ok:
                self.assertEqual(self.api_env(judge_check_model=mid)["WITNESS_JUDGE_CHECK_MODEL"], mid)
            else:
                with self.assertRaises(SystemExit, msg=mid):
                    render(judge_check_model=mid)

    def test_main_takes_the_option_and_refuses_a_bad_one(self):
        import contextlib
        import io
        base = ["--namespace", NS, "--witness-image", W, "--fetcher-image", F, "--mcp-image", M, "--cluster-cidrs", CIDRS]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pr.main(base + ["--judge-check-model", "acme/some-model"])
        self.assertEqual(rc, 0)
        self.assertIn("acme/some-model", buf.getvalue())
        with self.assertRaises(SystemExit) as cm:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                pr.main(base + ["--judge-check-model", "openrouter/auto"])
        self.assertNotEqual(cm.exception.code, 0)

    def tmp_manifest(self, text):
        import tempfile
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        p = pathlib.Path(d.name) / "claim-dev.yaml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_the_default_is_read_from_the_manifest_not_typed_in(self):
        # trilix's mutant M3 (a typed-in constant) passed the comparison with today's manifest; another id must come back
        p = self.tmp_manifest('env:\n  - {name: WITNESS_JUDGE_CHECK_MODEL, value: "acme/other-model"}\n')
        self.assertEqual(pr.default_check_model(p), "acme/other-model")

    def test_an_unreadable_manifest_stops_and_names_the_option(self):
        # mutant M4: the unreadable branch fell back to a model instead of stopping
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit) as cm:
                pr.default_check_model(pathlib.Path(d) / "no-such.yaml")
        self.assertIn("--judge-check-model", str(cm.exception))

    def test_a_manifest_without_the_entry_stops_and_names_the_option(self):
        p = self.tmp_manifest('env:\n  - {name: WITNESS_JUDGE_MODELS_FILE, value: "/x"}\n')
        with self.assertRaises(SystemExit) as cm:
            pr.default_check_model(p)
        self.assertIn("--judge-check-model", str(cm.exception))

    def test_the_render_follows_the_manifest_it_reads(self):
        p = self.tmp_manifest('  - {name: WITNESS_JUDGE_CHECK_MODEL, value: "acme/other-model"}\n'
                              '  - {name: WITNESS_JUDGE_AGREE_MODEL, value: "acme/agree-model"}\n')  # D135: both read
        with mock.patch.object(pr, "DEV_MANIFEST", p):
            self.assertEqual(self.api_env().get("WITNESS_JUDGE_CHECK_MODEL"), "acme/other-model")

    def test_a_check_model_without_the_key_and_models_files_still_starts_judge_not_configured(self):
        # the Secret and ConfigMap are optional: with the model set but no files, from_env is None, which the service
        # answers as 503 judge-not-configured for judge.supports; every other method works
        from claim_witness import judge
        e = self.api_env()
        self.assertIn("WITNESS_JUDGE_CHECK_MODEL", e)
        lines = []
        self.assertIsNone(judge.from_env(e, log=lines.append))
        self.assertEqual(len(lines), 1)
        self.assertIn("not configured", lines[0])


class JudgeAgreeModel(unittest.TestCase):
    """judge.supports 1.16.0 (D135): a passage the check model keeps narrows a claim only when the agree model
    (WITNESS_JUDGE_AGREE_MODEL) keeps it too; without one, exceptions never narrow. The render sets it in the claim-witness
    API container next to WITNESS_JUDGE_CHECK_MODEL, as #67 set the check model (default read from k8s/claim-dev.yaml)."""

    def dev_manifest_model(self):
        import re
        text = (ROOT / "k8s" / "claim-dev.yaml").read_text()
        m = re.search(r'\{name: WITNESS_JUDGE_AGREE_MODEL, value: "([^"]+)"\}', text)
        self.assertTrue(m)
        return m.group(1)

    def api_env(self, **kw):
        o = objs(render(**kw))
        return env({c["name"]: c for c in containers(o[("Deployment", "claim-witness")])}["api"])

    def test_the_dev_manifest_names_gpt_5_6_terra(self):
        self.assertEqual(self.dev_manifest_model(), "openai/gpt-5.6-terra")

    def test_the_default_is_the_model_the_hosted_witness_uses(self):
        self.assertEqual(self.api_env().get("WITNESS_JUDGE_AGREE_MODEL"), self.dev_manifest_model())

    def test_an_explicit_model_is_set_right_after_the_check_model(self):
        e = self.api_env(judge_agree_model="acme/other-model")
        self.assertEqual(e.get("WITNESS_JUDGE_AGREE_MODEL"), "acme/other-model")
        names = list(e)
        self.assertEqual(names.index("WITNESS_JUDGE_AGREE_MODEL"), names.index("WITNESS_JUDGE_CHECK_MODEL") + 1)

    def test_the_signer_does_not_get_it(self):
        o = objs(render())
        signer = env({c["name"]: c for c in containers(o[("Deployment", "claim-witness")])}["signer"])
        self.assertNotIn("WITNESS_JUDGE_AGREE_MODEL", signer)

    def test_a_value_judge_py_refuses_is_refused_by_the_render(self):
        for bad in ("", "   ", "openrouter/auto", "acme/model:free", "no-slash", "a b/c"):
            with self.assertRaises(SystemExit, msg=bad):
                render(judge_agree_model=bad)

    def test_the_same_model_as_the_check_model_is_refused(self):
        with self.assertRaises(SystemExit) as cm:
            render(judge_check_model="acme/one-model", judge_agree_model="acme/one-model")
        self.assertIn("--judge-agree-model", str(cm.exception))

    def test_main_takes_the_option_and_refuses_a_bad_one(self):
        import contextlib
        import io
        base = ["--namespace", NS, "--witness-image", W, "--fetcher-image", F, "--mcp-image", M, "--cluster-cidrs", CIDRS]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pr.main(base + ["--judge-agree-model", "acme/other-model"])
        self.assertEqual(rc, 0)
        self.assertIn("acme/other-model", buf.getvalue())
        with self.assertRaises(SystemExit) as cm:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                pr.main(base + ["--judge-agree-model", "openrouter/auto"])
        self.assertNotEqual(cm.exception.code, 0)

    def tmp_manifest(self, text):
        import tempfile
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        p = pathlib.Path(d.name) / "claim-dev.yaml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_the_default_is_read_from_the_manifest_not_typed_in(self):
        p = self.tmp_manifest('env:\n  - {name: WITNESS_JUDGE_AGREE_MODEL, value: "acme/another-model"}\n')
        self.assertEqual(pr.default_agree_model(p), "acme/another-model")

    def test_a_manifest_without_the_entry_stops_and_names_the_option(self):
        p = self.tmp_manifest('env:\n  - {name: WITNESS_JUDGE_CHECK_MODEL, value: "acme/x"}\n')
        with self.assertRaises(SystemExit) as cm:
            pr.default_agree_model(p)
        self.assertIn("--judge-agree-model", str(cm.exception))

    def test_the_render_follows_the_manifest_it_reads(self):
        p = self.tmp_manifest('  - {name: WITNESS_JUDGE_CHECK_MODEL, value: "acme/check-model"}\n'
                              '  - {name: WITNESS_JUDGE_AGREE_MODEL, value: "acme/agree-model"}\n')
        with mock.patch.object(pr, "DEV_MANIFEST", p):
            e = self.api_env()
        self.assertEqual((e["WITNESS_JUDGE_CHECK_MODEL"], e["WITNESS_JUDGE_AGREE_MODEL"]),
                         ("acme/check-model", "acme/agree-model"))


if __name__ == "__main__":
    unittest.main()
