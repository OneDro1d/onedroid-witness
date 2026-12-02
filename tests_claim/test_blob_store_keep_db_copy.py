"""The S3 store ADDENDUM (trilix 7193884f, brief BRIEF-blobs-s3-homelab-ADDENDUM.md in onedroid-claims-verification-notepad):
the homelab store is one 20 GiB disk on one node with no replica and no backup, while Postgres has the pg-backup CronJob.

- K1 WITNESS_BLOB_KEEP_DB_COPY=1: the P3 move copies a kept observation's files to the store and KEEPS the database copy
  (in_blob true, sha256 and size recorded, data still there); the sweep does not move them again.
- K2 reads try the store first; K3 when the store fails (altered, missing, down) the database copy answers, checked against
  the recorded sha256; K4 both copies bad is still 503 evidence-store-unavailable.
- K5 a private delete in keep mode removes the blobs and the rows.
- K6 the start-up guard is right in both modes: it refuses only when a file lives ONLY in the store (no database copy) and
  no store is configured; files with a database copy read from the database without a store.
- K7 the setting (1/0, anything else stops the start) reaches the storage; the start line names the store and the mode.
- K8 `blobs drop-db-copies`: only when the store is Azure (refused otherwise), checks count and sha256 of every database copy
  against the store before dropping anything (one mismatch or missing blob = nothing dropped), idempotent, counts only.
- K9 k8s/claim-dev.yaml: endpoint, bucket and region of loom-armarium's store, KEEP-DB-COPY on, Secret witness-blobs-s3
  (optional, defaultMode 0440), fsGroup, CA from ConfigMap armarium-ca key ca.crt, no NetworkPolicy relied on; the README
  decision says so.
"""
import contextlib
import hashlib
import http.server
import io
import pathlib
import re
import tempfile
import threading
import unittest

from claim_witness import blobs
from claim_witness import storage as storage_mod
from tests_claim import helpers as h
from tests_claim import test_blob_store as b
from tests_claim.fakefetch import page, stack
from tests_claim.test_blob_store import FakeAzure

ROW = {"account": "acct_a", "visibility": "public", "lookup_tag": "t", "fetched_at": 1000, "created_at": 1000,
       "envelope": {"payload": "e30"}, "signer": "w:k", "kept": True}
O1, O2, O3 = "1" * 64, "2" * 64, "3" * 64
F1 = {"a.txt": b"aaaa", "b.txt": b"bb"}
F2 = {"c.txt": b"cccccc"}
F3 = {"d.txt": b"never moved"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------- K1-K5: the keep mode through the API

class KeepBase(b.Base):
    def setUp(self):
        clock = h.Clock()
        self.blob = blobs.MemoryBlobStore(clock=clock)
        self.s, self.ff, _ = stack(clock=clock, storage=self.make_storage(), blobs=self.blob, blob_keep_db_copy=True)
        self.ff.set(b.U1, page(b.HTML))
        self.n = 0

    def kept_observation(self, visibility="public"):
        obs = self.observe(visibility=visibility)
        oid = obs["observation_id"]
        before = {n: self.file(oid, n)[1] for n in self.signed_files(obs)}
        rec = self.check(oid, visibility=visibility)
        self.keep(rec)
        return obs, oid, before, rec


class KeepMoves(KeepBase, unittest.TestCase):
    def test_k1_keep_copies_to_the_store_and_keeps_the_database_copy(self):
        self.assertTrue(self.s.storage.keep_db_copy)
        obs, oid, before, _ = self.kept_observation()
        self.assertEqual(self.keys_of(oid), sorted(f"obs/{oid}/{n}" for n in before))
        rows = self.s.storage.observation_file_rows(oid)
        self.assertEqual(set(rows), set(before))
        for n, r in rows.items():
            self.assertTrue(r["in_blob"], n)
            self.assertEqual(r["data"], before[n], n)  # the database copy stays
            self.assertEqual(r["sha256"], sha(before[n]), n)
            self.assertEqual(r["size"], len(before[n]), n)
            self.assertEqual(self.blob.get(f"obs/{oid}/{n}"), before[n], n)
        self.assertEqual(self.s.storage.count_blob_files(), len(rows))
        self.assertEqual(self.s.storage.count_blob_only_files(), 0)
        self.assertEqual(self.s.storage.kept_observations_with_data(10), [])
        self.assertEqual(self.s.witness.blob_sweep()["moved"], 0)  # never moved twice

    def test_k2_reads_try_the_store_first(self):
        _, oid, before, rec = self.kept_observation()
        asked, real_get = [], self.blob.get

        def counting_get(key):
            asked.append(key)
            return real_get(key)
        self.blob.get = counting_get
        code, data = self.file(oid, "text.canonical.txt")
        self.assertEqual((code, data), (200, before["text.canonical.txt"]))
        self.assertIn(f"obs/{oid}/text.canonical.txt", asked)
        self.assertEqual(self.bundle(rec["record_id"])[0], 200)

    def test_k3_the_database_copy_answers_when_the_store_fails(self):
        _, oid, before, rec = self.kept_observation()
        self.blob.put(f"obs/{oid}/text.canonical.txt", b"not the signed bytes")
        self.blob.delete(f"obs/{oid}/rendered.html")
        self.assertEqual(self.file(oid, "text.canonical.txt"), (200, before["text.canonical.txt"]))
        self.assertEqual(self.file(oid, "rendered.html"), (200, before["rendered.html"]))

        def down(*_a, **_k):
            raise blobs.BlobError("store down (test)")
        self.blob.get = down
        for n, data in before.items():
            self.assertEqual(self.file(oid, n), (200, data), n)
        self.assertEqual(self.bundle(rec["record_id"])[0], 200)

    def test_k5_a_private_delete_removes_blobs_and_rows(self):
        self.ff.set(b.U1, page(b.PRIVATE_HTML))
        _, oid, _, rec = self.kept_observation(visibility="private")
        self.assertTrue(self.keys_of(oid))
        code, out, _ = self.s.call("DELETE", f"/v1/records/{rec['record_id']}", key=b.A)
        self.assertEqual(code, 200, out)
        self.assertEqual(self.keys_of(oid), [])
        self.assertIsNone(self.s.storage.get_observation(oid))
        self.assertEqual(self.s.storage.observation_file_rows(oid), {})


class KeepMemoryOnly(KeepBase, unittest.TestCase):
    def test_k4_both_copies_bad_is_still_503(self):
        _, oid, _, _ = self.kept_observation()
        self.blob.put(f"obs/{oid}/text.canonical.txt", b"not the signed bytes")
        self.s.storage.obs_files[oid]["text.canonical.txt"]["data"] = b"not the signed bytes either"
        code, data = self.file(oid, "text.canonical.txt")
        self.assertEqual(code, 503, data)
        self.assertIn(b"evidence-store-unavailable", data)


# --------------------------------------------------------------------------------- K6: the start-up guard, both modes

class StorageBase:
    def make_storage(self):
        return None

    def fresh(self):
        st = self.make_storage() or storage_mod.MemoryStorage()
        for oid, files in ((O1, F1), (O2, F2), (O3, F3)):
            st.put_observation(dict(ROW, id=oid), dict(files))
        return st


class Guard(StorageBase, unittest.TestCase):
    def test_k6_the_guard_is_right_in_both_modes(self):
        st = self.fresh()
        store = blobs.MemoryBlobStore()
        st.blobs, st.keep_db_copy = store, True
        self.assertTrue(st.move_observation_files_to_blobs(O1))
        self.assertEqual(st.count_blob_files(), 2)
        self.assertEqual(st.count_blob_only_files(), 0)
        blobs.require_store(st, None)  # keep mode: every moved file still has its database copy, starting is safe
        st.blobs = None
        self.assertEqual(st.get_observation_files(O1), F1)  # no store: the database copy answers
        st.blobs, st.keep_db_copy = store, False  # drop mode
        self.assertTrue(st.move_observation_files_to_blobs(O2))
        self.assertIsNone(st.observation_file_rows(O2)["c.txt"]["data"])
        self.assertEqual(st.count_blob_only_files(), 1)
        with self.assertRaises(SystemExit) as cm:
            blobs.require_store(st, None)
        self.assertIn("1 kept observation file(s)", str(cm.exception))
        self.assertIn("WITNESS_BLOB_URL", str(cm.exception))
        blobs.require_store(st, store)


# ------------------------------------------------------------------------------------- K7: the setting and the start line

class Settings(unittest.TestCase):
    def test_k7_the_setting(self):
        name = "WITNESS_BLOB_KEEP_DB_COPY"
        self.assertFalse(blobs.keep_db_copy_from_env({}))
        for v in ("1", "true", "yes", "on", " 1 ", "TRUE"):
            self.assertTrue(blobs.keep_db_copy_from_env({name: v}), v)
        for v in ("0", "false", "no", "off", ""):
            self.assertFalse(blobs.keep_db_copy_from_env({name: v}), v)
        for v in ("2", "keep", "maybe"):
            with self.assertRaises(SystemExit) as cm:
                blobs.keep_db_copy_from_env({name: v})
            self.assertIn(name, str(cm.exception))

    def test_k7_the_setting_reaches_the_storage(self):
        s, ff, _ = stack(blobs=blobs.MemoryBlobStore())
        self.addCleanup(ff.close)
        self.addCleanup(s.close)
        self.assertFalse(s.storage.keep_db_copy)  # default: drop after a verified move, as before

    def test_k7_the_start_line_names_the_store_and_the_mode(self):
        store = blobs.MemoryBlobStore()
        keep, drop = blobs.mode_line(store, True), blobs.mode_line(store, False)
        self.assertIn("MemoryBlobStore", keep)
        self.assertIn("database copy kept", keep)
        self.assertIn("WITNESS_BLOB_KEEP_DB_COPY", keep)
        self.assertIn("MemoryBlobStore", drop)
        self.assertIn("database copy dropped", drop)
        self.assertIn("not configured", blobs.mode_line(None, False))
        self.assertIn("not configured", blobs.mode_line(None, True))
        src = (h.ROOT / "claim_witness" / "__main__.py").read_text()
        self.assertIn("blobs.mode_line(", src)
        self.assertIn("blob_keep_db_copy=blobs.keep_db_copy_from_env(env)", src)


# ------------------------------------------------------------------------------------------ K8: blobs drop-db-copies

class DropDbCopies(StorageBase, unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeAzure)
        self.srv.seen, self.srv.blobs, self.srv.tokens = [], {}, 0
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-drop-"))
        (self.dir / "token").write_text("federated-jwt")
        token = blobs.WorkloadIdentityToken(tenant_id="tenant-1", client_id="client-1", token_file=str(self.dir / "token"),
                                            authority=base, clock=h.Clock())
        self.az = blobs.AzureBlobStore(f"{base}/observation-files", token=token)
        self.st = self.fresh()
        self.st.blobs, self.st.keep_db_copy = self.az, True
        self.assertTrue(self.st.move_observation_files_to_blobs(O1))
        self.assertTrue(self.st.move_observation_files_to_blobs(O2))

    def copies(self):
        return {(oid, n): r["data"] for oid in (O1, O2, O3) for n, r in self.st.observation_file_rows(oid).items()}

    def test_k8_verify_then_drop_and_a_rerun_drops_nothing(self):
        out = blobs.drop_db_copies(self.st, self.az)
        self.assertEqual({k: out[k] for k in blobs.DROP_COUNTS},
                         {"db_copies": 3, "store_blobs": 3, "verified": 3, "mismatched": 0, "missing": 0, "dropped": 3})
        self.assertTrue(out["ok"])
        for oid in (O1, O2):
            for n, r in self.st.observation_file_rows(oid).items():
                self.assertTrue(r["in_blob"], n)
                self.assertIsNone(r["data"], n)
        self.assertEqual(self.st.observation_file_rows(O3)["d.txt"]["data"], b"never moved")  # never moved: untouched
        self.assertFalse(self.st.observation_file_rows(O3)["d.txt"]["in_blob"])
        self.assertEqual(self.st.count_blob_only_files(), 3)
        self.assertEqual(self.st.get_observation_files(O1), F1)  # now from Azure only
        again = blobs.drop_db_copies(self.st, self.az)
        self.assertEqual((again["db_copies"], again["dropped"], again["ok"]), (0, 0, True))

    def test_k8_a_mismatch_or_a_missing_blob_drops_nothing(self):
        before = self.copies()
        self.srv.blobs[f"/observation-files/obs/{O1}/a.txt"] = b"not the bytes"
        out = blobs.drop_db_copies(self.st, self.az)
        self.assertEqual((out["verified"], out["mismatched"], out["missing"], out["dropped"], out["ok"]), (2, 1, 0, 0, False))
        self.assertEqual(self.copies(), before)
        self.srv.blobs[f"/observation-files/obs/{O1}/a.txt"] = b"aaaa"
        del self.srv.blobs[f"/observation-files/obs/{O2}/c.txt"]
        out = blobs.drop_db_copies(self.st, self.az)
        self.assertEqual((out["verified"], out["missing"], out["dropped"], out["ok"]), (2, 1, 0, False))
        self.assertEqual(self.copies(), before)

    def test_k8_a_store_that_fails_drops_nothing(self):
        before = self.copies()

        def down(*_a, **_k):
            raise blobs.BlobError("store down (test)")
        self.az.get = down
        with self.assertRaises(blobs.BlobError):
            blobs.drop_db_copies(self.st, self.az)
        self.assertEqual(self.copies(), before)

    def test_k8_only_when_the_store_is_azure(self):
        before = self.copies()
        for store in (blobs.MemoryBlobStore(), blobs.DirBlobStore(self.dir / "d")):
            with self.assertRaises(ValueError, msg=type(store).__name__) as cm:
                blobs.drop_db_copies(self.st, store)
            self.assertIn("Azure", str(cm.exception))
        self.assertEqual(self.copies(), before)


class DropCli(unittest.TestCase):
    def run_cli(self, env):
        from claim_witness import __main__ as cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["blobs", "drop-db-copies"], env=env)
        return code, out.getvalue()

    def test_k8_the_command_refuses_other_stores_and_needs_the_database(self):
        tmp = tempfile.mkdtemp(prefix="cw-dropcli-")
        code, out = self.run_cli({"WITNESS_BLOB_URL": f"file://{tmp}/d", "WITNESS_DATABASE_URL": "postgresql://x/y"})
        self.assertEqual(code, 2, out)
        self.assertIn("Azure", out)
        code, out = self.run_cli({})
        self.assertEqual(code, 2, out)
        self.assertIn("WITNESS_BLOB_URL", out)
        az = {"WITNESS_BLOB_URL": "https://acct.blob.core.windows.net/c", "AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c",
              "AZURE_FEDERATED_TOKEN_FILE": "/nonexistent/token"}
        code, out = self.run_cli(az)
        self.assertEqual(code, 2, out)
        self.assertIn("WITNESS_DATABASE_URL", out)
        from claim_witness import __main__ as cli
        self.assertIn("drop-db-copies", cli.__doc__)


# ------------------------------------------------------------------------------------ K9: the dev manifest, the README

class Wiring(unittest.TestCase):
    def setUp(self):
        self.text = (h.ROOT / "k8s" / "claim-dev.yaml").read_text()
        dep = [d for d in self.text.split("\n---") if "kind: Deployment" in d and "name: claim-witness\n" in d][0]
        self.dep = dep
        self.api, rest = dep.split('args: ["signer", "serve"]')
        self.signer, self.volumes = rest.split("      volumes:")

    def env_value(self, name):
        m = re.search(r"- \{name: " + name + r", value: \"?([^\"}]+)\"?\}", self.api)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def volume(self, name):
        m = re.search(r"(?s)\n        - name: " + name + r"\n(.*?)(?=\n        - name:|\n        #|\Z)", self.volumes)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_k9_the_store_loom_armarium_runs(self):
        self.assertEqual(self.env_value("WITNESS_BLOB_URL"),
                         "s3+https://witness-blobs.armarium-lab.svc.cluster.local:9000/witness-dev")
        self.assertEqual(self.env_value("WITNESS_BLOB_S3_REGION"), "us-east-1")
        self.assertEqual(self.env_value("WITNESS_BLOB_KEEP_DB_COPY"), "1")
        self.assertEqual(self.env_value("WITNESS_BLOB_S3_CA_FILE"), "/etc/claim-witness/armarium-ca/ca.crt")
        self.assertIn("- {name: armarium-ca, mountPath: /etc/claim-witness/armarium-ca, readOnly: true}", self.api)
        ca = self.volume("armarium-ca")
        self.assertIn("configMap:", ca)
        self.assertIn("name: armarium-ca", ca)
        self.assertIn("{key: ca.crt, path: ca.crt}", ca)

    def test_k9_the_secret_is_optional_0440_and_the_pod_has_an_fs_group(self):
        v = self.volume("blobs-s3")
        self.assertIn("secretName: witness-blobs-s3\n", v)
        self.assertIn("optional: true", v)
        self.assertIn("defaultMode: 0440", v)
        self.assertIn("{key: access-key-id, path: access-key-id}", v)
        self.assertIn("{key: secret-access-key, path: secret-access-key}", v)
        self.assertNotIn("armarium-claim-witness-blobs", self.text)  # the first build's guessed name is gone
        pod = self.dep.split("      containers:")[0]
        self.assertRegex(pod, r"securityContext:(?:\n\s+\w+: \w+)*\n\s+fsGroup: \d+")
        self.assertNotIn("WITNESS_BLOB", self.signer)

    def test_k9_no_network_policy_is_relied_on_and_the_readme_says_so(self):
        self.assertNotIn("kind: NetworkPolicy", self.text)
        readme = (h.ROOT / "README_CLAIM.md").read_text()
        m = re.search(r"(?ms)^245\. \*\*.*?(?=^\d+\. \*\*|^#|\Z)", readme)
        self.assertIsNotNone(m, "no decision 245")
        d = m.group(0)
        self.assertIn("S3 blob store", d)
        for word in ("WITNESS_BLOB_KEEP_DB_COPY", "blobs drop-db-copies", "NetworkPolicy", "witness-blobs-s3",
                     "pg-backup"):
            self.assertIn(word, d)


if __name__ == "__main__":
    unittest.main()
