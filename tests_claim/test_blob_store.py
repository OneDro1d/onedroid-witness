"""P3 (pin spec D107 draft 2, "storage first"; design: onedroid-claims-verification-notepad
designs/2026-12-02-p3-blob-storage.md): a kept observation's files move from the database to a blob store when the
observation is kept; unkept files stay in the database and still go after 24 h.

- B1 keep moves every file of every kept observation to the blob store (key obs/<id>/<name>); the row keeps sha256 and size,
  its data is gone; every file and the bundle read back byte-identical, hashes equal to the signed ones.
- B2 a private observation's blobs are the sealed boxes: no plaintext canary in any blob; the owner still reads the file.
- B3 a failed blob put does not fail the keep; the files stay in the database; the sweep moves them later.
- B4 altered or missing blob bytes: the file read and the bundle answer 503 evidence-store-unavailable naming the file,
  never a bundle with the file left out.
- B5 deleting a private record removes its observation's blobs; the orphan sweep removes a blob with no row, keeps the rest.
- B6 no blob store configured: today's behaviour (files stay in the database, the sweep says not-configured).
- B7 an unkept observation never reaches the blob store and the 24 h purge still deletes it.
- B8 AzureBlobStore against a local fake: bearer token from the workload-identity exchange (refreshed after expiry),
  x-ms-version, PUT BlockBlob, 404 -> None, DELETE, paged LIST; no shared key in the module.
- T3a (spec T3, storage half): a year later a kept file comes back from the blob store and its hash matches the signed one.
"""
import hashlib
import http.server
import io
import json
import pathlib
import tarfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

try:
    from claim_witness import blobs
except ImportError:  # RED: the module does not exist yet, so each test fails on its own
    blobs = None
from claim_witness import service
from tests_claim import helpers as h
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, obj_item, request

A, B = "dev-key-a-0123456789abcdef", "dev-key-b-0123456789abcdef"
U1 = "https://blob.example/one"
CANARY = "Privateblobcanary4R"
HTML = b"<html><body><h1>Blob</h1><p>The text the page shows.</p></body></html>"
PRIVATE_HTML = f"<html><body><p>Notes: {CANARY} lives here.</p></body></html>".encode()


class Base:
    with_blobs = True

    def make_storage(self):
        return None

    def setUp(self):
        self.assertIsNotNone(blobs, "claim_witness.blobs does not exist")
        clock = h.Clock()
        self.blob = blobs.MemoryBlobStore(clock=clock) if self.with_blobs else None
        extra = {"blobs": self.blob} if self.with_blobs else {}
        self.s, self.ff, _ = stack(clock=clock, storage=self.make_storage(), **extra)
        self.ff.set(U1, page(HTML))
        self.n = 0

    def tearDown(self):
        self.s.close()
        self.ff.close()

    def observe(self, url=U1, visibility="public", key=A):
        code, out, _ = self.s.call("POST", "/v1/observe", {"url": url, "capture": "page", "visibility": visibility}, key=key)
        self.assertEqual(code, 200, out)
        return out

    def check(self, oid, visibility="public", key=A):
        self.n += 1
        ev = [obj_item("submitted", HTML + b"<!-- %d -->" % self.n, "text/html", "copy.html"),
              {"slot": "page", "kind": "observation", "id": oid}]
        code, out, _ = self.s.witness_call(request(claim("match.text", {}, True, None), ev, visibility), key=key)
        self.assertEqual(code, 200, out)
        return out

    def keep(self, out, key=A):
        body = {"envelope": out["envelope"]}
        if "disclosure" in out:
            body["disclosure"] = out["disclosure"]
        code, k, _ = self.s.call("POST", f"/v1/records/{out['record_id']}/keep", body, key=key)
        self.assertEqual(code, 200, k)
        return k

    def signed_files(self, obs_out):
        body = (obs_out.get("disclosure") or {}).get("body") or h.payload_of(obs_out["envelope"])["predicate"]
        return {f["name"]: f["sha256"] for f in body["files"]}

    def get_bytes(self, path, key=A):
        hd = {"Authorization": f"Bearer {key}"} if key else {}
        try:
            with urllib.request.urlopen(urllib.request.Request(self.s.url(path), headers=hd), timeout=30) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            with e:  # close the error's body here (Python 3.14 warns when the collector has to)
                return e.code, e.read()

    def file(self, oid, name, key=A):
        return self.get_bytes(f"/v1/observations/{oid}/files/{name}", key)

    def bundle(self, rid, key=A):
        code, data = self.get_bytes(f"/v1/records/{rid}/bundle", key)
        return code, data, None

    def keys_of(self, oid):
        return sorted(k for k in self.blob.keys() if k.startswith(f"obs/{oid}/"))


class Moves(Base, unittest.TestCase):
    def test_b1_keep_moves_files_and_reads_back_identical(self):
        obs = self.observe()
        oid = obs["observation_id"]
        want = self.signed_files(obs)
        before = {n: self.file(oid, n)[1] for n in want}
        self.assertEqual(self.keys_of(oid), [])
        rec = self.check(oid)
        self.keep(rec)
        self.assertEqual(self.keys_of(oid), sorted(f"obs/{oid}/{n}" for n in want))
        rows = self.s.storage.observation_file_rows(oid)
        self.assertEqual(set(rows), set(want))
        for n, r in rows.items():
            self.assertTrue(r["in_blob"], n)
            self.assertIsNone(r["data"], n)
            self.assertEqual(r["size"], len(before[n]))
            self.assertEqual(r["sha256"], hashlib.sha256(before[n]).hexdigest())
        for n, sha in want.items():
            code, data = self.file(oid, n)
            self.assertEqual(code, 200, n)
            self.assertEqual(data, before[n], n)
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha, n)
        code, tar, _ = self.bundle(rec["record_id"])
        self.assertEqual(code, 200)
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            got = {pathlib.PurePosixPath(m.name).name: t.extractfile(m).read() for m in t.getmembers()
                   if m.name.startswith(f"observations/{oid}/files/")}
        self.assertEqual(got, before)

    def test_b2_private_blobs_are_sealed_and_the_owner_still_reads(self):
        self.ff.set(U1, page(PRIVATE_HTML))
        obs = self.observe(visibility="private")
        oid = obs["observation_id"]
        rec = self.check(oid, visibility="private")
        self.keep(rec)
        keys = self.keys_of(oid)
        self.assertTrue(keys)
        for k in keys:
            self.assertNotIn(CANARY.encode(), self.blob.get(k), k)
        code, text = self.file(oid, "text.canonical.txt")
        self.assertEqual(code, 200)
        self.assertIn(CANARY.encode(), text)
        self.assertEqual(self.file(oid, "text.canonical.txt", key=B)[0], 404)

    def test_b3_failed_put_keeps_the_record_and_the_sweep_moves_later(self):
        obs = self.observe()
        oid = obs["observation_id"]
        self.blob.fail_puts = True
        self.keep(self.check(oid))
        self.assertEqual(self.keys_of(oid), [])
        rows = self.s.storage.observation_file_rows(oid)
        self.assertTrue(all(not r["in_blob"] and r["data"] is not None for r in rows.values()))
        self.assertEqual(self.file(oid, "text.canonical.txt")[0], 200)
        self.blob.fail_puts = False
        out = self.s.witness.blob_sweep()
        self.assertEqual(out["moved"], 1, out)
        self.assertEqual(len(self.keys_of(oid)), len(rows))
        self.assertTrue(all(r["in_blob"] for r in self.s.storage.observation_file_rows(oid).values()))

    def test_t3a_a_year_later_the_kept_file_matches_the_signed_hash(self):
        obs = self.observe()
        oid = obs["observation_id"]
        self.keep(self.check(oid))
        self.s.clock.advance(365 * service.DAY)
        self.s.witness.purge()
        for n, sha in self.signed_files(obs).items():
            code, data = self.file(oid, n)
            self.assertEqual(code, 200, n)
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha, n)


class Broken(Base, unittest.TestCase):
    def test_b4_altered_blob_is_503_naming_the_file(self):
        obs = self.observe()
        oid = obs["observation_id"]
        rec = self.check(oid)
        self.keep(rec)
        key = f"obs/{oid}/text.canonical.txt"
        self.blob.put(key, b"not the signed bytes")
        code, data = self.file(oid, "text.canonical.txt")
        self.assertEqual(code, 503)
        err = json.loads(data)
        self.assertEqual(err.get("error"), "evidence-store-unavailable", err)  # the witness's {error, detail} shape
        self.assertIn("text.canonical.txt", json.dumps(err))
        code, out, _ = self.bundle(rec["record_id"])
        self.assertEqual(code, 503)

    def test_b4_missing_blob_is_503(self):
        obs = self.observe()
        oid = obs["observation_id"]
        self.keep(self.check(oid))
        self.blob.delete(f"obs/{oid}/rendered.html")
        self.assertEqual(self.file(oid, "rendered.html")[0], 503)
        self.assertEqual(self.file(oid, "text.canonical.txt")[0], 200)

    def test_b5_private_delete_removes_blobs_and_the_orphan_sweep(self):
        self.ff.set(U1, page(PRIVATE_HTML))
        obs = self.observe(visibility="private")
        oid = obs["observation_id"]
        rec = self.check(oid, visibility="private")
        self.keep(rec)
        self.ff.set("https://blob.example/two", page(HTML + b"2"))
        pub = self.observe(url="https://blob.example/two")
        self.keep(self.check(pub["observation_id"]))
        self.assertTrue(self.keys_of(oid))
        code, out, _ = self.s.call("DELETE", f"/v1/records/{rec['record_id']}", key=A)
        self.assertEqual(code, 200, out)
        self.assertEqual(self.keys_of(oid), [])
        self.assertIsNone(self.s.storage.get_observation(oid))
        # trilix's change C: soft delete keeps the ciphertext recoverable for 7 days, and the answer says so
        self.assertTrue(any("7-day recovery window" in line and "1 private observation" in line for line in out["kept"]),
                        out["kept"])
        for word in ("gone", "erased", "permanently removed"):
            self.assertNotIn(word, json.dumps(out))
        orphan = "obs/" + "ab" * 32 + "/text.canonical.txt"
        self.blob.put(orphan, b"left behind")
        kept_keys = self.keys_of(pub["observation_id"])
        # trilix's change B: a blob younger than 24 h is never an orphan (a move may not have committed yet)
        out = self.s.witness.blob_sweep()
        self.assertEqual(out["orphans_deleted"], 0, out)
        self.assertIsNotNone(self.blob.get(orphan))
        self.s.clock.advance(service.DAY + 1)
        out = self.s.witness.blob_sweep()
        self.assertEqual(out["orphans_deleted"], 1, out)
        self.assertIsNone(self.blob.get(orphan))
        self.assertEqual(self.keys_of(pub["observation_id"]), kept_keys)

    def test_b5_the_orphan_sweep_stops_when_it_would_delete_too_much(self):
        self.keep(self.check(self.observe()["observation_id"]))
        for i in range(30):
            self.blob.put(f"obs/{i:064x}/text.canonical.txt", b"stray")
        before = self.blob.keys()
        self.s.clock.advance(service.DAY + 1)
        out = self.s.witness.blob_sweep()
        self.assertEqual(out["orphans_deleted"], 0, out)
        self.assertEqual(out["orphan_sweep"], "stopped", out)
        self.assertEqual(out["orphans_found"], 30, out)
        self.assertEqual(self.blob.keys(), before)

    def test_b10_a_delete_with_the_store_down_deletes_nothing_and_is_503(self):
        # trilix holdout finding 1+2 on 74a8125: shares went 1 -> 0 while the answer said "not committed" (500)
        self.ff.set(U1, page(PRIVATE_HTML))
        oid = self.observe(visibility="private")["observation_id"]
        rec = self.check(oid, visibility="private")
        rid = rec["record_id"]
        self.keep(rec)
        code, sh, _ = self.s.call("POST", f"/v1/records/{rid}/shares", {}, key=A)
        self.assertEqual(code, 200, sh)
        st = self.s.storage
        self.assertEqual(len(st.shares_of(rid)), 1)
        keys = self.keys_of(oid)
        self.assertTrue(keys)
        receipts = len(st.action_receipts("record", rid))

        def down(*_a, **_k):
            raise blobs.BlobError("store down (test)")
        self.blob.list, self.blob.delete = down, down
        code, out, _ = self.s.call("DELETE", f"/v1/records/{rid}", key=A)
        self.assertEqual(code, 503, out)
        self.assertEqual(out.get("error"), "evidence-store-unavailable", out)
        self.assertIn("not deleted", json.dumps(out))
        self.assertEqual(len(st.shares_of(rid)), 1, "a share was deleted by a delete that answered 503")
        self.assertIsNone(st.get_kept(rid)["deleted_at"])
        self.assertIsNotNone(st.get_observation(oid))
        self.assertEqual(sorted(k for k in self.blob.data if k.startswith(f"obs/{oid}/")), keys)  # list() is down here
        self.assertEqual(len(st.action_receipts("record", rid)), receipts, "a 503 that did nothing leaves no receipt")
        del self.blob.list, self.blob.delete  # the store is back: the same delete now goes through
        code, out, _ = self.s.call("DELETE", f"/v1/records/{rid}", key=A)
        self.assertEqual(code, 200, out)
        self.assertEqual(st.shares_of(rid), [])
        self.assertEqual(self.keys_of(oid), [])
        self.assertIsNone(st.get_observation(oid))


class NoBlobStore(Base, unittest.TestCase):
    with_blobs = False

    def test_b6_without_a_blob_store_files_stay_in_the_database(self):
        obs = self.observe()
        oid = obs["observation_id"]
        self.keep(self.check(oid))
        rows = self.s.storage.observation_file_rows(oid)
        self.assertTrue(rows)
        self.assertTrue(all(not r["in_blob"] and r["data"] is not None for r in rows.values()))
        self.assertEqual(self.file(oid, "text.canonical.txt")[0], 200)
        self.assertEqual(self.s.witness.blob_sweep(), {"state": "not-configured", "moved": 0, "orphans_deleted": 0})
        blobs.require_store(self.s.storage, None)  # nothing has moved: starting without a store is fine

    def test_b9_once_a_file_moved_starting_without_a_store_is_refused(self):
        # trilix's change A: with in_blob rows and no WITNESS_BLOB_URL every kept bundle would turn into 503
        obs = self.observe()
        oid = obs["observation_id"]
        self.keep(self.check(oid))
        store = blobs.MemoryBlobStore()
        self.s.storage.blobs = store
        self.assertTrue(self.s.storage.move_observation_files_to_blobs(oid))
        n = len(self.s.storage.observation_file_rows(oid))
        self.assertEqual(self.s.storage.count_blob_files(), n)
        with self.assertRaises(SystemExit) as cm:
            blobs.require_store(self.s.storage, None)
        self.assertIn(f"{n} kept observation file(s)", str(cm.exception))
        self.assertIn("WITNESS_BLOB_URL", str(cm.exception))
        blobs.require_store(self.s.storage, store)  # with a store it starts


class Unkept(Base, unittest.TestCase):
    def test_b7_unkept_never_reaches_the_blob_store_and_goes_after_24h(self):
        obs = self.observe()
        oid = obs["observation_id"]
        self.check(oid)
        self.assertEqual(self.blob.keys(), [])
        self.assertEqual(self.s.witness.blob_sweep()["moved"], 0)
        self.assertEqual(self.blob.keys(), [])
        self.s.clock.advance(service.DAY + 1)
        self.s.witness.purge()
        self.assertIsNone(self.s.storage.get_observation(oid))
        self.assertEqual(self.s.storage.get_observation_files(oid), {})


# ------------------------------------------------------------------------------------------------- B8: the Azure client

class FakeAzure(http.server.BaseHTTPRequestHandler):
    """A container and a token endpoint in one server. Records every request (method, path, headers)."""

    def log_message(self, *a):
        pass

    def _rec(self, body=b""):
        self.server.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self._rec(body)
        self.server.tokens += 1
        out = json.dumps({"access_token": f"tok{self.server.tokens}", "expires_in": 3600, "token_type": "Bearer"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self._rec(body)
        self.server.blobs[urllib.parse.urlsplit(self.path).path] = body
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._rec()
        parts = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parts.query)
        if q.get("comp") == ["list"]:
            prefix = parts.path.rstrip("/") + "/" + q.get("prefix", [""])[0]
            names = sorted(p[len(parts.path.rstrip("/")) + 1:] for p in self.server.blobs if p.startswith(prefix))
            start = int(q.get("marker", ["0"])[0] or 0)
            page_, nxt = names[start:start + 2], (str(start + 2) if start + 2 < len(names) else "")
            xml = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults><Blobs>"
                   + "".join(f"<Blob><Name>{n}</Name></Blob>" for n in page_)
                   + f"</Blobs><NextMarker>{nxt}</NextMarker></EnumerationResults>").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(xml)))
            self.end_headers()
            self.wfile.write(xml)
            return
        data = self.server.blobs.get(parts.path)
        if data is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):
        self._rec()
        existed = self.server.blobs.pop(urllib.parse.urlsplit(self.path).path, None) is not None
        self.send_response(202 if existed else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class AzureClient(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(blobs, "claim_witness.blobs does not exist")
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeAzure)
        self.srv.seen, self.srv.blobs, self.srv.tokens = [], {}, 0
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.tmp = pathlib.Path(self.id().replace(".", "_"))
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="cw-az-")
        tok = pathlib.Path(self.dir) / "token"
        tok.write_text("federated-jwt")
        self.clock = h.Clock()
        self.token = blobs.WorkloadIdentityToken(tenant_id="tenant-1", client_id="client-1", token_file=str(tok),
                                                 authority=base, clock=self.clock)
        self.az = blobs.AzureBlobStore(f"{base}/observation-files", token=self.token)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_b8_put_get_delete_list_with_a_bearer_token(self):
        self.az.put("obs/aa/one.txt", b"one")
        self.az.put("obs/aa/two.txt", b"two")
        self.az.put("obs/bb/three.txt", b"three")
        self.assertEqual(self.az.get("obs/aa/one.txt"), b"one")
        self.assertIsNone(self.az.get("obs/aa/none.txt"))
        self.assertEqual(sorted(self.az.list("obs/")), ["obs/aa/one.txt", "obs/aa/two.txt", "obs/bb/three.txt"])
        self.az.delete("obs/aa/one.txt")
        self.az.delete("obs/aa/one.txt")  # a second delete of a gone blob is not an error
        self.assertIsNone(self.az.get("obs/aa/one.txt"))
        tok = [r for r in self.srv.seen if r["method"] == "POST"]
        self.assertEqual(len(tok), 1)
        self.assertEqual(tok[0]["path"], "/tenant-1/oauth2/v2.0/token")
        form = urllib.parse.parse_qs(tok[0]["body"].decode())
        self.assertEqual(form["client_assertion"], ["federated-jwt"])
        self.assertEqual(form["client_assertion_type"], ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"])
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["client_id"], ["client-1"])
        self.assertEqual(form["scope"], ["https://storage.azure.com/.default"])
        puts = [r for r in self.srv.seen if r["method"] == "PUT"]
        self.assertEqual(puts[0]["path"], "/observation-files/obs/aa/one.txt")
        for r in self.srv.seen:
            if r["method"] == "POST":
                continue
            hd = {k.lower(): v for k, v in r["headers"].items()}
            self.assertEqual(hd["authorization"], "Bearer tok1")
            self.assertIn("x-ms-version", hd)
        self.assertEqual({k.lower(): v for k, v in puts[0]["headers"].items()}["x-ms-blob-type"], "BlockBlob")

    def test_b8_token_refreshed_after_expiry(self):
        self.az.put("a", b"1")
        self.clock.advance(3600)
        self.az.get("a")
        self.assertEqual(self.srv.tokens, 2)

    def test_b8_no_shared_key_in_the_module(self):
        src = pathlib.Path(blobs.__file__).read_text()
        self.assertNotIn("SharedKey", src)
        self.assertNotIn("AccountKey", src)


class BlobUrlScheme(unittest.TestCase):
    """trilix holdout finding 3 on 74a8125: an http:// WITNESS_BLOB_URL built an AzureBlobStore that sends the Entra
    bearer token in clear. Only https:// and file:// start; anything else is refused at start naming the variable."""
    ENV = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_FEDERATED_TOKEN_FILE": "/nonexistent/token"}

    def test_b11_http_and_other_schemes_are_refused_at_start(self):
        for url in ("http://acct.blob.core.windows.net/c", "HTTP://acct.blob.core.windows.net/c", "ftp://x/c",
                    "acct.blob.core.windows.net/c"):
            with self.assertRaises(SystemExit) as cm:
                blobs.from_env(dict(self.ENV, WITNESS_BLOB_URL=url))
            self.assertIn("WITNESS_BLOB_URL", str(cm.exception), url)

    def test_b11_https_and_file_still_start(self):
        self.assertIsInstance(blobs.from_env(dict(self.ENV, WITNESS_BLOB_URL="https://acct.blob.core.windows.net/c")),
                              blobs.AzureBlobStore)
        self.assertIsInstance(blobs.from_env({"WITNESS_BLOB_URL": "file:///tmp/witness-blobs-test"}), blobs.DirBlobStore)


if __name__ == "__main__":
    unittest.main()
