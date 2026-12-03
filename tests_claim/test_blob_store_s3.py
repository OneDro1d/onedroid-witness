"""The S3 blob store (homelab armarium-lab, until Azure Poland roles are granted; brief BRIEF-blobs-s3-homelab.md in
onedroid-claims-verification-notepad, trilix d607e595, Michal 1796245326.455919): a fourth BlobStore over AWS SigV4 and
urllib, path-style, plus a one-shot store-to-store move command.

- S1 SigV4: the module's signer reproduces AWS's documented S3 examples (the "Signature Calculations for the Authorization
  Header: Transferring Payload in a Single Chunk" page of the S3 API reference: GET Object, GET Bucket Lifecycle, GET Bucket
  (List Objects); access key AKIAIOSFODNN7EXAMPLE, 24 May 2013). The fake server below checks every request with this file's
  own signer, which is checked against the same vectors first, so the fake is not the module checking itself.
- S2 the BlobStore contract against a local HTTPS fake: put/get/delete/list/list_modified, get of an absent key -> None,
  delete of an absent key is not an error, paged ListObjectsV2, path-style URLs (/bucket/key), Host as sent is signed,
  x-amz-content-sha256 is the payload's hash, x-amz-date is the store's clock.
- S3 BlobError when the store refuses (403, 500) or is down; the TLS CA is the configured file (another CA, or the
  system's trust, fails); TLS verification has no off switch; an http:// endpoint is refused.
- S4 the access key id and secret never appear in a repr, an exception message, a log line or the move command's output.
- S5 from_env: s3+https://host:port/bucket selects S3BlobStore (region WITNESS_BLOB_S3_REGION, default us-east-1); key files
  absent (the optional Secret not created yet) = no store, said in one log line; one of two, an empty key file, a CA file
  that does not load, s3+http, no bucket or a nested path stop the start. https:// stays Azure, file:// stays a directory.
- S6 the start-up guard: with files already in the blob store and the S3 Secret absent, the start is refused.
- S7 `python -m claim_witness blobs move --to URL`: copies only the blobs the target lacks, verifies count and sha256 of every
  blob on both sides, is idempotent, never overwrites a target blob that differs (it fails, exit 1), prints counts only.
"""
import contextlib
import datetime
import hashlib
import hmac
import http.server
import inspect
import io
import pathlib
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.parse
import xml.sax.saxutils

from claim_witness import blobs
from claim_witness import storage as storage_mod
from tests_claim import fake_seal
from tests_claim import helpers as h

AWS_AK, AWS_SK = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
EMPTY = hashlib.sha256(b"").hexdigest()

# The store's test key: distinctive strings, so a leak anywhere is found by a plain substring search.
KEY_ID = "AKIDLEAKCANARY0123456"
SECRET = "SecretLeakCanary/abcdefghijklmnopqrstuvw0123"
BUCKET = "claim-witness"
T_FIXED = 1764700000.0  # 2025-12-02T18:26:40Z


# --------------------------------------------------------------------------------------- an independent SigV4 reference

def ref_signature(secret, method, path, query, headers, payload_hash, amz_date, region="us-east-1"):
    """SigV4 for S3, written out step by step from the AWS page: the canonical request, the string to sign, the signing key
    chain, the signature. `headers` are the signed headers, lower-case names, values as sent."""
    names = sorted(headers)
    canonical = "\n".join([method, path, query, "".join(f"{n}:{headers[n].strip()}\n" for n in names), ";".join(names),
                           payload_hash])
    scope = f"{amz_date[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (amz_date[:8], region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return hashlib.sha256(canonical.encode()).hexdigest(), hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()


AWS_VECTORS = [
    # (method, path, query, signed headers, canonical-request sha256, signature) -- the S3 API reference's examples
    ("GET", "/test.txt", "", {"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9",
                              "x-amz-content-sha256": EMPTY, "x-amz-date": "20130524T000000Z"},
     "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972",
     "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
    ("GET", "/", "lifecycle=", {"host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": EMPTY,
                                "x-amz-date": "20130524T000000Z"},
     "9766c798316ff2757b517bc739a67f6213b4ab36dd5da2f94eaebf79c77395ca",
     "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"),
    ("GET", "/", "max-keys=2&prefix=J", {"host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": EMPTY,
                                         "x-amz-date": "20130524T000000Z"},
     "df57d21db20da04d7fa30298dd4488ba3a2b47ca3a489c74750e0f1e7df1b9b7",
     "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"),
]


class SigV4Vectors(unittest.TestCase):
    def test_s1_the_reference_signer_reproduces_the_aws_examples(self):
        for method, path, query, hd, creq, sig in AWS_VECTORS:
            self.assertEqual(ref_signature(AWS_SK, method, path, query, hd, EMPTY, "20130524T000000Z"), (creq, sig), path)

    def test_s1_the_module_signer_reproduces_the_aws_examples(self):
        for method, path, query, hd, _creq, sig in AWS_VECTORS:
            got = blobs.sigv4_authorization(method, path, query, hd, EMPTY, AWS_AK, AWS_SK, "us-east-1",
                                            "20130524T000000Z")
            want = (f"AWS4-HMAC-SHA256 Credential={AWS_AK}/20130524/us-east-1/s3/aws4_request,"
                    f"SignedHeaders={';'.join(sorted(hd))},Signature={sig}")
            self.assertEqual(got, want, path)


# ------------------------------------------------------------------------------------------------------ the HTTPS fake S3

class FakeS3:
    """One bucket over HTTPS (the throwaway CA of fake_seal.make_tls). Every request is checked: path-style, Host as the
    client connected, x-amz-date = the expected clock, x-amz-content-sha256 = sha256 of the body, and the Authorization
    header recomputed with ref_signature for KEY_ID/SECRET. A request that fails a check gets 403 and is counted."""

    PAGE = 2

    def __init__(self, tls, amz_date):
        ca, cert, key = tls
        self.ca_file, self.amz_date = ca, amz_date
        self.objects, self.modified = {}, {}
        self.requests, self.rejected = [], []
        self.force_status = None
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _answer(self, status, body=b"", ctype="application/xml"):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                u = urllib.parse.urlsplit(self.path)
                outer.requests.append({"method": self.command, "path": u.path, "query": u.query,
                                       "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                why = outer.check(self.command, u.path, u.query, self.headers, body)
                if why:
                    outer.rejected.append(why)
                    # a real S3 answers SignatureDoesNotMatch with the access key id in the body: the client must never
                    # repeat a body in an error
                    return self._answer(403, f"<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>{KEY_ID}"
                                             f"</AWSAccessKeyId></Error>".encode())
                if outer.force_status:
                    return self._answer(outer.force_status, b"<Error><Code>InternalError</Code></Error>")
                status, out = outer.route(self.command, u.path, urllib.parse.parse_qs(u.query, keep_blank_values=True),
                                          body)
                self._answer(status, out)

            do_GET = do_PUT = do_DELETE = do_POST = do_HEAD = _do

        self.server = fake_seal._Server(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.endpoint = f"https://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def check(self, method, path, query, headers, body):
        if not (path == f"/{BUCKET}" or path.startswith(f"/{BUCKET}/")):
            return f"not path-style: {path}"
        if headers.get("Host") != f"127.0.0.1:{self.port}":
            return f"host {headers.get('Host')}"
        # amz_date None (a store built by the CLI runs on the real clock): the request's own date, still fully signed
        date = self.amz_date or headers.get("x-amz-date") or ""
        if headers.get("x-amz-date") != date or len(date) != 16:
            return f"x-amz-date {headers.get('x-amz-date')}"
        payload_hash = headers.get("x-amz-content-sha256")
        if payload_hash != hashlib.sha256(body).hexdigest():
            return "x-amz-content-sha256 is not the body's hash"
        auth = headers.get("Authorization") or ""
        prefix = f"AWS4-HMAC-SHA256 Credential={KEY_ID}/{date[:8]}/us-east-1/s3/aws4_request,SignedHeaders="
        if not auth.startswith(prefix):
            return "credential scope"
        signed, _, sig = auth[len(prefix):].partition(",Signature=")
        names = signed.split(";")
        if not {"host", "x-amz-content-sha256", "x-amz-date"} <= set(names):
            return f"signed headers {signed}"
        canon_query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                               for k, v in sorted(urllib.parse.parse_qsl(query, keep_blank_values=True)))
        hd = {n: headers.get(n) or "" for n in names}
        _, want = ref_signature(SECRET, method, path, canon_query, hd, payload_hash, date)
        return None if hmac.compare_digest(sig, want) else "signature"

    def route(self, method, path, q, body):
        key = urllib.parse.unquote(path[len(f"/{BUCKET}/"):]) if path.startswith(f"/{BUCKET}/") else None
        if method == "PUT" and key:
            self.objects[key], self.modified[key] = body, "2025-12-02T18:26:40.000Z"
            return 200, b""
        if method == "DELETE" and key:
            self.objects.pop(key, None)
            return 204, b""
        if method == "GET" and key:
            return (200, self.objects[key]) if key in self.objects else (404, b"<Error><Code>NoSuchKey</Code></Error>")
        if method == "GET" and key is None and q.get("list-type") == ["2"]:
            prefix = q.get("prefix", [""])[0]
            names = sorted(k for k in self.objects if k.startswith(prefix))
            start = int(q.get("continuation-token", ["0"])[0] or 0)
            page, more = names[start:start + self.PAGE], start + self.PAGE < len(names)
            x = ('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                 f"<Name>{BUCKET}</Name><Prefix>{xml.sax.saxutils.escape(prefix)}</Prefix><KeyCount>{len(page)}</KeyCount>"
                 f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>"
                 + (f"<NextContinuationToken>{start + self.PAGE}</NextContinuationToken>" if more else "")
                 + "".join(f"<Contents><Key>{xml.sax.saxutils.escape(k)}</Key><LastModified>{self.modified[k]}"
                           f"</LastModified><Size>{len(self.objects[k])}</Size></Contents>" for k in page)
                 + "</ListBucketResult>")
            return 200, x.encode()
        return 400, b"<Error><Code>BadRequest</Code></Error>"


def amz(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class S3Base:
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-s3-"))
        (self.dir / "tls").mkdir()
        self.tls = fake_seal.make_tls(str(self.dir / "tls"))
        self.fake = FakeS3(self.tls, amz(T_FIXED))
        self.addCleanup(self.fake.close)
        (self.dir / "access-key-id").write_text(KEY_ID + "\n")
        (self.dir / "secret-access-key").write_text(SECRET + "\n")
        self.clock = h.Clock(T_FIXED)

    def store(self, ca_file="default", secret_file=None, region="us-east-1"):
        return blobs.S3BlobStore(self.fake.endpoint, BUCKET, access_key_id_file=str(self.dir / "access-key-id"),
                                 secret_access_key_file=secret_file or str(self.dir / "secret-access-key"),
                                 ca_file=self.fake.ca_file if ca_file == "default" else ca_file, region=region,
                                 clock=self.clock)

    def env(self, url=None, **kw):
        e = {"WITNESS_BLOB_URL": url or f"s3+{self.fake.endpoint}/{BUCKET}",
             "WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE": str(self.dir / "access-key-id"),
             "WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE": str(self.dir / "secret-access-key"),
             "WITNESS_BLOB_S3_CA_FILE": self.fake.ca_file}
        e.update(kw)
        return {k: v for k, v in e.items() if v is not None}


class S3Contract(S3Base, unittest.TestCase):
    def test_s2_put_get_delete_list_signed_and_path_style(self):
        s3 = self.store()
        s3.put("obs/aa/one.txt", b"one")
        s3.put("obs/aa/two words.txt", b"two")
        s3.put("obs/bb/three.txt", b"three")
        s3.put("other/x", b"x")
        self.assertEqual(s3.get("obs/aa/one.txt"), b"one")
        self.assertEqual(s3.get("obs/aa/two words.txt"), b"two")
        self.assertIsNone(s3.get("obs/aa/none.txt"))
        self.assertEqual(s3.list("obs/"), ["obs/aa/one.txt", "obs/aa/two words.txt", "obs/bb/three.txt"])  # 2 pages
        mod = s3.list_modified("obs/aa/")
        self.assertEqual(set(mod), {"obs/aa/one.txt", "obs/aa/two words.txt"})
        self.assertEqual(mod["obs/aa/one.txt"], 1764700000.0)
        s3.delete("obs/aa/one.txt")
        s3.delete("obs/aa/one.txt")  # absent is not an error
        self.assertIsNone(s3.get("obs/aa/one.txt"))
        self.assertEqual(self.fake.rejected, [])
        lists = [r for r in self.fake.requests if r["method"] == "GET" and "list-type=2" in r["query"]]
        self.assertTrue(any("continuation-token=" in r["query"] for r in lists), "the list did not page")
        puts = [r for r in self.fake.requests if r["method"] == "PUT"]
        self.assertEqual(puts[0]["path"], f"/{BUCKET}/obs/aa/one.txt")
        self.assertEqual(puts[1]["path"], f"/{BUCKET}/obs/aa/two%20words.txt")
        self.assertEqual(puts[0]["headers"]["x-amz-content-sha256"], hashlib.sha256(b"one").hexdigest())
        self.assertEqual(self.fake.objects["obs/aa/two words.txt"], b"two")
        self.assertIsInstance(s3, blobs.BlobStore)

    def test_s2_region_is_signed_into_the_scope(self):
        s3 = self.store(region="eu-central-1")
        with self.assertRaises(blobs.BlobError):  # the fake expects us-east-1: the scope really carries the region
            s3.put("a", b"1")
        self.assertEqual(self.fake.rejected, ["credential scope"])
        self.assertIn("/eu-central-1/s3/aws4_request", self.fake.requests[0]["headers"]["authorization"])

    def test_s3_refused_and_server_errors_are_blob_errors(self):
        bad = self.dir / "wrong-secret"
        bad.write_text("NotTheSecret0123456789\n")
        s3 = self.store(secret_file=str(bad))
        for call in (lambda: s3.put("a", b"1"), lambda: s3.get("a"), lambda: s3.delete("a"), lambda: s3.list("")):
            with self.assertRaises(blobs.BlobError):
                call()
        self.assertEqual(set(self.fake.rejected), {"signature"})
        good = self.store()
        good.put("a", b"1")
        self.fake.force_status = 500
        for call in (lambda: good.put("a", b"1"), lambda: good.get("a"), lambda: good.delete("a"),
                     lambda: good.list_modified("")):
            with self.assertRaises(blobs.BlobError):
                call()

    def test_s3_a_store_that_is_down_is_a_blob_error(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()  # nothing listens there now
        s3 = blobs.S3BlobStore(f"https://127.0.0.1:{port}", BUCKET, access_key_id_file=str(self.dir / "access-key-id"),
                               secret_access_key_file=str(self.dir / "secret-access-key"), ca_file=self.fake.ca_file,
                               clock=self.clock, timeout=5)
        with self.assertRaises(blobs.BlobError):
            s3.get("a")
        with self.assertRaises(blobs.BlobError):
            s3.put("a", b"1")

    def test_s3_the_configured_ca_is_the_one_trusted(self):
        (self.dir / "other-tls").mkdir()
        other_ca = fake_seal.make_tls(str(self.dir / "other-tls"))[0]
        for ca in (other_ca, None):  # another CA, and the system's trust: the throwaway server is trusted by neither
            s3 = self.store(ca_file=ca)
            with self.assertRaises(blobs.BlobError, msg=str(ca)):
                s3.put("a", b"1")
        self.assertEqual(self.fake.requests, [], "a request got through without the right CA")
        self.store().put("a", b"1")
        self.assertEqual(len(self.fake.requests), 1)

    def test_s3_tls_verification_has_no_off_switch_and_http_is_refused(self):
        params = set(inspect.signature(blobs.S3BlobStore.__init__).parameters)
        for word in ("verify", "insecure", "no_verify", "verify_tls", "check_hostname", "context", "ssl_context"):
            self.assertNotIn(word, params)
        s3 = self.store()
        self.assertEqual(s3.tls.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(s3.tls.check_hostname)
        with self.assertRaises(ValueError):
            blobs.S3BlobStore(f"http://127.0.0.1:{self.fake.port}", BUCKET,
                              access_key_id_file=str(self.dir / "access-key-id"),
                              secret_access_key_file=str(self.dir / "secret-access-key"), ca_file=self.fake.ca_file)

    def test_s3_key_files_are_reread_so_a_rotated_secret_is_used(self):
        s3 = self.store()
        s3.put("a", b"1")
        (self.dir / "secret-access-key").write_text("RotatedButWrong0123456789\n")
        with self.assertRaises(blobs.BlobError):
            s3.get("a")
        self.assertEqual(self.fake.rejected, ["signature"])


class NoKeyLeaks(S3Base, unittest.TestCase):
    def assertNoKey(self, text, where):
        self.assertNotIn(KEY_ID, text, where)
        self.assertNotIn(SECRET, text, where)
        self.assertNotIn(SECRET[:12], text, where)

    def test_s4_no_key_in_repr_exceptions_or_logs(self):
        s3 = self.store()
        self.assertNoKey(repr(s3), "repr")
        self.assertNoKey(str(s3), "str")
        self.assertNoKey(repr(vars(s3)), "attributes")  # held as file paths, read per request
        self.fake.force_status = 403
        msgs = []
        for call in (lambda: s3.put("a", b"1"), lambda: s3.get("a"), lambda: s3.list("")):
            try:
                call()
            except blobs.BlobError as e:
                msgs.append(str(e) + repr(e) + repr(e.__cause__) + repr(e.__context__))
        self.assertEqual(len(msgs), 3)
        self.fake.force_status = None
        bad = self.dir / "wrong-secret"
        bad.write_text("NotTheSecret0123456789\n")
        try:  # the fake's 403 body carries the access key id, as a real S3 does: never copied into the error
            self.store(secret_file=str(bad)).get("a")
        except blobs.BlobError as e:
            msgs.append(str(e) + repr(e) + repr(e.__cause__) + repr(e.__context__))
        for m in msgs:
            self.assertNoKey(m, m)
        logs, out = [], io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            store = blobs.from_env(self.env(), log=logs.append)
            store.clock = self.clock
            store.put("obs/k/f", b"bytes")
        self.assertIsInstance(store, blobs.S3BlobStore)
        self.assertNoKey("\n".join(logs) + out.getvalue(), "logs")

    def test_s4_a_bad_key_file_is_refused_without_its_content(self):
        (self.dir / "access-key-id").write_text("has a space " + KEY_ID)
        with self.assertRaises(SystemExit) as cm:
            blobs.from_env(self.env())
        self.assertIn("WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE", str(cm.exception))
        self.assertNoKey(str(cm.exception), "exit message")
        (self.dir / "access-key-id").write_text(KEY_ID)
        (self.dir / "secret-access-key").write_text("")
        with self.assertRaises(SystemExit) as cm:
            blobs.from_env(self.env())
        self.assertIn("WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE", str(cm.exception))
        self.assertNoKey(str(cm.exception), "exit message")


class S3FromEnv(S3Base, unittest.TestCase):
    def test_s5_s3_https_selects_the_s3_store(self):
        s3 = blobs.from_env(self.env())
        self.assertIsInstance(s3, blobs.S3BlobStore)
        self.assertEqual((s3.endpoint, s3.bucket, s3.region), (self.fake.endpoint, BUCKET, "us-east-1"))
        s3 = blobs.from_env(self.env(WITNESS_BLOB_S3_REGION="lab-1"))
        self.assertEqual(s3.region, "lab-1")
        self.assertIsInstance(blobs.from_env(self.env(url=f"S3+HTTPS://127.0.0.1:{self.fake.port}/{BUCKET}/")),
                              blobs.S3BlobStore)

    def test_s5_s3_works_end_to_end_from_env(self):
        s3 = blobs.from_env(self.env())
        s3.clock = self.clock
        s3.put("obs/x/a", b"A")
        self.assertEqual(s3.get("obs/x/a"), b"A")
        self.assertEqual(self.fake.rejected, [])

    def test_s5_key_files_absent_means_no_store_and_says_so(self):
        logs = []
        env = self.env(WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE=str(self.dir / "absent" / "access-key-id"),
                       WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE=str(self.dir / "absent" / "secret-access-key"))
        self.assertIsNone(blobs.from_env(env, log=logs.append))
        self.assertEqual(len(logs), 1, logs)
        self.assertIn("not configured", logs[0])
        self.assertIn("WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE", logs[0])
        self.assertIsNone(blobs.from_env(env))  # without a log it is still no store

    def test_s5_misconfigurations_stop_the_start(self):
        cases = {
            "one key file of two": self.env(WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE=str(self.dir / "absent")),
            "no key file settings": self.env(WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE="", WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE=""),
            "a CA file that is absent": self.env(WITNESS_BLOB_S3_CA_FILE=str(self.dir / "absent-ca.crt")),
            "a CA file that is not a CA": self.env(WITNESS_BLOB_S3_CA_FILE=str(self.dir / "access-key-id")),
            "s3+http": self.env(url=f"s3+http://127.0.0.1:{self.fake.port}/{BUCKET}"),
            "no bucket": self.env(url=f"s3+{self.fake.endpoint}/"),
            "a nested path": self.env(url=f"s3+{self.fake.endpoint}/{BUCKET}/sub"),
            "a query": self.env(url=f"s3+{self.fake.endpoint}/{BUCKET}?x=1"),
            "credentials in the URL": self.env(url=f"s3+https://u:p@127.0.0.1:{self.fake.port}/{BUCKET}"),
        }
        for what, env in cases.items():
            with self.assertRaises(SystemExit, msg=what) as cm:
                blobs.from_env(env)
            self.assertIn("WITNESS_BLOB", str(cm.exception), what)
            self.assertNotIn(SECRET, str(cm.exception), what)

    def test_s5_the_other_schemes_are_unchanged(self):
        az = {"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_FEDERATED_TOKEN_FILE": "/nonexistent/token"}
        self.assertIsInstance(blobs.from_env(dict(az, WITNESS_BLOB_URL="https://acct.blob.core.windows.net/c")),
                              blobs.AzureBlobStore)
        self.assertIsInstance(blobs.from_env({"WITNESS_BLOB_URL": f"file://{self.dir}/d"}), blobs.DirBlobStore)
        self.assertIsNone(blobs.from_env({}))
        for url in ("http://acct.blob.core.windows.net/c", "s3://127.0.0.1/b", "s3+ftp://127.0.0.1/b"):
            with self.assertRaises(SystemExit, msg=url):
                blobs.from_env(dict(az, WITNESS_BLOB_URL=url))


class StartGuard(S3Base, unittest.TestCase):
    def test_s6_files_already_moved_and_the_s3_secret_absent_refuses_the_start(self):
        st = storage_mod.MemoryStorage()
        oid = "o" * 64
        st.put_observation({"id": oid, "account": "acct_a", "visibility": "public", "lookup_tag": "t", "fetched_at": 1000,
                            "created_at": 1000, "envelope": {"payload": "e30"}, "signer": "w:k", "kept": True},
                           {"a.txt": b"aaaa", "b.txt": b"bb"})
        blobs.require_store(st, None)  # nothing moved yet: no store is fine
        st.blobs = self.store()
        self.assertTrue(st.move_observation_files_to_blobs(oid))  # the S3 store as the move target, through the storage
        self.assertEqual(sorted(self.fake.objects), [f"obs/{oid}/a.txt", f"obs/{oid}/b.txt"])
        self.assertEqual(st.get_observation_files(oid), {"a.txt": b"aaaa", "b.txt": b"bb"})
        env = self.env(WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE=str(self.dir / "absent" / "access-key-id"),
                       WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE=str(self.dir / "absent" / "secret-access-key"))
        store = blobs.from_env(env)
        self.assertIsNone(store)
        with self.assertRaises(SystemExit) as cm:
            blobs.require_store(st, store)
        self.assertIn("2 kept observation file(s)", str(cm.exception))
        blobs.require_store(st, blobs.from_env(self.env()))  # with the Secret back it starts


# --------------------------------------------------------------------------------------------------- S7: the move command

class Move(S3Base, unittest.TestCase):
    def run_move(self, src_url, to_url, extra_env=None):
        from claim_witness import __main__ as cli
        env = dict(extra_env or {}, WITNESS_BLOB_URL=src_url)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["blobs", "move", "--to", to_url], env=env)
        return code, out.getvalue()

    def seed(self, store, n):
        data = {f"obs/{i:064x}/file-{i}.bin": (b"blob %d " % i) * (i + 1) for i in range(n)}
        for k, v in data.items():
            store.put(k, v)
        return data

    def counts(self, out):
        line = [ln for ln in out.splitlines() if ln.startswith("blobs move:")]
        self.assertEqual(len(line), 1, out)
        return dict(part.split("=") for part in line[0][len("blobs move:"):].split())

    def test_s7_copies_what_the_target_lacks_verifies_and_is_idempotent(self):
        src_dir, dst_dir = self.dir / "src", self.dir / "dst"
        src, dst = blobs.DirBlobStore(src_dir), blobs.DirBlobStore(dst_dir)
        data = self.seed(src, 5)
        first = sorted(data)[:2]
        for k in first:  # a half-done earlier run: two already there
            dst.put(k, data[k])
        code, out = self.run_move(f"file://{src_dir}", f"file://{dst_dir}")
        self.assertEqual(code, 0, out)
        c = self.counts(out)
        self.assertEqual((c["source"], c["copied"], c["already"], c["verified"], c["mismatched"], c["missing"]),
                         ("5", "3", "2", "5", "0", "0"), out)
        self.assertEqual({k: dst.get(k) for k in dst.list("")}, data)
        for k in data:  # counts only: no key, no observation id
            self.assertNotIn(k.split("/")[1], out)
        code, out = self.run_move(f"file://{src_dir}", f"file://{dst_dir}")
        self.assertEqual(code, 0, out)
        c = self.counts(out)
        self.assertEqual((c["copied"], c["already"], c["verified"]), ("0", "5", "5"), out)

    def test_s7_a_differing_target_blob_fails_and_is_never_overwritten(self):
        src_dir, dst_dir = self.dir / "src", self.dir / "dst"
        src, dst = blobs.DirBlobStore(src_dir), blobs.DirBlobStore(dst_dir)
        data = self.seed(src, 3)
        bad = sorted(data)[1]
        dst.put(bad, b"not the source bytes")
        code, out = self.run_move(f"file://{src_dir}", f"file://{dst_dir}")
        self.assertEqual(code, 1, out)
        c = self.counts(out)
        self.assertEqual((c["source"], c["copied"], c["verified"], c["mismatched"]), ("3", "2", "2", "1"), out)
        self.assertEqual(dst.get(bad), b"not the source bytes")

    def test_s7_target_only_blobs_are_counted_not_touched(self):
        src_dir, dst_dir = self.dir / "src", self.dir / "dst"
        src, dst = blobs.DirBlobStore(src_dir), blobs.DirBlobStore(dst_dir)
        self.seed(src, 2)
        dst.put("obs/" + "f" * 64 + "/extra", b"theirs")
        code, out = self.run_move(f"file://{src_dir}", f"file://{dst_dir}")
        self.assertEqual(code, 0, out)
        c = self.counts(out)
        self.assertEqual((c["source"], c["target"], c["target_only"]), ("2", "3", "1"), out)
        self.assertEqual(dst.get("obs/" + "f" * 64 + "/extra"), b"theirs")

    def test_s7_s3_to_a_directory_and_back(self):
        s3 = self.store()
        data = self.seed(s3, 3)
        dst_dir = self.dir / "dst"
        env = self.env()
        env.pop("WITNESS_BLOB_URL")
        res = blobs.move(s3, blobs.DirBlobStore(dst_dir))
        self.assertEqual((res["source"], res["copied"], res["verified"], res["mismatched"]), (3, 3, 3, 0))
        self.assertTrue(res["ok"])
        self.assertEqual(blobs.move(s3, blobs.DirBlobStore(dst_dir))["copied"], 0)
        self.fake.objects.clear()
        self.fake.amz_date = None  # the CLI's store runs on the real clock
        code, out = self.run_move(f"file://{dst_dir}", f"s3+{self.fake.endpoint}/{BUCKET}", extra_env=env)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.fake.objects, data)
        self.assertEqual(self.fake.rejected, [])
        self.assertNotIn(KEY_ID, out)
        self.assertNotIn(SECRET, out)

    def test_s7_refuses_without_a_source_or_onto_itself(self):
        code, out = self.run_move("", f"file://{self.dir}/dst")
        self.assertNotEqual(code, 0, out)
        self.assertIn("WITNESS_BLOB_URL", out)
        code, out = self.run_move(f"file://{self.dir}/src", f"file://{self.dir}/src")
        self.assertNotEqual(code, 0, out)


# ------------------------------------------------------------------------------------------- S8: the dev manifest, the README

class Wiring(unittest.TestCase):
    """k8s/claim-dev.yaml: the S3 settings on the api container only, the key files from an OPTIONAL Secret (the pod starts
    without it; from_env then says no store), the CA from ConfigMap armarium-ca; README_CLAIM.md gains the decision."""

    def setUp(self):
        import re
        self.re = re
        text = (h.ROOT / "k8s" / "claim-dev.yaml").read_text()
        dep = [d for d in text.split("\n---") if "kind: Deployment" in d and "name: claim-witness\n" in d][0]
        self.api, rest = dep.split('args: ["signer", "serve"]')
        self.signer, self.volumes = rest.split("      volumes:")

    def env_value(self, name):
        m = self.re.search(r"- \{name: " + name + r", value: \"?([^\"}]+)\"?\}", self.api)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_s8_api_env_and_optional_secret(self):
        url = self.env_value("WITNESS_BLOB_URL")
        self.assertTrue(url.startswith("s3+https://"), url)
        self.assertEqual(self.env_value("WITNESS_BLOB_S3_CA_FILE"), "/etc/claim-witness/armarium-ca/ca.crt")
        kid, sec = self.env_value("WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE"), self.env_value("WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE")
        mount = self.re.search(r"- \{name: blobs-s3, mountPath: ([^,]+), readOnly: true\}", self.api)
        self.assertIsNotNone(mount)
        self.assertTrue(kid.startswith(mount.group(1) + "/") and sec.startswith(mount.group(1) + "/"), (kid, sec))
        vol = self.re.search(r"(?s)- name: blobs-s3\n\s+secret:\n(.*?)(?=\n        - name:|\Z)", self.volumes)
        self.assertIsNotNone(vol)
        self.assertIn("optional: true", vol.group(1))
        self.assertIn("WITNESS_BLOB", self.api)
        self.assertNotIn("WITNESS_BLOB", self.signer)
        self.assertNotIn("blobs-s3", self.signer)

    def test_s8_readme_decision(self):
        text = (h.ROOT / "README_CLAIM.md").read_text()
        m = self.re.search(r"(?m)^(\d+)\. \*\*.*S3 blob store", text)
        self.assertIsNotNone(m, "no numbered decision about the S3 blob store")
        self.assertGreaterEqual(int(m.group(1)), 246)  # 242/243 main's (D122), 244 the plain check skip, 245 the deadline
        for word in ("s3+https://", "S3BlobStore", "WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE", "blobs move --to"):
            self.assertIn(word, text)


if __name__ == "__main__":
    unittest.main()
