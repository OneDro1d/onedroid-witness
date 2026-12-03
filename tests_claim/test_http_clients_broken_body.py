"""Every HTTP client of the witness turns an answer body that breaks mid-read into its own error, and closes an HTTPError
where it catches it (trilix's holdout on PR #18: the token exchange and the embedder let a raw http.client.IncompleteRead
escape; search.py and reqauth.py left an HTTPError unclosed; the same sweep found notary, ndim and the judge catalogue).

A broken body: urlopen (or the judge's opener) returns an answer whose read() raises http.client.IncompleteRead, or raises
an HTTPError whose body read() raises ConnectionResetError. Each test keeps every raised HTTPError alive, so CPython's
refcount cleanup cannot close the body for the client: only an explicit close passes.
"""
import email.message
import http.client
import io
import pathlib
import tempfile
import unittest
import urllib.error
from unittest import mock

from claim_witness import blobs, judge, ndim, notary, reqauth, search

KEEP = []


class ShortOK:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, *a):
        raise http.client.IncompleteRead(b"par", 10)


def short_ok(req, *a, **kw):
    return ShortOK()


class BrokenBody(io.BytesIO):
    def read(self, *a):
        raise ConnectionResetError("reset mid-body")


def http_error(code, body):
    def fake(req, *a, **kw):
        err = urllib.error.HTTPError(getattr(req, "full_url", "http://x"), code, "x", email.message.Message(), body)
        KEEP.append(err)
        raise err
    return fake


class TokenExchange(unittest.TestCase):
    def tok(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-wi-"))
        (d / "token").write_text("jwt\n")
        return blobs.WorkloadIdentityToken("tenant", "client", str(d / "token"))

    def test_short_body_is_blob_error(self):
        with mock.patch.object(blobs.urllib.request, "urlopen", short_ok):
            with self.assertRaises(blobs.BlobError):
                self.tok()()


class Embedder(unittest.TestCase):
    def test_short_body_is_embedder_error(self):
        with mock.patch.object(search.urllib.request, "urlopen", short_ok):
            with self.assertRaises(search.EmbedderError):
                search.HttpEmbedder("http://127.0.0.1:9/v1/embeddings").embed("hello")

    def test_http_error_closed(self):
        body = io.BytesIO(b'{"error":"busy"}')
        with mock.patch.object(search.urllib.request, "urlopen", http_error(503, body)):
            with self.assertRaises(search.EmbedderError):
                search.HttpEmbedder("http://127.0.0.1:9/v1/embeddings").embed("hello")
        self.assertTrue(body.closed, "embedder: the HTTPError body was left open")


class CallerKeys(unittest.TestCase):
    def test_http_error_closed(self):
        body = io.BytesIO(b"nope")
        with mock.patch.object(reqauth.urllib.request, "urlopen", http_error(503, body)):
            ck = reqauth.CallerKeys("http://127.0.0.1:9/keys")
        self.assertIsNotNone(ck.last_fail)
        self.assertTrue(body.closed, "caller keys: the HTTPError body was left open")


class Notary(unittest.TestCase):
    def client(self):
        return notary.HttpNotary({"url": "https://notary.example.org"})

    def test_short_body_is_unreachable(self):
        with mock.patch.object(notary.urllib.request, "urlopen", short_ok):
            status, detail = self.client()._post(b"{}", {}, None, 5)
        self.assertIsNone(status)
        self.assertIn("unreachable", detail)

    def test_error_body_reset_keeps_the_status(self):
        with mock.patch.object(notary.urllib.request, "urlopen", http_error(502, BrokenBody(b""))):
            status, _data = self.client()._post(b"{}", {}, None, 5)
        self.assertEqual(status, 502)


class Armarium(unittest.TestCase):
    def client(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-arm-"))
        (d / "token").write_text("tok123\n")
        return ndim.HttpArmarium("https://armarium.example.org", str(d / "token"))

    def test_short_body_is_armarium_error(self):
        with mock.patch.object(ndim.urllib.request, "urlopen", short_ok):
            with self.assertRaises(ndim.ArmariumError):
                self.client()._call("GET", "/health")

    def test_error_body_reset_is_armarium_error(self):
        with mock.patch.object(ndim.urllib.request, "urlopen", http_error(500, BrokenBody(b""))):
            with self.assertRaises(ndim.ArmariumError):
                self.client()._call("GET", "/health")


class JudgeCatalogue(unittest.TestCase):
    def test_http_error_closed(self):
        body = io.BytesIO(b"busy")

        class Opener:
            def open(self, req, timeout=None):
                return http_error(503, body)(req)

        b = judge.Backend("https://openrouter.example.org/api/v1", "k", opener=Opener())
        with self.assertRaises(judge.CatalogueUnavailable):
            b.catalogue()
        self.assertTrue(body.closed, "judge catalogue: the HTTPError body was left open")


if __name__ == "__main__":
    unittest.main()
