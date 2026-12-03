"""An HTTP error answer from a blob store is closed, never left for the garbage collector (trilix's review of PR #16:
Python 3.14 warns "ResourceWarning: Implicitly cleaning up <HTTPError 403>" from S3BlobStore._req).

urlopen is replaced by one that raises an HTTPError over a body this test holds, so the check is deterministic on any Python:
after the call the body must be closed. Covers S3BlobStore._req, AzureBlobStore._req and the workload identity token
exchange (an HTTPError there is a URLError, caught and turned into BlobError).
"""
import email.message
import io
import pathlib
import tempfile
import unittest
import urllib.error
from unittest import mock

from claim_witness import blobs
from tests_claim.test_blob_store_s3 import S3Base


KEEP = []  # holds every raised HTTPError, so CPython's refcount cleanup cannot close the body for the store: only an
#            explicit close counts (that implicit cleanup is what Python 3.14 reports as a ResourceWarning)


def raising(code, body):
    def fake_urlopen(req, *a, **kw):
        err = urllib.error.HTTPError(req.full_url, code, "refused", email.message.Message(), body)
        KEEP.append(err)
        raise err
    return fake_urlopen


class S3ClosesHTTPError(S3Base, unittest.TestCase):
    def test_s3_error_body_is_closed(self):
        s3 = self.store()
        for code in (403, 404, 500):
            body = io.BytesIO(b"<Error><Code>X</Code></Error>")
            with mock.patch.object(blobs.urllib.request, "urlopen", raising(code, body)):
                try:
                    s3.get("obs/aa/one.txt")
                except blobs.BlobError:
                    pass
            self.assertTrue(body.closed, f"S3 {code}: the HTTPError body was left open")


class AzureClosesHTTPError(unittest.TestCase):
    def test_azure_error_body_is_closed(self):
        az = blobs.AzureBlobStore("https://acct.blob.core.windows.net/c", token=lambda: "t")
        for code in (403, 404, 500):
            body = io.BytesIO(b"<Error/>")
            with mock.patch.object(blobs.urllib.request, "urlopen", raising(code, body)):
                try:
                    az.get("obs/aa/one.txt")
                except blobs.BlobError:
                    pass
            self.assertTrue(body.closed, f"Azure {code}: the HTTPError body was left open")

    def test_token_exchange_error_body_is_closed(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-wi-"))
        (d / "token").write_text("jwt\n")
        tok = blobs.WorkloadIdentityToken("tenant", "client", str(d / "token"))
        body = io.BytesIO(b'{"error":"invalid_client"}')
        with mock.patch.object(blobs.urllib.request, "urlopen", raising(401, body)):
            with self.assertRaises(blobs.BlobError):
                tok()
        self.assertTrue(body.closed, "token exchange: the HTTPError body was left open")


class OtherClientsCloseHTTPError(unittest.TestCase):
    """The same rule for the fetcher client (its 408/503 answers: Python 3.14 warned in test_verify_rerun_obs) and the
    verifier's chain RPC call (trilix's review of PR #17)."""

    def test_fetcher_error_body_is_closed(self):
        from claim_witness import fetcher
        client = fetcher.FetcherClient("http://127.0.0.1:9", "secret")
        for code in (408, 503):
            body = io.BytesIO(b'{"error":"timeout"}')
            with mock.patch.object(fetcher.urllib.request, "urlopen", raising(code, body)):
                status, _ctype, data = client._post("https://example.org/", "page")
            self.assertEqual((status, data), (code, b'{"error":"timeout"}'))
            self.assertTrue(body.closed, f"fetcher {code}: the HTTPError body was left open")

    def test_verify_rpc_error_body_is_closed(self):
        import urllib.request as ur
        from claim_witness import verify
        body = io.BytesIO(b"busy")
        with mock.patch.object(ur, "urlopen", raising(429, body)):
            with self.assertRaises(verify.ChainError):
                verify._rpc_call("https://rpc.example.org/", "eth_blockNumber", [])
        self.assertTrue(body.closed, "verify RPC: the HTTPError body was left open")


if __name__ == "__main__":
    unittest.main()
