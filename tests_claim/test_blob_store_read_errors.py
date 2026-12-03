"""A connection that breaks while a blob store's answer body is read is a BlobError, never a bare OSError or
http.client exception (trilix's review of PR #17, pre-existing): get_observation_files and the sweep catch only BlobError,
so anything else would turn a store hiccup into a 500 instead of the database copy answering (decision 246) or a 503.

Cases, for S3BlobStore and AzureBlobStore: the error answer's body read raises ConnectionResetError (status 500 and 404),
and a 200 answer whose body read raises http.client.IncompleteRead.
"""
import email.message
import http.client
import io
import unittest
import urllib.error
from unittest import mock

from claim_witness import blobs
from tests_claim.test_blob_store_s3 import S3Base


class BrokenBody(io.BytesIO):
    def read(self, *a):
        raise ConnectionResetError("reset mid-body")


def raising_http_error(code):
    def fake_urlopen(req, *a, **kw):
        raise urllib.error.HTTPError(req.full_url, code, "x", email.message.Message(), BrokenBody(b""))
    return fake_urlopen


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


class Cases:
    def store(self):
        raise NotImplementedError

    def test_error_body_reset_is_blob_error(self):
        st = self.store()
        with mock.patch.object(blobs.urllib.request, "urlopen", raising_http_error(500)):
            with self.assertRaises(blobs.BlobError):
                st.get("obs/aa/one.txt")

    def test_404_with_reset_body_is_absent_or_blob_error(self):
        st = self.store()
        with mock.patch.object(blobs.urllib.request, "urlopen", raising_http_error(404)):
            try:
                self.assertIsNone(st.get("obs/aa/one.txt"))  # the status is known: absent
            except blobs.BlobError:
                pass

    def test_short_ok_body_is_blob_error(self):
        st = self.store()
        with mock.patch.object(blobs.urllib.request, "urlopen", short_ok):
            with self.assertRaises(blobs.BlobError):
                st.get("obs/aa/one.txt")


class S3ReadErrors(S3Base, Cases, unittest.TestCase):
    def store(self):
        return S3Base.store(self)


class AzureReadErrors(Cases, unittest.TestCase):
    def store(self):
        return blobs.AzureBlobStore("https://acct.blob.core.windows.net/c", token=lambda: "t")


if __name__ == "__main__":
    unittest.main()
