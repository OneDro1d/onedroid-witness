"""A request the service fails on gets an answer (README decision 284): 503 while the database can't be reached, 500 for anything
unexpected. Neither says what went wrong inside; the log does."""
import contextlib
import http.client
import io
import json
import socket
import unittest
import urllib.parse

from tests_claim import test_keep_pg as kp
from tests_claim import test_metrics as tm

setUpModule, tearDownModule = kp.setUpModule, kp.tearDownModule
SECRET = "boom-word-that-must-not-leave"


class Base(tm.Base):
    def ask(self, verb, path, body=None):
        """(status, answer, headers) of one plain request; an unanswered one raises."""
        c = http.client.HTTPConnection(urllib.parse.urlsplit(self.s.url("/")).netloc, timeout=20)
        try:
            c.request(verb, path, body=body, headers={"Content-Type": "application/json", "Authorization": "Bearer dev-key-a-0123456789abcdef"})
            r = c.getresponse()
            return r.status, json.loads(r.read()), dict(r.getheaders())
        finally:
            c.close()


class Unexpected(Base, unittest.TestCase):
    def broken(self, *a, **k):
        raise RuntimeError(SECRET)

    def test_each_verb_gets_a_500_that_says_nothing_of_the_cause(self):
        self.s.witness.methods_registry = self.s.witness.submit = self.s.witness.records.delete = self.broken
        rid, log = "0" * 64, io.StringIO()
        with contextlib.redirect_stderr(log):
            for verb, path, body in (("GET", "/v1/methods", None), ("POST", "/v1/witness", b"{}"), ("DELETE", f"/v1/records/{rid}", None)):
                with self.subTest(verb):
                    status, out, headers = self.ask(verb, path, body)
                    self.assertEqual((status, out["error"]), (500, "internal"))
                    self.assertNotIn(SECRET, json.dumps(out))
                    self.assertEqual(headers.get("Connection"), "close")
        self.assertEqual(log.getvalue().count(SECRET), 3)  # the log still says what happened
        self.assertEqual(self.value(self.ERRORS), 3)

    def test_an_answer_that_has_begun_is_not_followed_by_a_second_one(self):
        self.s.witness.records.bundle = lambda *a, **k: "text where bytes belong"  # fails after the status line went out
        host, port = urllib.parse.urlsplit(self.s.url("/")).netloc.split(":")
        with contextlib.redirect_stderr(io.StringIO()), socket.create_connection((host, int(port)), timeout=5) as c:
            c.sendall(f"GET /v1/records/{'0' * 64}/bundle HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            got = b"".join(iter(lambda: c.recv(65536), b""))
        self.assertEqual((got.count(b"HTTP/1.1 "), got[:12]), (1, b"HTTP/1.1 200"))

    def test_a_caller_who_hangs_up_is_no_500(self):
        host, port = urllib.parse.urlsplit(self.s.url("/")).netloc.split(":")
        with socket.create_connection((host, int(port)), timeout=5) as c:
            c.sendall(b"POST /v1/witness HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n{")
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")  # reset, not a clean end
        with contextlib.redirect_stderr(io.StringIO()):
            self.seen()
        self.assertIsNone(self.value("claim_witness_requests_total", route="/v1/witness", verb="POST", code="500"))

    ERRORS = "claim_witness_server_errors_total"


class DatabaseGone(Base, unittest.TestCase):
    def make_storage(self):
        if kp.PG is None:
            self.skipTest("no Postgres here")
        return kp.fresh_storage()

    def test_reads_and_checks_answer_503_and_work_again_when_it_is_back(self):
        rid, storage = "0" * 64, self.s.storage
        self.assertEqual(self.ask("GET", f"/v1/records/{rid}")[0], 404)
        good, storage.dsn = storage.dsn, "host=127.0.0.1 port=9 user=nobody password=pw-that-must-not-leave dbname=x connect_timeout=2"
        storage.conn.close()
        try:
            for verb, path, body in (("GET", f"/v1/records/{rid}", None), ("GET", "/v1/browse/categories", None),
                                     ("POST", f"/v1/records/{rid}/shares", b"{}")):
                with self.subTest(path):
                    status, out, _ = self.ask(verb, path, body)
                    self.assertEqual((status, out["error"]), (503, "database-unavailable"))
                    self.assertNotIn("127.0.0.1", json.dumps(out))
                    self.assertNotIn("pw-that", json.dumps(out))
        finally:
            storage.dsn = good
        self.assertEqual(self.ask("GET", f"/v1/records/{rid}")[0], 404)


if __name__ == "__main__":
    unittest.main()
