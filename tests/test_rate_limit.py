"""The per-address rate limit (server.RateLimit, section 7) and where its number comes from.

CI on #88 (run 50954143295) failed tests/test_s1_evidence.E6E7E9Http with 429 "rate limit": the test servers that live for a whole
class (ServerRules, test_server, test_regate5) share one limiter of RATE_PER_MINUTE requests per address, and a fast runner sends more
than that within a minute. make_handler now takes cfg["rate_per_minute"]; the service default stays RATE_PER_MINUTE, and the class-wide
test servers set rate_per_minute 100000."""
import http.client
import json
import pathlib
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from onedroid_witness import server  # noqa: E402


def serve(cfg):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(cfg))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def get(port, path="/no-such-path"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    body = json.loads(r.read() or b"{}")
    c.close()
    return r.status, body


class RateLimitCounts(unittest.TestCase):
    def test_the_request_past_the_limit_is_refused(self):
        rl = server.RateLimit(per_minute=2)
        self.assertEqual([rl.allow("a"), rl.allow("a"), rl.allow("a")], [True, True, False])

    def test_each_address_has_its_own_count(self):
        rl = server.RateLimit(per_minute=1)
        self.assertEqual([rl.allow("a"), rl.allow("b"), rl.allow("a")], [True, True, False])


class HandlerTakesTheConfiguredLimit(unittest.TestCase):
    def _statuses(self, cfg, n):
        httpd = serve(cfg)
        try:
            return [get(httpd.server_address[1])[0] for _ in range(n)]
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cfg_rate_per_minute_is_the_limit(self):
        self.assertEqual(self._statuses({"version": "test", "rate_per_minute": 2}, 3), [404, 404, 429])

    def test_without_it_the_service_default_holds(self):
        st = self._statuses({"version": "test"}, server.RATE_PER_MINUTE + 1)
        self.assertEqual(st.count(429), 1)
        self.assertEqual(st[-1], 429)


if __name__ == "__main__":
    unittest.main()
