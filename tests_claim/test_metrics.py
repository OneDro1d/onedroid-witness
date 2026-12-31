"""/metrics of the claim witness (README decision 283): what a person needs to see that it is down, answers errors or stopped sealing.

- its own port and thread, one route, never on the API's port;
- labels from fixed lists only: a route template, a verb, a status code, a method, an outcome, a loop. No account, id, url, key or
  word of a claim, and no new series from a hostile path;
- a private check counts without its outcome;
- a job that fails counts, also when the request that started it was answered;
- a scrape while the database or the signer is down answers, and says so."""
import re
import threading
import time
import unittest
import urllib.error
import urllib.request

from claim_witness import __main__ as entry
from claim_witness import metrics, service
from tests_claim import test_keep_api as k
from tests_claim.helpers import claim, obj_item, request

LINE = re.compile(r'^([a-z_]+)(?:\{(.*)\})? (-?[0-9.e+-]+)$')


def parse(text):
    """{(name, ((label, value), ...)): number}; fails on a line that is not the text format."""
    out = {}
    for line in text.splitlines():
        if line.startswith("# ") or not line:
            continue
        m = LINE.match(line)
        assert m, line
        out[(m.group(1), tuple(sorted(re.findall(r'([a-z_]+)="([^"]*)"', m.group(2) or ""))))] = float(m.group(3))
    return out


class Base(k.Base):
    def seen(self):
        for _ in range(500):  # an answer reaches the caller just before it is counted
            if self.s.witness.metrics.in_progress == 0:
                break
            time.sleep(0.01)
        return parse(self.s.witness.metrics.render(self.s.witness))

    def value(self, name, **labels):
        return self.seen().get((name, tuple(sorted(labels.items()))))

    def series(self, name):
        return [dict(labels) for n, labels in self.seen() if n == name]


class Counted(Base, unittest.TestCase):
    def test_a_request_counts_by_route_template_verb_and_code(self):
        out = self.private_check()
        self.keep(out)
        self.get(out["record_id"])
        self.get("0" * 64)
        name = "claim_witness_requests_total"
        self.assertEqual(self.value(name, route="/v1/witness", verb="POST", code="200"), 1)
        self.assertEqual(self.value(name, route="/v1/records/{id}/keep", verb="POST", code="200"), 1)
        self.assertEqual(self.value(name, route="/v1/records/{id}", verb="GET", code="200"), 1)
        self.assertEqual(self.value(name, route="/v1/records/{id}", verb="GET", code="404"), 1)
        self.assertEqual(self.value("claim_witness_request_seconds_count", route="/v1/records/{id}"), 2)
        self.assertEqual(self.value("claim_witness_request_seconds_bucket", route="/v1/records/{id}", le="+Inf"), 2)

    def test_a_request_not_answered_yet_is_seen(self):
        go = threading.Event()
        self.s.witness.methods_registry = lambda: go.wait(10) and {}
        t = threading.Thread(target=self.s.call, args=("GET", "/v1/methods"), daemon=True)
        t.start()
        for _ in range(500):
            if self.s.witness.metrics.in_progress:
                break
            time.sleep(0.01)
        self.assertIn("claim_witness_requests_in_progress 1\n", self.s.witness.metrics.render(self.s.witness))
        go.set()
        t.join(10)
        self.assertEqual(self.value("claim_witness_requests_in_progress"), 0)

    def test_a_request_that_ends_without_an_answer_counts(self):
        def broken():
            raise RuntimeError("boom")
        self.s.witness.methods_registry = broken
        with self.assertRaises(OSError):
            urllib.request.urlopen(self.s.url("/v1/methods"), timeout=10)
        self.assertEqual(self.value("claim_witness_requests_total", route="/v1/methods", verb="GET", code="none"), 1)

    def test_a_public_check_counts_with_its_outcome_and_a_private_one_without(self):
        self.check()
        self.check(quote="this is not in the source at all")
        self.private_check()
        name, m = "claim_witness_checks_total", "quote.in-source"
        self.assertEqual(self.value(name, method=m, outcome="SUPPORTED"), 1)
        self.assertEqual(self.value(name, method=m, outcome="NOT_SUPPORTED"), 1)
        self.assertEqual(self.value(name, method=m, outcome="private"), 1)
        self.assertEqual(len(self.series(name)), 3)

    def test_a_job_that_fails_counts_by_its_status(self):
        def broken(p):
            raise RuntimeError("boom")
        self.s.witness._witness = broken
        self.s.witness_call(request(claim("match.exact"), [obj_item("submitted", b"x"), obj_item("target", b"x")]))
        self.assertEqual(self.value("claim_witness_jobs_failed_total", status="500"), 1)


class NothingPrivate(Base, unittest.TestCase):
    def test_no_word_of_a_private_check_and_no_id_is_in_the_text(self):
        out = self.private_check()
        self.keep(out)
        self.s.call("GET", f"/v1/records/{out['record_id']}?token=secret-token-{k.CANARY}")
        self.s.call("GET", f"/v1/{k.CANARY}/x")
        text = self.s.witness.metrics.render(self.s.witness)
        for word in (k.CANARY, "Gdansk", "acct_a", k.OWNER, out["record_id"], out["record_id"][:12], "token", "127.0.0.1"):
            self.assertNotIn(word, text)

    def test_paths_nobody_serves_add_one_series(self):
        for i in range(200):
            self.s.call("GET", f"/v1/x{i}/{'a' * i}", key=None)
            self.s.call("GET", f"/v1/records/{i}\"}}", key=None)
        routes = {s["route"] for s in self.series("claim_witness_requests_total")}
        self.assertEqual(routes, {"other"})

    def test_every_label_is_from_a_fixed_list(self):
        self.check()
        self.private_check()
        self.s.call("GET", "/healthz", key=None)
        self.s.call("GET", "/v1/browse/anything", key=None)
        allowed = {"route": set(metrics.ROUTE_NAMES) | {"other"}, "verb": {"GET", "POST", "DELETE"}, "code": None, "le": None,
                   "method": set(service.methods.METHODS), "outcome": set(metrics.OUTCOMES), "loop": set(metrics.LOOPS), "status": None,
                   "version": None, "library": None}
        for (_, labels) in self.seen():
            for key, v in labels:
                self.assertIn(key, allowed)
                if allowed[key] is not None:
                    self.assertIn(v, allowed[key])


class Sealing(Base, unittest.TestCase):
    def test_the_age_of_the_oldest_unsealed_record(self):
        self.check()
        self.clock.advance(100)
        self.assertEqual(self.value("claim_witness_oldest_unsealed_age_seconds"), 100)
        self.clock.advance(3600)
        self.s.witness.sealer.tick()
        self.assertEqual(self.value("claim_witness_oldest_unsealed_age_seconds"), 0)  # the header signed at the close waits

    def test_batches_waiting_for_their_anchor(self):
        self.assertEqual(self.value("claim_witness_batches_waiting_for_anchor"), 0)
        self.assertEqual(self.value("claim_witness_oldest_waiting_anchor_age_seconds"), 0)
        self.check()
        self.clock.advance(3601)
        self.s.witness.sealer._notarize = lambda *a, **kw: None  # the notary never answers
        self.s.witness.sealer.tick()
        self.clock.advance(50)
        self.assertEqual(self.value("claim_witness_batches_waiting_for_anchor"), 1)
        self.assertEqual(self.value("claim_witness_oldest_waiting_anchor_age_seconds"), 50)

    def run_loops(self, until):
        done = threading.Event()
        seen = {}

        def watch():
            while not done.wait(0.02):
                if until():
                    done.set()
        t = threading.Thread(target=watch, daemon=True)
        self.s.witness.sealer.start(poll_s=0.01)
        try:
            t.start()
            seen["ok"] = done.wait(10)
        finally:
            done.set()
            self.s.witness.sealer.stop()
            t.join(5)
        self.assertTrue(seen["ok"])

    def test_a_loop_says_when_it_last_succeeded_and_how_often_it_failed(self):
        ok, bad = "claim_witness_loop_last_success_timestamp_seconds", "claim_witness_loop_failures_total"
        self.run_loops(lambda: self.value(ok, loop="sealer") == int(self.clock()) and self.value(ok, loop="ndim") == int(self.clock()))
        self.assertEqual(self.value(bad, loop="sealer"), 0)

        def broken(*a, **kw):
            raise RuntimeError("boom")
        self.s.witness.sealer._close_due = broken
        self.s.witness.records.ndim_sync_all = broken
        self.clock.advance(1000)
        self.run_loops(lambda: self.value(bad, loop="sealer") >= 2 and self.value(bad, loop="ndim") >= 2)
        self.assertEqual(self.value(ok, loop="sealer"), int(self.clock()) - 1000)


class Down(Base, unittest.TestCase):
    def test_a_scrape_answers_while_the_database_is_down(self):
        def broken(*a, **kw):
            raise RuntimeError("connection refused at 10.0.0.1")
        self.s.storage.pending_leaves = broken
        seen = self.seen()
        self.assertEqual(seen[("claim_witness_database_up", ())], 0)
        self.assertNotIn(("claim_witness_oldest_unsealed_age_seconds", ()), seen)
        self.assertEqual(seen[("claim_witness_signer_up", ())], 1)
        self.assertNotIn("10.0.0.1", self.s.witness.metrics.render(self.s.witness))

    def test_a_scrape_answers_while_the_signer_is_down(self):
        def broken():
            raise OSError("no socket")
        self.s.witness.signer.info = broken
        self.assertEqual(self.value("claim_witness_signer_up"), 0)
        self.assertEqual(self.value("claim_witness_database_up"), 1)


class Served(Base, unittest.TestCase):
    def get_from(self, port, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
                return r.status, r.headers.get("Content-Type"), r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, None, e.read().decode()

    def test_its_own_port_serves_metrics_and_nothing_else(self):
        srv = metrics.serve(self.s.witness, "127.0.0.1", 0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        code, kind, text = self.get_from(port, "/metrics")
        self.assertEqual((code, kind), (200, "text/plain; version=0.0.4; charset=utf-8"))
        self.assertIn(("claim_witness_database_up", ()), parse(text))
        for path in ("/", "/healthz", "/v1/methods", "/metrics/x"):
            self.assertEqual(self.get_from(port, path)[0], 404, path)
        self.assertEqual(self.get_from(self.s.port, "/metrics")[0], 404)

    def test_the_port_setting(self):
        self.assertEqual(entry.metrics_port({}), 2112)
        self.assertEqual(entry.metrics_port({"WITNESS_METRICS_PORT": " 9100 "}), 9100)
        self.assertIsNone(entry.metrics_port({"WITNESS_METRICS_PORT": "off"}))
        for bad in ("0", "-1", "65536", "http", "21 12"):
            with self.assertRaises(SystemExit, msg=bad):
                entry.metrics_port({"WITNESS_METRICS_PORT": bad})
        with self.assertRaises(SystemExit):  # the API's own port: /metrics would be where the bff reaches
            entry.metrics_port({"WITNESS_METRICS_PORT": "8080"})

    def test_a_taken_port_stops_the_start(self):
        srv = metrics.serve(self.s.witness, "127.0.0.1", 0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with self.assertRaises(SystemExit):
            metrics.serve(self.s.witness, "127.0.0.1", srv.server_address[1])


if __name__ == "__main__":
    unittest.main()
