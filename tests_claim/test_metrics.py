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
from claim_witness import metrics, sealer, service
from tests_claim import test_judge_api as ja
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

    def test_a_request_that_fails_unexpectedly_counts_as_a_500(self):
        def broken():
            raise RuntimeError("boom")
        self.s.witness.methods_registry = broken
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(self.s.url("/v1/methods"), timeout=10)
        self.assertEqual(e.exception.code, 500)
        e.exception.close()
        self.assertEqual(self.value("claim_witness_requests_total", route="/v1/methods", verb="GET", code="500"), 1)
        self.assertEqual(self.value(self.ERRORS), 1)

    ERRORS = "claim_witness_server_errors_total"

    def test_the_counts_of_errors_are_there_at_0_from_the_start(self):
        """Prometheus sees no increase in the first value of a series: a burst right after the start would raise nothing."""
        self.assertEqual(self.value(self.ERRORS), 0)
        for status in ("500", "503"):
            self.assertEqual(self.value("claim_witness_jobs_failed_total", status=status), 0)

    def test_a_check_that_fails_within_the_wait_is_one_error(self):
        def broken(p):
            raise RuntimeError("boom")
        self.s.witness._witness = broken
        code, _, _ = self.s.witness_call(request(claim("match.exact"), [obj_item("submitted", b"x"), obj_item("target", b"x")]))
        self.assertEqual(code, 500)
        self.assertEqual(self.value("claim_witness_requests_total", route="/v1/witness", verb="POST", code="500"), 1)
        self.assertEqual(self.value(self.ERRORS), 1)

    def test_a_server_error_before_a_job_starts_is_one_error(self):
        def refuses(*a, **kw):
            raise service.WitnessError(503, "screening-unavailable", "x")
        self.s.witness.submit = refuses
        code, _, _ = self.s.witness_call(request(claim("match.exact"), [obj_item("submitted", b"x"), obj_item("target", b"x")]))
        self.assertEqual(code, 503)
        self.assertEqual(self.value(self.ERRORS), 1)

    def test_a_callers_mistake_and_the_health_page_are_no_server_errors(self):
        self.s.call("GET", "/v1/nothing")
        self.s.witness_call({"claim": "no claim"})
        self.s.witness.health = lambda: (False, {})
        self.assertEqual(self.s.call("GET", "/healthz", key=None)[0], 503)
        self.assertEqual(self.value(self.ERRORS), 0)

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

    def test_a_job_that_fails_after_its_request_was_answered_counts(self):
        go = threading.Event()

        def late(p):
            go.wait(20)
            raise RuntimeError("boom")
        self.s.witness._witness = late
        body = request(claim("match.exact"), [obj_item("submitted", b"x"), obj_item("target", b"x")], wait=0)
        code, out, _ = self.s.call("POST", "/v1/witness", body)
        self.assertEqual(code, 202, out)
        self.assertEqual(self.value("claim_witness_jobs_failed_total", status="500"), 0)
        go.set()
        for _ in range(500):
            if self.value("claim_witness_jobs_failed_total", status="500"):
                break
            time.sleep(0.01)
        self.assertEqual(self.value("claim_witness_jobs_failed_total", status="500"), 1)
        self.assertEqual(self.series("claim_witness_requests_total"), [{"route": "/v1/witness", "verb": "POST", "code": "202"}])  # no 5xx
        self.assertEqual(self.value(self.ERRORS), 1)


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

    def test_a_verb_nobody_serves_adds_no_series(self):
        before = set(self.seen())
        for verb in ("HEAD", "PUT", "PATCH", "OPTIONS", "Zbigniew", "GET2"):
            self.s.call(verb, "/v1/methods", key=None)
        self.assertEqual(set(self.seen()), before)

    def test_every_label_is_from_a_fixed_list(self):
        self.check()
        self.private_check()
        self.s.call("GET", "/healthz", key=None)
        self.s.call("GET", "/v1/browse/anything", key=None)
        allowed = {"route": set(metrics.ROUTE_NAMES) | {"other"}, "verb": {"GET", "POST", "DELETE"}, "code": None, "le": None,
                   "method": set(service.methods.METHODS), "outcome": set(metrics.OUTCOMES), "loop": set(metrics.LOOPS), "status": None,
                   "step": set(metrics.STEPS), "result": {"ok", "failed"} | set(metrics.CALL_RESULTS),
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

    def test_a_loop_says_when_a_round_last_ended_and_how_often_it_failed(self):
        last, bad = "claim_witness_loop_last_round_timestamp_seconds", "claim_witness_loop_failures_total"
        self.assertEqual(self.series(last), [])  # no loop runs yet
        self.run_loops(lambda: self.value(last, loop="sealer") == int(self.clock()) and self.value(last, loop="ndim") == int(self.clock()))
        self.assertEqual(self.value(bad, loop="sealer"), 0)
        self.assertIsNone(self.value(last, loop="tlog"))  # not configured, so never started

        def broken(*a, **kw):
            raise RuntimeError("boom")
        self.s.witness.sealer._close_due = broken
        self.s.witness.records.ndim_sync_all = broken
        self.clock.advance(1000)
        self.run_loops(lambda: self.value(bad, loop="sealer") >= 2 and self.value(bad, loop="ndim") >= 2)

    def test_a_loop_that_hangs_ends_no_round(self):
        """No failure is counted: only the age of the last round tells."""
        go, inside = threading.Event(), threading.Event()
        t0 = int(self.clock())

        def hang():
            inside.set()
            go.wait(20)
            return []
        self.s.witness.sealer._close_due = hang
        self.s.witness.sealer.start(poll_s=0.01)
        try:
            self.assertTrue(inside.wait(10))
            self.clock.advance(5000)
            time.sleep(0.2)
            self.assertEqual(self.value("claim_witness_loop_last_round_timestamp_seconds", loop="sealer"), t0)  # set when it started
            self.assertEqual(self.value("claim_witness_loop_failures_total", loop="sealer"), 0)
        finally:
            go.set()
            self.s.witness.sealer.stop()


class Swallowed(Base, unittest.TestCase):
    """What a background step keeps to itself: the round ends well, the step did not."""
    STEP = "claim_witness_background_results_total"

    def closed(self):
        self.check()
        self.clock.advance(3601)
        self.s.witness.sealer.tick()

    def test_a_notary_that_raises_or_answers_failed(self):
        def broken(*a, **kw):
            raise ConnectionError("refused")
        good, self.notary.seal = self.notary.seal, broken
        self.closed()
        n = self.value(self.STEP, step="notary", result="failed")
        self.assertGreaterEqual(n, 1)
        self.notary.seal = good
        self.notary.fail = True
        self.s.witness.sealer.tick()
        self.assertGreater(self.value(self.STEP, step="notary", result="failed"), n)
        self.assertEqual(self.value(self.STEP, step="notary", result="ok"), 0)
        self.notary.fail = False
        self.s.witness.sealer.tick()
        self.assertGreaterEqual(self.value(self.STEP, step="notary", result="ok"), 1)

    def test_a_missing_notary_leaves_batches_unanchored(self):
        name = "claim_witness_public_batches_unanchored_last_day"
        self.closed()
        self.assertEqual(self.value(name), 0)
        self.s.witness.cfg.notary = None
        self.closed()
        self.assertEqual(self.value(name), 1)
        self.assertEqual(self.value("claim_witness_batches_waiting_for_anchor"), 0)  # why this needs a number of its own
        self.clock.advance(86401)
        self.assertEqual(self.value(name), 0)

    def test_a_log_that_never_takes_an_entry_and_the_batches_given_up(self):
        class Refuses:
            def submit(self, *a):
                return {"state": "failed", "reason": "refused: 400"}
        self.s.witness.cfg.tlog = Refuses()
        self.closed()
        self.assertEqual(self.value(self.STEP, step="tlog", result="failed"), 1)
        self.assertEqual(self.value("claim_witness_log_entries_given_up_last_day"), 0)
        for _ in range(60):
            self.s.witness.sealer.tlog_tick()
        self.assertEqual(self.value("claim_witness_log_entries_given_up_last_day"), 1)

    def test_a_seal_charge_that_is_signed_and_one_that_is_not(self):
        self.s.witness.cfg.seal_charge = True
        good = sealer.seal_charge.charge_of
        self.addCleanup(setattr, sealer.seal_charge, "charge_of", good)
        sealer.seal_charge.charge_of = lambda b: {"credits": 1}

        def broken(*a):
            raise RuntimeError("no signer")
        self.s.witness.sealer._sign_charge = broken
        self.closed()
        failed = self.value(self.STEP, step="charge", result="failed")
        self.assertGreaterEqual(failed, 1)
        self.assertEqual(self.value(self.STEP, step="charge", result="ok"), 0)
        self.s.witness.sealer._sign_charge = lambda *a: {"payload": "", "signatures": []}
        self.s.witness.sealer.tick()  # the row kept its account, so it is tried again
        self.assertEqual(self.value(self.STEP, step="charge", result="ok"), failed)
        self.assertEqual(self.value(self.STEP, step="charge", result="failed"), failed)

    def test_a_record_copy_that_failed_for_good(self):
        from claim_witness import ndim
        self.keep(self.check())
        self.assertEqual(self.value("claim_witness_record_copies_failed"), 0)

        def refused(*a, **kw):
            raise ndim.ArmariumConfigError("403")
        self.s.witness.sealer.tick()  # makes the owner's chain
        self.arm.create_object = refused
        self.clock.advance(3601)
        self.s.witness.sealer.tick()
        self.assertEqual(self.value("claim_witness_record_copies_failed"), 1)
        self.assertGreaterEqual(self.value(self.STEP, step="ndim", result="failed"), 1)

    CHAINS = "claim_witness_owner_chains_failed"

    def chain_that(self, error):
        self.arm.create_claimant = error
        self.keep(self.check())
        self.clock.advance(3601)
        self.s.witness.sealer.tick()

    def test_an_owners_chain_that_is_refused(self):
        """The record stays `pending` for good, so only the chain tells."""
        from claim_witness import ndim
        self.assertEqual(self.value(self.CHAINS), 0)

        def refused(*a, **kw):
            raise ndim.ArmariumConfigError("403")
        self.chain_that(refused)
        self.assertEqual(self.value(self.CHAINS), 1)
        self.assertEqual(self.value(self.STEP, step="ndim", result="failed"), 1)
        self.assertEqual(self.value("claim_witness_record_copies_failed"), 0)

    def test_an_owners_chain_that_is_never_reached(self):
        from claim_witness import ndim

        def unreachable(*a, **kw):
            raise ndim.ArmariumError("unreachable")
        self.chain_that(unreachable)
        self.assertEqual(self.value(self.STEP, step="ndim", result="failed"), 1)
        self.assertEqual(self.value(self.CHAINS), 0)  # it is tried again
        self.s.witness.records.ndim_sync_all()  # backing off: nothing is tried, so nothing is counted
        self.assertEqual(self.value(self.STEP, step="ndim", result="failed"), 1)
        for _ in range(ndim.MAX_ATTEMPTS):
            self.clock.advance(ndim.BACKOFF_MAX_S + 1)
            self.s.witness.records.ndim_sync_all()
        self.assertEqual(self.value(self.STEP, step="ndim", result="failed"), ndim.MAX_ATTEMPTS)
        self.assertEqual(self.value(self.CHAINS), 1)

    def test_an_owners_chain_that_is_made_counts_as_ok(self):
        self.assertEqual(self.value(self.STEP, step="ndim", result="ok"), 0)
        self.keep(self.check())
        self.s.witness.sealer.tick()
        self.s.witness.records.ndim_sync = lambda rid: None  # the chain alone, not the record's own step
        self.clock.advance(3601)
        self.s.witness.sealer.tick()
        self.assertEqual(self.value(self.STEP, step="ndim", result="ok"), 1)
        self.assertEqual(self.value(self.CHAINS), 0)


class ModelCalls(unittest.TestCase):
    NAME = "claim_witness_model_calls_total"

    def setUp(self):
        self.j = ja.Base("run")
        self.j.setUp()
        self.addCleanup(self.j.tearDown)

    def counts(self):
        seen = parse(self.j.s.witness.metrics.render(self.j.s.witness))
        return {dict(labels)["result"]: n for (name, labels), n in seen.items() if name == self.NAME and n}

    def test_an_answer_and_a_model_that_does_not_answer(self):
        self.j.script(ja.supports())
        self.j.s.witness_call(ja.judge_request())
        self.assertEqual(self.counts(), {"ok": 1})
        for m in self.j.models:
            self.j.fake.script(m["id"], ja.fm.status(402))
        self.j.s.witness_call(ja.judge_request("The Model X widget has a warranty."))
        self.assertGreaterEqual(self.counts().get("model-unavailable", 0), 1)
        self.assertEqual(self.counts()["ok"], 1)

    def test_a_call_on_the_callers_own_key_is_not_counted(self):
        backend = self.j.s.witness.cfg.judge.backend
        spec = self.j.s.witness.cfg.judge.models[0]
        self.j.fake.script(spec.id, ja.supports())
        backend.chat(spec, "system", "user", api_key="own-key-0123456789")
        self.assertEqual(self.counts(), {})
        backend.chat(spec, "system", "user")
        self.assertEqual(sum(self.counts().values()), 1)


class Down(Base, unittest.TestCase):
    def test_a_scrape_answers_while_the_database_is_down(self):
        def broken(*a, **kw):
            raise RuntimeError("connection refused at 10.0.0.1")
        self.s.storage.watch_numbers = broken
        seen = self.seen()
        self.assertEqual(seen[("claim_witness_database_up", ())], 0)
        self.assertNotIn(("claim_witness_oldest_unsealed_age_seconds", ()), seen)
        self.assertEqual(seen[("claim_witness_signer_up", ())], 1)
        self.assertNotIn("10.0.0.1", self.s.witness.metrics.render(self.s.witness))

    def test_a_scrape_answers_while_the_database_hangs(self):
        go = threading.Event()
        self.addCleanup(go.set)
        self.s.storage.watch_numbers = lambda *a: go.wait(30)
        self.s.witness.metrics.READ_S = 0.2
        for _ in range(3):  # and no thread is added per scrape
            t = time.monotonic()
            self.assertEqual(self.value("claim_witness_database_up"), 0)
            self.assertLess(time.monotonic() - t, 3)
        self.assertEqual(sum(t.name == "metrics-read" for t in threading.enumerate()), 1)

    def test_two_scrapes_at_the_same_moment_both_see_the_database(self):
        good, inside, go = self.s.storage.watch_numbers, threading.Event(), threading.Event()
        reads, texts = [], []

        def slow(*a):
            reads.append(1)
            inside.set()
            go.wait(20)
            return good(*a)
        self.s.storage.watch_numbers = slow
        ts = [threading.Thread(target=lambda: texts.append(self.s.witness.metrics.render(self.s.witness)), daemon=True) for _ in (0, 1)]
        ts[0].start()
        self.assertTrue(inside.wait(10))
        ts[1].start()
        time.sleep(0.3)  # the second one is waiting now
        go.set()
        for t in ts:
            t.join(10)
        self.assertEqual([parse(x)[("claim_witness_database_up", ())] for x in texts], [1, 1])
        self.assertEqual(len(reads), 1)  # one read served both

    def test_a_scrape_does_not_wait_for_the_requests_database_lock(self):
        with self.s.storage.lock:  # a slow query of a request holds it; Postgres: a connection of its own (test_metrics_pg.py)
            seen = {}
            t = threading.Thread(target=lambda: seen.update(self.seen()), daemon=True)
            self.s.witness.metrics.READ_S = 0.2
            t.start()
            t.join(10)
        self.assertIn(("claim_witness_signer_up", ()), seen)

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
