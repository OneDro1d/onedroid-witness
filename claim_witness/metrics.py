"""GET /metrics in the Prometheus text format (README decision 283), standard library only.

It has its own port (WITNESS_METRICS_PORT, default 2112) and thread. The API's port never serves it: the bff reaches that one.
Every label comes from a fixed list, so a scrape holds no account, id, url, key or word of a claim, and a hostile path adds no
series: a path nobody serves is `other`. A private check counts under the outcome `private`: with few checks a day a count per
outcome could say how one of them ended.

What is counted lives in memory and starts at 0 with the process. What is measured (the ages, the batches, the signer) is read at
the scrape. A part that can't be read is left out and its `_up` is 0; the scrape itself answers.

The database is read on a thread of its own, for READ_S at most, and through a connection of its own: a hanging database is a
`database_up 0`, not a scrape without an answer, and a slow query of a request does not make the service look down."""
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__

SUBS = ("seal", "bundle", "shares", "keep", "takedown", "evidence", "graph", "unlist", "actions")  # api.REC_SUB
FIXED = ("/healthz", "/.well-known/witness.json", "/v1/admin/witness-keys", "/v1/admin/witness-keys/rotate", "/v1/agent-keys",
         "/v1/methods", "/v1/models", "/v1/observe", "/v1/price", "/v1/records", "/v1/seal-charges", "/v1/search", "/v1/witness")
_ID, _AK = r"[0-9a-f]{64}", r"ak_[0-9a-f]{32}"
PATTERNS = tuple((re.compile(p, re.ASCII), name) for p, name in (
    (rf"/v1/records/{_ID}", "/v1/records/{id}"),
    *((rf"/v1/records/{_ID}/{s}", f"/v1/records/{{id}}/{s}") for s in SUBS),
    (rf"/v1/records/{_ID}/evidence/{_ID}", "/v1/records/{id}/evidence/{sha256}"),
    (rf"/v1/records/{_ID}/shares/tok_[0-9a-f]{{16}}", "/v1/records/{id}/shares/{token_id}"),
    (rf"/v1/agent-keys/{_AK}", "/v1/agent-keys/{id}"),
    (rf"/v1/agent-keys/{_AK}/revoke", "/v1/agent-keys/{id}/revoke"),
    (rf"/v1/agent-keys/{_AK}/actions", "/v1/agent-keys/{id}/actions"),
    (r"/v1/jobs/[A-Za-z0-9_-]{1,64}", "/v1/jobs/{id}"),
    (r"/v1/key-lists/[0-9]{1,9}", "/v1/key-lists/{seq}"),
    (rf"/v1/observations/{_ID}", "/v1/observations/{id}"),
    (rf"/v1/observations/{_ID}/files/[A-Za-z0-9._-]{{1,64}}", "/v1/observations/{id}/files/{name}"),
    (r"/v1/browse/.*", "/v1/browse/{view}")))
ROUTE_NAMES = FIXED + tuple(name for _, name in PATTERNS)
OUTCOMES = ("SUPPORTED", "NOT_SUPPORTED", "CANNOT_WITNESS", "private")
LOOPS = ("sealer", "ndim", "tlog")
STEPS = ("notary", "tlog", "ndim", "charge")  # what a round keeps to itself when it fails: the round goes on
CALL_RESULTS = ("ok", "timeout", "model-unavailable", "wrong-shape", "no-content")  # judge.Backend's notes, None being ok
DAY = 86400
BUCKETS = (0.05, 0.25, 1, 5, 15, 60, 120, 300)  # seconds; a judged check may take WITNESS_JUDGE_DEADLINE_S, 120
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def route_of(path):
    """The route template of a request path without its query, or `other`."""
    if path in FIXED:
        return path
    return next((name for p, name in PATTERNS if p.fullmatch(path)), "other")


def _line(name, value, **labels):
    inner = ",".join(f'{k}="{v}"' for k, v in labels.items())  # every value is from a fixed list or a number: nothing to escape
    return f"{name}{{{inner}}} {value}" if inner else f"{name} {value}"


class Metrics:
    READ_S = 8  # below the scrape's own timeout (k8s/claim-metrics-*.yaml: 30 s, of which the signer may take 10)

    def __init__(self):
        self.lock = threading.Lock()
        self.requests, self.seconds, self.checks, self.loop_failures = {}, {}, {}, dict.fromkeys(LOOPS, 0)
        # what an alert reads is there at 0 from the start: Prometheus sees no increase in the first value of a series
        self.jobs, self.server_errors = dict.fromkeys(("500", "503"), 0), 0
        self.loop_ended, self.in_progress = {}, 0
        self.steps = {(s, r): 0 for s in STEPS for r in ("ok", "failed")}
        self.calls = dict.fromkeys(CALL_RESULTS, 0)
        self.reader = None

    @staticmethod
    def _add(counts, key):
        counts[key] = counts.get(key, 0) + 1

    def begin(self):
        with self.lock:
            self.in_progress += 1

    def request(self, verb, path, code, seconds, of_job=False):
        """One request the handler ended; code None: it ended without an answer. of_job: the answer is a job's, and job_failed
        counted its failure. /healthz answers 503 when the signer is down, which has its own number."""
        route = route_of(path)
        with self.lock:
            self.in_progress -= 1
            self.server_errors += (code is None or code >= 500) and not of_job and route != "/healthz"
            self._add(self.requests, (route, verb, "none" if code is None else str(int(code))))
            buckets, total = self.seconds.get(route, ([0] * (len(BUCKETS) + 1), 0.0))
            buckets[next((i for i, le in enumerate(BUCKETS) if seconds <= le), len(BUCKETS))] += 1
            self.seconds[route] = (buckets, total + seconds)

    def check(self, method_id, outcome, public):
        """One signed answer."""
        with self.lock:
            self._add(self.checks, (method_id, outcome if public else "private"))

    def job_failed(self, status):
        """One check that ended without a signed answer. Its request may have been answered before (202)."""
        with self.lock:
            self._add(self.jobs, str(int(status)))
            self.server_errors += status >= 500

    def loop(self, name, now, ok=True):
        """A background loop ended a round, or starts now: a loop that hangs ends none, and only the age of the last tells."""
        with self.lock:
            self.loop_ended[name] = int(now)
            self.loop_failures[name] += not ok

    def step(self, name, ok):
        """One notary answer, log entry, record copy or seal charge."""
        with self.lock:
            self.steps[(name, "ok" if ok else "failed")] += 1

    def model_call(self, note):
        """One model call on the witness's own key. A caller's own key is not counted: a bad one is not our outage."""
        with self.lock:
            self.calls["ok" if note is None else note if note in CALL_RESULTS else "model-unavailable"] += 1

    def _counted(self):
        with self.lock:
            requests, checks, jobs, server_errors = dict(self.requests), dict(self.checks), dict(self.jobs), self.server_errors
            seconds = {r: (list(b), t) for r, (b, t) in self.seconds.items()}
            failures, ended, in_progress = dict(self.loop_failures), dict(self.loop_ended), self.in_progress
            steps, calls = dict(self.steps), dict(self.calls)
        yield "claim_witness_requests_total", "counter", "Requests by route, verb and status code (none: no answer).", [
            ("", n, {"route": r, "verb": v, "code": c}) for (r, v, c), n in sorted(requests.items())]
        yield "claim_witness_requests_in_progress", "gauge", "Requests not answered yet.", [("", in_progress, {})]
        rows = []
        for route, (buckets, total) in sorted(seconds.items()):
            n = 0
            for le, count in zip((*BUCKETS, "+Inf"), buckets):
                n += count
                rows.append(("_bucket", n, {"route": route, "le": le}))
            rows += [("_sum", round(total, 6), {"route": route}), ("_count", n, {"route": route})]
        yield "claim_witness_request_seconds", "histogram", "Seconds from a request's first line to its answer.", rows
        yield "claim_witness_checks_total", "counter", "Signed answers by method and outcome (private: outcome not told).", [
            ("", n, {"method": m, "outcome": o}) for (m, o), n in sorted(checks.items())]
        yield "claim_witness_jobs_failed_total", "counter", "Checks that ended without a signed answer, by status.", [
            ("", n, {"status": s}) for s, n in sorted(jobs.items())]
        yield "claim_witness_server_errors_total", "counter", "Requests and checks that failed on the witness's side, each once.", [
            ("", server_errors, {})]
        yield "claim_witness_loop_failures_total", "counter", "Failed rounds of a background loop.", [
            ("", n, {"loop": name}) for name, n in failures.items()]
        yield "claim_witness_loop_last_round_timestamp_seconds", "gauge", "When a background loop last ended a round (or started).", [
            ("", t, {"loop": name}) for name, t in ended.items()]
        yield "claim_witness_background_results_total", "counter", "Notary answers, log entries, record copies and seal charges.", [
            ("", n, {"step": s, "result": r}) for (s, r), n in steps.items()]
        yield "claim_witness_model_calls_total", "counter", "Model calls on the witness's own key, by how they ended.", [
            ("", n, {"result": r}) for r, n in calls.items()]

    def _read(self, witness, now):
        """storage.watch_numbers, or None when it failed or took over READ_S. While one read runs no other is started: a second
        scrape waits for the same one."""
        from .sealer import TLOG_MAX_ATTEMPTS

        def work(box):
            try:
                box["out"] = witness.storage.watch_numbers(now - DAY, TLOG_MAX_ATTEMPTS)
            except Exception as e:  # noqa: BLE001 - whatever the database says, the scrape answers
                print(f"metrics: the database was not read ({type(e).__name__})", file=sys.stderr, flush=True)
        with self.lock:
            if self.reader is None or not self.reader[0].is_alive():
                box = {}
                self.reader = threading.Thread(target=work, args=(box,), daemon=True, name="metrics-read"), box
                self.reader[0].start()
            reader, box = self.reader
        reader.join(self.READ_S)
        return box.get("out")

    def _measured(self, witness):
        from . import tarball
        yield "claim_witness_build_info", "gauge", "The running version.", [
            ("", 1, {"version": __version__, "library": tarball.library_version()})]
        yield "claim_witness_signer_up", "gauge", "1 when the signer answers.", [("", int(witness.health()[0]), {})]
        now = witness.now()
        got = self._read(witness, now)
        yield "claim_witness_database_up", "gauge", "1 when the database answers in time.", [("", int(got is not None), {})]
        if got is None:
            return

        def age(at):
            return 0 if at is None else max(0, int(now - at))
        for name, text, value in (
                ("oldest_unsealed_age_seconds", "Age of the oldest signed payload in no batch, 0 when none waits.", age(got["oldest_unsealed_at"])),
                ("batches_waiting_for_anchor", "Closed batches without an anchor yet.", got["waiting"]),
                ("oldest_waiting_anchor_age_seconds", "Age of the oldest of them, 0 when none waits.", age(got["oldest_waiting_at"])),
                ("public_batches_unanchored_last_day", "Public batches closed without a notary in the last day.", got["unanchored"]),
                ("log_entries_given_up_last_day", "Batches of the last day whose log entry is no longer tried.", got["log_given_up"]),
                ("record_copies_failed", "Kept records whose copy failed and is not tried until a restart.", got["copies_failed"]),
                ("owner_chains_failed", "Owners whose chain could not be made and is not tried until a restart: their records wait.",
                 got["chains_failed"])):
            yield f"claim_witness_{name}", "gauge", text, [("", value, {})]

    def render(self, witness):
        out = []
        for part in (self._counted(), self._measured(witness)):
            for name, kind, text, rows in part:
                out += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
                out += [_line(name + suffix, value, **labels) for suffix, value, labels in rows]
        return "\n".join(out) + "\n"


def counted(metrics, do):
    """A handler's do_<verb>, counted: its status code is what send_response was given (Handler.answered)."""
    def run(handler):
        handler.answered, handler.of_job, start = None, False, time.perf_counter()
        metrics.begin()
        try:
            return do(handler)
        finally:
            metrics.request(handler.command, handler.path.split("?", 1)[0], handler.answered, time.perf_counter() - start, handler.of_job)
    return run


def serve(witness, host, port):
    """The /metrics server on its own daemon thread. SystemExit when the port can't be had: the service does not run unwatched."""
    class Handler(BaseHTTPRequestHandler):
        sys_version = ""
        server_version = "claim-witness"
        timeout = 30

        def log_message(self, fmt, *args):
            pass  # one scrape a minute is no news

        def do_GET(self):
            found = self.path.split("?", 1)[0] == "/metrics"
            body = witness.metrics.render(witness).encode("utf-8") if found else b"not found\n"
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", CONTENT_TYPE if found else "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    try:
        srv = Server((host, port), Handler)
    except OSError as e:
        raise SystemExit(f"WITNESS_METRICS_PORT: port {port} can't be opened ({e.strerror}); set another one, or `off`") from None
    threading.Thread(target=srv.serve_forever, daemon=True, name="metrics").start()
    return srv
