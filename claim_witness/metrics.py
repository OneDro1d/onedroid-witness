"""GET /metrics in the Prometheus text format (README decision 283), standard library only.

It has its own port (WITNESS_METRICS_PORT, default 2112) and thread. The API's port never serves it: the bff reaches that one.
Every label comes from a fixed list, so a scrape holds no account, id, url, key or word of a claim, and a hostile path adds no
series: a path nobody serves is `other`. A private check counts under the outcome `private`: with few checks a day a count per
outcome could say how one of them ended.

What is counted lives in memory and starts at 0 with the process. What is measured (the ages, the batches, the signer) is read at
the scrape. A part that can't be read is left out and its `_up` is 0; the scrape itself answers."""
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
    def __init__(self):
        self.lock = threading.Lock()
        self.requests, self.seconds, self.checks, self.jobs, self.loop_failures = {}, {}, {}, {}, dict.fromkeys(LOOPS, 0)
        self.loop_success, self.in_progress = {}, 0

    @staticmethod
    def _add(counts, key):
        counts[key] = counts.get(key, 0) + 1

    def begin(self):
        with self.lock:
            self.in_progress += 1

    def request(self, verb, path, code, seconds):
        """One request the handler ended; code None: it ended without an answer."""
        route = route_of(path)
        with self.lock:
            self.in_progress -= 1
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

    def loop(self, name, now=None):
        """One round of a background loop: `now` when it succeeded, None when it failed."""
        with self.lock:
            if now is None:
                self.loop_failures[name] += 1
            else:
                self.loop_success[name] = int(now)

    def _counted(self):
        with self.lock:
            requests, checks, jobs = dict(self.requests), dict(self.checks), dict(self.jobs)
            seconds = {r: (list(b), t) for r, (b, t) in self.seconds.items()}
            failures, success, in_progress = dict(self.loop_failures), dict(self.loop_success), self.in_progress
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
        yield "claim_witness_loop_failures_total", "counter", "Failed rounds of a background loop.", [
            ("", n, {"loop": name}) for name, n in failures.items()]
        yield "claim_witness_loop_last_success_timestamp_seconds", "gauge", "When a background loop last ended a round well.", [
            ("", t, {"loop": name}) for name, t in success.items()]

    @staticmethod
    def _measured(witness):
        from . import tarball
        yield "claim_witness_build_info", "gauge", "The running version.", [
            ("", 1, {"version": __version__, "library": tarball.library_version()})]
        yield "claim_witness_signer_up", "gauge", "1 when the signer answers.", [("", int(witness.health()[0]), {})]
        try:
            now = witness.now()
            oldest = [rows[0]["at"] for rows in (witness.storage.pending_leaves(1, tier=t) for t in ("public", "own")) if rows]
            waiting = [b["created_at"] for b in witness.storage.batches("pending")]
        except Exception as e:  # noqa: BLE001 - whatever the database says, the scrape answers
            print(f"metrics: the database was not read ({type(e).__name__})", file=sys.stderr, flush=True)
            yield "claim_witness_database_up", "gauge", "1 when the database answers.", [("", 0, {})]
            return
        yield "claim_witness_database_up", "gauge", "1 when the database answers.", [("", 1, {})]
        yield "claim_witness_oldest_unsealed_age_seconds", "gauge", "Age of the oldest signed payload in no batch, 0 when none waits.", [
            ("", max(0, int(now - min(oldest))) if oldest else 0, {})]
        yield "claim_witness_batches_waiting_for_anchor", "gauge", "Closed batches without an anchor yet.", [("", len(waiting), {})]
        yield "claim_witness_oldest_waiting_anchor_age_seconds", "gauge", "Age of the oldest of them, 0 when none waits.", [
            ("", max(0, int(now - min(waiting))) if waiting else 0, {})]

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
        handler.answered, start = None, time.perf_counter()
        metrics.begin()
        try:
            return do(handler)
        finally:
            metrics.request(handler.command, handler.path.split("?", 1)[0], handler.answered, time.perf_counter() - start)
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
