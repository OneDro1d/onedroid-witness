"""Reading large evidence in a process of its own (README decision 280).

A method's readers are pure Python: a file of the largest size the API takes can need many times its size in memory, and hold
the interpreter while it is read. The service has one container, and one process over the container's limit ends all of it. So
evidence over SMALL bytes is read in a child process with a hard limit on its memory and its processor time; the service keeps
answering meanwhile, and a file that needs more is refused (413 too-costly) with nothing signed and nothing charged. The method
code is the same in the child, so a check that ends there gives the same answer as in the service.

One large file is read at a time (the memory is counted once in the container's limit), and one account has at most one in
hand, so an account cannot take every worker (429 large-file-busy)."""
import contextlib
import json
import pathlib
import pickle
import subprocess
import sys
import threading

SMALL = 256 << 10  # bytes of evidence read in the service itself. The slowest small input known: 49,000 bytes made for it keep
# claim.matches-quote busy for 12 s of processor time, up to its own work limit (too-large); the service answers meanwhile
FREE = 32 << 10  # bytes of judge.supports evidence prepared without waiting for another preparation in the service
MEMORY = 448 << 20  # address space of the child, the interpreter included
CPU_S = 30
WALL_S = 60  # the container has one processor, shared with the service
WAIT_S = 60  # for another account's large file to end
ANSWER = 3 << 20  # bytes of the child's answer, less the text for a model (judge_supports.MAX_INPUT_TOKENS bounds that, at 6.5 MB).
# More is a list, such as every place where a short claim stands in a text that repeats it, and it would go into the record.
# The same limit holds for a preparation made in the service itself: a claim of one word in 256 KiB of it is a list of 6 MB
READ = ("response.body", "rendered.html", "text.canonical.txt")  # the files of an observation the METHODS read
PARSED = ("response.body", "text.canonical.txt")  # and those they parse: of rendered.html only the head and the hash are read
JUDGE_READS = ("text.canonical.txt", "hidden-nodes.json")  # what judge.supports reads of one; its screenshot is no text
METHODS = ("tests.pass", "compute.figure", "claim.matches-quote", "quote.in-source", "match.text")
ROOT = str(pathlib.Path(__file__).resolve().parent.parent)
NOT_TEXT = "not-text"
CODE = ("import resource as r, sys; m, c = int(sys.argv[1]), int(sys.argv[2]); r.setrlimit(r.RLIMIT_CORE, (0, 0)); "
        "r.setrlimit(r.RLIMIT_AS, (m, m)); r.setrlimit(r.RLIMIT_CPU, (c, c)); sys.path.insert(0, sys.argv[3]); "
        "from claim_witness.guarded import child; child()")


class TooCostly(Exception):
    """The evidence needs more memory or time than one check gets."""


class Busy(Exception):
    """The account already has a large file in hand, or the wait for another account's was too long."""


class Failed(Exception):
    """The method raised in the child; the message is the exception's type name."""


def size_of(evidence):
    """Bytes of evidence a method would parse."""
    n = 0
    for e in evidence.values():
        n += len(e.get("data") or b"")
        n += sum(len(b) for name, b in (e.get("files") or {}).items() if name in PARSED)
    return n


def judged_size(entries):
    """Bytes of judge.supports' evidence entries (judge.item_of), all together."""
    return sum(sum(len(e["files"].get(k) or b"") for k in JUDGE_READS) if isinstance(e, dict) else len(e[0]) for e in entries)


class Guard:
    def __init__(self, small=SMALL, memory=MEMORY, cpu_s=CPU_S, wall_s=WALL_S, wait_s=WAIT_S):
        self.small, self.memory, self.cpu_s, self.wall_s, self.wait_s = small, memory, cpu_s, wall_s, wait_s
        self.one = threading.Lock()
        self.here = threading.Lock()  # one preparation of evidence over FREE at a time in the service itself: eight at once held
        # eight times the memory. Up to FREE it does not wait, so a short text is not held up by the longer ones of others
        self.accounts, self.accounts_lock = set(), threading.Lock()

    def run(self, account, method_id, params, evidence):
        """methods.run, in the child when the evidence is large."""
        from . import methods
        if method_id not in METHODS or size_of(evidence) <= self.small:
            return methods.run(method_id, params, evidence)
        evidence = {s: dict(e, files={k: b for k, b in e["files"].items() if k in READ}) if e.get("files") else e
                    for s, e in evidence.items()}
        out = self._child(account, ("run", method_id, params, evidence))
        res = methods.Result(out["finding"], out["detail"], out["vars"], reason=out["reason"], failing_tests=out["failing_tests"])
        return res

    def large(self, entries):
        """Whether judge.supports' evidence entries (judge.item_of), all together, are read in the child."""
        return judged_size(entries) > self.small

    def prepare(self, account, statement, assertion, entries):
        """judge.prepare: everything done to the evidence before a model is asked, in the child when it is large. The child
        gives the same answer, less what nothing uses: the hidden text (it only makes flags), and with a stop the input and
        the items."""
        if not self.large(entries):
            from . import judge
            with self.here if judged_size(entries) > FREE else contextlib.nullcontext():
                out = judge.prepare(statement, assertion, entries)
                if _too_long(out):
                    raise TooCostly
                return out
        entries = [dict(e, files={k: e["files"][k] for k in JUDGE_READS if k in e["files"]}) if isinstance(e, dict)
                   else (bytes(e[0]), e[1]) for e in entries]
        try:
            return self._child(account, ("prepare", statement, assertion, entries))
        except Failed as e:
            if str(e) == NOT_TEXT:
                raise ValueError("not UTF-8 text") from None
            raise

    def _child(self, account, job):
        with self.accounts_lock:
            if account in self.accounts:
                raise Busy
            self.accounts.add(account)
        try:
            if not self.one.acquire(timeout=self.wait_s):
                raise Busy
            try:
                return self._spawn(job)
            finally:
                self.one.release()
        finally:
            with self.accounts_lock:
                self.accounts.discard(account)

    def _spawn(self, job):
        try:
            done = subprocess.run([sys.executable, "-I", "-c", CODE, str(self.memory), str(self.cpu_s), ROOT],
                                  input=pickle.dumps(job, protocol=pickle.HIGHEST_PROTOCOL), stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=self.wall_s, check=False, env={})
        except subprocess.TimeoutExpired:
            raise TooCostly from None
        # an answer over ANSWER: exit 3 from child(), which then writes none of it. Out of memory: the same, or a signal or an exit without an answer when even that needed memory; out of
        # processor time: SIGXCPU or SIGKILL
        if done.returncode != 0:
            raise TooCostly
        try:
            out = json.loads(done.stdout)
        except ValueError:
            raise TooCostly from None
        if "raised" in out:
            raise Failed(out["raised"])
        return out


def _prepared(statement, assertion, entries):
    from . import judge
    items = []
    entries.reverse()
    try:
        while entries:  # each entry's bytes are let go once read
            items.append(judge.item_of(entries.pop()))
    except ValueError:
        return {"raised": NOT_TEXT}
    out = judge.js.prepare(statement, assertion, items)
    if out["stop"] is not None:
        return dict(out, input="", items=[])
    return dict(out, items=[{"visible": i["visible"]} for i in out["items"]])


def _json(v):
    return json.dumps(v, ensure_ascii=False).encode("utf-8", "surrogatepass")


def _too_long(out):
    return len(_json({k: v for k, v in out.items() if k not in ("input", "items")})) > ANSWER


def child():
    """The child's whole life: one job on stdin (pickled by _spawn, never by a caller), one JSON answer on stdout."""
    try:
        try:
            op, method_id, params, evidence = pickle.load(sys.stdin.buffer)
            if op == "prepare":
                out = _prepared(method_id, params, evidence)
            else:
                from . import methods
                r = methods.run(method_id, params, evidence)
                out = {"finding": r.finding, "detail": r.detail, "vars": r.vars, "reason": r.reason, "failing_tests": r.failing_tests}
        except MemoryError:
            raise
        except Exception as e:  # noqa: BLE001 - the service answers it as it answers any method that raised
            out = {"raised": type(e).__name__}
        if _too_long(out):
            sys.exit(3)
        sys.stdout.buffer.write(_json(out))
        sys.stdout.flush()
    except MemoryError:
        sys.exit(3)
