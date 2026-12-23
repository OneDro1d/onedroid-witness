"""Decision 280: large evidence is read in a process of its own, with a hard limit on memory and time.

- the same answer as in the service, for every method it covers;
- a file that needs more is refused 413 too-costly: nothing signed, and the service's own memory does not move;
- one large file per account at a time (429 large-file-busy); small checks go on meanwhile."""
import threading
import time
import unittest

from claim_witness import guarded, methods
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, request, sha

N = 20 << 20
LARGE = [(b"x" * (guarded.SMALL + 1), "text/plain")]


def obj(slot, data, media_type="text/plain"):
    data = data.encode() if isinstance(data, str) else data
    return {slot: {"slot": slot, "kind": "object", "data": data, "sha256": sha(data), "media_type": media_type, "name": "x"}}


def rss_mb():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * 4 // 1024


PAGE = "<p>Sales rose 5% in May.</p>\n" * 12000
CASES = (
    ("tests.pass", {}, obj("log", "<testsuite>" + '<testcase name="a"/>' * 20000 + "</testsuite>")),
    ("tests.pass", {}, obj("log", "<testsuite>" + '<testcase name="a"><failure/></testcase>' * 9000 + "</testsuite>")),
    ("tests.pass", {}, obj("log", b"\xff" * 400000)),
    ("compute.figure", {"operation": "sum", "stated": "300,000", "columns": ["v"]}, obj("table", "v\n" + "1\n" * 300000, "text/csv")),
    ("claim.matches-quote", {"claim": "Sales rose 5%.", "quote": "Sales rose"}, obj("source", PAGE, "text/html")),
    ("quote.in-source", {"quote": "rose 5% in May"}, obj("source", PAGE, "text/html")),
    ("quote.in-source", {"quote": "fell “5%”"}, obj("source", PAGE, "text/html")),
)


class SameAnswer(unittest.TestCase):
    def test_every_covered_method_answers_as_in_the_service(self):
        g = guarded.Guard()
        for mid, params, ev in CASES:
            with self.subTest(mid):
                self.assertGreater(guarded.size_of(ev), guarded.SMALL)
                a, b = methods.run(mid, params, ev), g.run("acct", mid, params, ev)
                self.assertEqual((a.finding, a.reason, a.detail, a.vars, a.failing_tests),
                                 (b.finding, b.reason, b.detail, b.vars, b.failing_tests))

    def test_a_small_check_starts_no_process(self):
        g = guarded.Guard()
        g._spawn = lambda job: self.fail("started a process")
        self.assertEqual(g.run("acct", "quote.in-source", {"quote": "b"}, obj("source", "a b c")).finding, "quote-found")

    def test_files_of_an_observation_count(self):
        self.assertEqual(guarded.size_of({"page": {"files": {"response.body": b"12", "text.canonical.txt": b"345", "screenshot.png": b"6789"}}, "s": {"data": b"6"}}), 6)

    def test_a_method_that_raises_is_not_called_too_costly(self):
        with self.assertRaises(guarded.Failed) as e:
            guarded.Guard().run("acct", "compute.figure", {"operation": "sum"}, obj("table", "v\n" + "1\n" * 300000))
        self.assertEqual(str(e.exception), "KeyError")


class Limits(unittest.TestCase):
    def costly(self, g, mid, params, ev):
        before = rss_mb()
        with self.assertRaises(guarded.TooCostly):
            g.run("acct", mid, params, ev)
        self.assertLess(rss_mb() - before, 100)
        self.assertEqual(g.accounts, set())
        self.assertFalse(g.one.locked())

    def test_memory(self):
        g = guarded.Guard()
        self.costly(g, "compute.figure", {"operation": "sum", "stated": "3", "columns": ["v"]}, obj("table", "v\n" + "1\n" * (N // 2 - 2)))
        self.costly(g, "quote.in-source", {"quote": "none"},
                    obj("source", "<p " + "".join("a%d=1 " % i for i in range(N // 10)) + ">x", "text/html"))

    def test_time(self):
        ev = obj("source", "<p>x" * (N // 4), "text/html")
        for g in (guarded.Guard(cpu_s=1), guarded.Guard(wall_s=1)):
            start = time.monotonic()
            self.costly(g, "quote.in-source", {"quote": "none"}, ev)
            self.assertLess(time.monotonic() - start, 10)

    def test_one_large_file_per_account_and_one_in_all(self):
        g, inside, go = guarded.Guard(wait_s=0.2), threading.Event(), threading.Event()

        def slow(job):
            inside.set()
            go.wait(10)
            return {}
        g._spawn = slow
        t = threading.Thread(target=g.prepare, args=("a", "s", True, LARGE))
        t.start()
        self.assertTrue(inside.wait(5))
        with self.assertRaises(guarded.Busy):  # the same account: at once
            g.prepare("a", "s", True, LARGE)
        with self.assertRaises(guarded.Busy):  # another account: after the wait
            g.prepare("b", "s", True, LARGE)
        self.assertEqual(g.run("a", "quote.in-source", {"quote": "b"}, obj("source", "a b c")).finding, "quote-found")
        go.set()
        t.join()
        g.prepare("b", "s", True, LARGE)
        self.assertEqual(g.accounts, set())


class ThroughTheApi(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack()
        self.addCleanup(self.s.close)

    def body(self, data, method="quote.in-source", params=None, slot="source"):
        return request(claim(method, params or {"quote": "Sales rose"}, True), [obj_item(slot, data, "text/html", "x.html")])

    def test_a_large_file_is_answered_and_signed(self):
        code, out, _ = self.s.witness_call(self.body(PAGE.encode()))
        self.assertEqual(code, 200, out)
        self.assertEqual(h.payload_of(out["envelope"])["predicate"]["outcome"], "SUPPORTED")

    def test_a_refusal_signs_nothing(self):
        self.s.witness.guard = guarded.Guard(cpu_s=1)
        before = self.s.log_count()
        code, out, _ = self.s.witness_call(self.body(b"<p>x" * (2 << 20)))
        self.assertEqual((code, out["error"]), (413, "too-costly"), out)
        self.assertEqual(self.s.log_count(), before)

    def test_busy_is_a_429(self):
        def busy(*a):
            raise guarded.Busy
        self.s.witness.guard.run = busy
        code, out, _ = self.s.witness_call(self.body(PAGE.encode()))
        self.assertEqual((code, out["error"]), (429, "large-file-busy"), out)


if __name__ == "__main__":
    unittest.main()
