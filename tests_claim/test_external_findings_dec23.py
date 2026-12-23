"""An outside tester's second round (23 Dec 2026, private checks on prod, forwarded by Michal): three more false SUPPORTED
results, all of one class: a report or a figure that contradicts itself was read from one side only. tests.pass 1.2.0,
compute.figure 1.3.0, claim.matches-quote 1.1.0, library 1.36.0, README decision 279.

a. Jest JSON: numFailedTests 0 while testResults holds a failed test. The totals are now compared with the listed tests.
b. pytest summary: a FAILED line while the last line says "2 passed". A log whose lines or earlier summaries report a failure
   the last summary does not is no finding (captured output can hold such a line, so it is not called a failure either).
c. compute.figure: 3.5 stated as 3 with decimals 0 matched, as anything within half a unit, inclusive, did. A tie now matches
   only the half-up (away from zero) and the half-even result.
Found by us in the same class: a go test -json test that starts and never ends, or whose own output says --- FAIL, is no pass;
claim.matches-quote had c's rule too ("3%" kept "3.5%").
The honest reports below are what the real runners printed (jest 30, vitest 4, pytest 9, go), shortened."""
import json
import time
import unittest

from claim_witness import methods
from tests_claim import test_verify as tv
from tests_claim.helpers import sha


def log(data, media_type="text/plain"):
    data = data.encode() if isinstance(data, str) else data
    return methods.run("tests.pass", {}, {"log": {"slot": "log", "kind": "object", "sha256": sha(data),
                                                     "media_type": media_type, "name": "x", "data": data}})


def figure(stated, cells, operation="sum", **params):
    csv = ("v\n" + "\n".join(cells) + "\n").encode()
    return methods.run("compute.figure", {"operation": operation, "stated": stated, "columns": ["v"], **params},
                       {"table": {"slot": "table", "kind": "object", "sha256": sha(csv), "media_type": "text/csv",
                                  "name": "t.csv", "data": csv}})


def quote(claim_text, passage):
    data = passage.encode()
    return methods.run("claim.matches-quote", {"claim": claim_text, "quote": passage},
                       {"source": {"slot": "source", "kind": "object", "sha256": sha(data), "media_type": "text/plain",
                                   "name": "s.txt", "data": data}})


def jest(statuses, suite="passed", **totals):
    """A Jest report whose totals agree with the listed tests unless overridden."""
    doc = {"numTotalTests": len(statuses), "numPassedTests": statuses.count("passed"),
           "numFailedTests": statuses.count("failed"), "numPendingTests": statuses.count("pending") + statuses.count("skipped"),
           "numTodoTests": statuses.count("todo"), "numFailedTestSuites": 0, "numRuntimeErrorTestSuites": 0, "success": True,
           "testResults": [{"name": "/r/a.test.js", "status": suite,
                            "assertionResults": [{"fullName": f"t{i}", "status": s} for i, s in enumerate(statuses)]}]}
    doc.update(totals)
    return json.dumps(doc)


def no_finding(case, r):
    case.assertEqual((r.finding, r.reason, r.detail.get("totals")), (None, "unreadable", "inconsistent"), r.detail)


class AJest(unittest.TestCase):
    def test_a_listed_failed_test_is_a_failure_whatever_the_totals_say(self):  # the tester's record 4db84fd5
        r = log(jest(["passed", "failed"], numPassedTests=2, numFailedTests=0))
        self.assertEqual((r.finding, r.detail["failed"], r.failing_tests), ("tests-failed", 1, ["t1"]))
        self.assertEqual((r.detail["tests"], r.detail["passed"]), (2, 1))

    def test_declared_failures_the_list_does_not_show_are_still_failures(self):
        r = log(jest(["passed"], numTotalTests=2, numFailedTests=1))
        self.assertEqual((r.finding, r.detail["failed"]), ("tests-failed", 1))

    def test_a_suite_that_failed_to_run_is_a_failure(self):
        for doc in (jest(["passed"], suite="failed"), jest(["passed"], numFailedTestSuites=1),
                    jest(["passed"], numRuntimeErrorTestSuites=1)):
            r = log(doc)
            self.assertEqual((r.finding, r.detail["errors"]), ("tests-failed", 1), doc)

    def test_totals_the_list_does_not_hold_give_no_finding(self):
        no_finding(self, log(jest(["passed"], numTotalTests=528, numPassedTests=528)))
        no_finding(self, log(jest([], numTotalTests=2, numPassedTests=2)))
        no_finding(self, log(jest(["passed"], numTotalTests=5)))
        no_finding(self, log(jest(["pending", "passed"], numPassedTests=0, numPendingTests=2)))

    def test_an_unsuccessful_run_with_no_failed_test_gives_no_finding(self):
        no_finding(self, log(jest(["passed"], success=False)))

    def test_honest_reports_stand(self):
        for suite, statuses in (("focused", ["passed", "pending", "todo", "passed"]),  # jest 30
                                ("passed", ["passed", "skipped", "todo", "passed"])):  # vitest 4
            r = log(jest(statuses, suite=suite))
            self.assertEqual((r.finding, r.detail["tests"], r.detail["skipped"]), ("tests-passed", 2, 2))
        self.assertEqual(log(jest(["pending"])).finding, "tests-failed")  # nothing ran

    def test_a_runner_that_counts_skipped_tests_as_passed_stands_on_the_tests_that_ran(self):
        r = log(jest(["passed", "skipped"], numPassedTests=2, numPendingTests=0))
        self.assertEqual((r.finding, r.detail["passed"], r.detail["skipped"]), ("tests-passed", 1, 1))
        self.assertEqual(log(jest(["skipped"], numPassedTests=1, numPendingTests=0)).finding, "tests-failed")


FINAL = "============================== 2 passed in 0.02s ==============================="

PYTEST_OK = """============================= test session starts ==============================
collected 4 items

test_ok.py ..sx                                                          [100%]

----------------------------- Captured stdout call -----------------------------
ERROR in the captured output is not a failure
FAILED to reach the cache, retrying
------------------------------ Captured log call -------------------------------
ERROR    app.db:test_ok.py:5 lost connection
=========================== short test summary info ============================
PASSED test_ok.py::test_a
PASSED test_ok.py::test_b
SKIPPED [1] test_ok.py:8: unconditional skip
XFAIL test_ok.py::test_d
=================== 2 passed, 1 skipped, 1 xfailed in 0.03s ====================
"""


class BPytest(unittest.TestCase):
    def test_a_failed_line_the_last_summary_does_not_count_gives_no_finding(self):  # the tester's record f73fe2f8
        no_finding(self, log("FAILED tests/test_a.py::test_x - assert 0\n" + FINAL + "\n"))

    def test_an_error_line_too_with_a_test_or_only_a_file(self):
        no_finding(self, log("ERROR tests/test_a.py::test_x - boom\n" + FINAL + "\n"))
        no_finding(self, log("ERROR tests/test_a.py - ImportError: no module\n" + FINAL + "\n"))
        no_finding(self, log("ERROR tests/test_a.py\n" + FINAL + "\n"))

    def test_an_earlier_run_that_failed_is_not_hidden_by_a_later_pass(self):
        no_finding(self, log("=== 1 failed, 1 passed in 0.02s ===\n" + FINAL + "\n"))
        no_finding(self, log("=== 1 passed, 1 error in 0.02s ===\n" + FINAL + "\n"))

    def test_a_last_summary_with_failures_is_a_failure_as_before(self):
        r = log(FINAL + "\nFAILED t.py::test_c - assert 1 == 2\n=== 1 failed, 2 passed in 0.12s ===\n")
        self.assertEqual((r.finding, r.failing_tests), ("tests-failed", ["t.py::test_c"]))

    def test_two_passing_runs_and_an_honest_log_stand(self):
        self.assertEqual(log(FINAL + "\n" + FINAL + "\n").finding, "tests-passed")
        r = log(PYTEST_OK)
        self.assertEqual((r.finding, r.detail["tests"], r.detail["skipped"]), ("tests-passed", 2, 2), r.detail)


def go(*events):
    return "".join(json.dumps(dict({"Package": "example.com/s"}, **e)) + "\n" for e in events)


class SameClassGo(unittest.TestCase):
    A = ({"Action": "run", "Test": "TestA"}, {"Action": "pass", "Test": "TestA"})
    END = {"Action": "pass"}

    def test_a_test_that_starts_and_never_ends_gives_no_finding(self):
        no_finding(self, log(go(*self.A, {"Action": "run", "Test": "TestB"}, self.END)))

    def test_a_package_that_starts_and_never_ends_gives_no_finding(self):
        no_finding(self, log(go({"Action": "start"}, *self.A)))

    def test_a_test_whose_own_output_says_fail_is_no_pass(self):
        no_finding(self, log(go(self.A[0], {"Action": "output", "Test": "TestA", "Output": "--- FAIL: TestA (0.00s)\n"},
                                self.A[1], self.END)))

    def test_honest_logs_stand(self):
        sub = ({"Action": "run", "Test": "TestA/one"}, {"Action": "pause", "Test": "TestA/one"},
               {"Action": "cont", "Test": "TestA/one"}, {"Action": "pass", "Test": "TestA/one"})
        skip = ({"Action": "run", "Test": "TestB"}, {"Action": "skip", "Test": "TestB"})
        r = log(go({"Action": "start"}, self.A[0], *sub, self.A[1], *skip, *self.A, self.END))
        self.assertEqual((r.finding, r.detail["passed"], r.detail["skipped"]), ("tests-passed", 3, 1))
        self.assertEqual(log(go(*self.A)).finding, "tests-passed")  # no package events at all, as before
        printed = {"Action": "output", "Test": "TestA", "Output": "    --- FAIL: TestOther (0.00s)\n"}
        self.assertEqual(log(go(self.A[0], printed, self.A[1], self.END)).finding, "tests-passed")

    def test_a_failure_stays_a_failure_when_the_log_is_cut(self):
        r = log(go({"Action": "start"}, {"Action": "run", "Test": "TestA"}, {"Action": "fail", "Test": "TestA"}))
        self.assertEqual(r.finding, "tests-failed")


class StrayFailureMarks(unittest.TestCase):
    """Our own sweep after the tester's cases: a mark of failure where the counts do not look. Never a pass, no finding."""

    def test_junit(self):
        tc = '<testcase classname="a" name="one"/>'
        for x in ('<testsuite tests="1" failures="0"><testcase name="a" status="failed"/></testsuite>',
                  '<testsuite tests="1" failures="0"><testcase name="a" result="Failure"/></testsuite>',
                  '<testsuite><testcase name="a"><x:failure xmlns:x="urn:x"/></testcase></testsuite>',
                  '<testsuite><testcase name="a"><Failure/></testcase></testsuite>',
                  f'<testsuite>{tc}<failure message="x"/></testsuite>',
                  f'<testsuite>{tc}<error message="setup"/></testsuite>',
                  f'<testsuite tests="1" failures="6.0">{tc}</testsuite>',
                  f'<testsuite tests="1" errors="-1">{tc}</testsuite>',
                  f'<testsuites failed="3"><testsuite>{tc}</testsuite></testsuites>'):
            with self.subTest(x):
                no_finding(self, log(x, "application/xml"))

    def test_junit_honest_attributes_stand(self):
        for x in ('<testsuite tests="1" failures="0"><testcase name="a" status="run" result="completed"/></testsuite>',
                  '<testsuite tests="1" failures="" failed="0"><testcase name="a" status="passed"/></testsuite>',
                  '<testsuite tests="1"><testcase name="a"><flakyFailure message="x"/><system-out>error</system-out></testcase></testsuite>'):
            with self.subTest(x):
                self.assertEqual(log(x, "application/xml").finding, "tests-passed")

    def test_jest_interrupted(self):
        no_finding(self, log(jest(["passed"], wasInterrupted=True)))

    def test_a_key_written_twice_is_no_report(self):
        r = log(jest(["passed"]).replace('"numFailedTests": 0', '"numFailedTests": 3, "numFailedTests": 0'))
        self.assertEqual((r.finding, r.detail), (None, {"log": "no-test-report"}))
        r = log('{"Action":"fail","Action":"pass","Package":"x","Test":"A"}\n')
        self.assertEqual((r.finding, r.detail), (None, {"log": "no-test-report"}))

    def test_pytest(self):
        for x in ("tests/t.py::test_x FAILED                          [ 50%]", "tests/t.py::test_x[a b] ERROR      [100%]",
                  "[gw0] [ 50%] FAILED tests/t.py::test_x", "tests/t.py .F                     [100%]", "tests/t.py E.",
                  "=================== FAILURES ===================", "==== ERRORS ====",
                  "!!!!!!!! Interrupted: 1 error during collection !!!!!!!!", "!!!!!!! stopping after 1 failures !!!!!!!",
                  "1 failed, 1 passed in 0.02s", "1 error in 0.02s", "collected 5 items"):
            with self.subTest(x):
                no_finding(self, log(x + "\n" + FINAL + "\n"))

    def test_pytest_honest_lines_stand(self):
        for x in ("tests/t.py::test_x PASSED                          [ 50%]", "[gw0] [ 50%] PASSED tests/t.py::test_x",
                  "tests/t.py ..                     [100%]", "tests/t.py .RxsX", "2 passed in 0.02s", "collected 2 items",
                  "==================== PASSES ====================", "the run FAILED [ 50%] of the time"):
            with self.subTest(x):
                self.assertEqual(log(x + "\n" + FINAL + "\n").finding, "tests-passed")
        self.assertEqual(log("collected 5 items / 3 deselected / 2 selected\n=== 2 passed, 3 deselected in 0.1s ===\n").finding,
                         "tests-passed")
        self.assertEqual(log("collected 2 items\n" + FINAL + "\ncollected 2 items\n" + FINAL + "\n").finding, "tests-passed")

    def test_a_very_long_line_is_read_quickly(self):
        start = time.monotonic()
        for x in ("a::" * 200000, "! " * 200000, "1 a, " * 100000, "x.py " + "." * 400000):
            self.assertEqual(log(x + "\n" + FINAL + "\n").finding, "tests-passed")
        self.assertLess(time.monotonic() - start, 5)

    def test_go(self):
        a, end = SameClassGo.A, SameClassGo.END
        for x in (go(*a, {"Action": "output", "Output": "FAIL\n"}, end),
                  go(*a, {"Action": "output", "Output": "FAIL\texample.com/s\t0.01s\n"}, end),
                  go(*a, end, {"ImportPath": "example.com/t", "Action": "build-fail"}),
                  go(*a, {"Action": "FAIL", "Test": "TestA"}, end)):
            with self.subTest(x):
                no_finding(self, log(x))
        self.assertEqual(log(go(*a, {"Action": "output", "Test": "TestA", "Output": "FAIL is a word\n"}, end)).finding,
                         "tests-passed")


class CFigureTies(unittest.TestCase):
    def differs(self, *a, **k):
        r = figure(*a, **k)
        self.assertEqual(r.finding, "computed-differs", r.detail)
        self.assertNotEqual(r.detail["computed_scaled"], r.detail["stated_scaled"])

    def matches(self, *a, **k):
        r = figure(*a, **k)
        self.assertEqual(r.finding, "computed-matches", r.detail)
        self.assertEqual(r.detail["computed_scaled"], r.detail["stated_scaled"])

    def test_a_tie_neither_rule_gives_differs(self):  # the tester's record dff9b3e4
        self.differs("3", ["1.5", "2"], decimals=0)
        self.differs("3", ["1.5", "2"])
        self.differs("0.1", ["0.05", "0.1"])
        self.differs("13,000", ["13500"], significant=2)

    def test_half_up_and_half_even_match(self):
        self.matches("4", ["1.5", "2"])
        self.matches("2", ["0.5", "2"])
        self.matches("3", ["0.5", "2"])
        self.matches("14,000", ["13500"], significant=2)

    def test_a_negative_tie_goes_away_from_zero_or_to_even(self):
        self.matches("-4", ["-1.5", "-2"])
        self.differs("-3", ["-1.5", "-2"])
        self.matches("-2", ["-0.5", "-2"])
        self.matches("-3", ["-0.5", "-2"])

    def test_off_a_tie_nothing_changes(self):
        self.matches("3", ["1.49", "2"])
        self.matches("4", ["1.51", "2"])
        self.differs("3", ["1.51", "2"])


class SameClassQuote(unittest.TestCase):
    def test_a_tie_neither_rule_gives_is_absent(self):
        self.assertEqual(quote("Sales rose 3%.", "Sales rose 3.5% last year.").finding, "number-absent")
        self.assertEqual(quote("Sales fell 0.1%.", "Sales fell 0.15% last year.").finding, "number-absent")

    def test_half_up_half_even_and_plain_rounding_are_kept(self):
        for c, q in (("4%", "3.5%"), ("2%", "2.5%"), ("3%", "2.5%"), ("422B", "422.1B"), ("3 million", "3.4 million")):
            self.assertEqual(quote(f"Sales rose {c}.", f"Sales rose {q} last year.").finding, "claim-rounded", (c, q))


class UnpinnedResult(tv.Fixture):
    """The tester's point on F3: the forged bundle still ended with RESULT: PASS, so a script can miss the note."""

    def last(self, *args):
        code, out = tv.run_verify(*args)
        return code, out.strip().splitlines()[-1]

    def test_the_result_line_says_the_key_list_is_not_pinned(self):
        self.assertEqual(self.last("--envelope", self.dir / "public.json", "--keys", self.dir / "keys.json"),
                         (0, "RESULT: PASS (key list not pinned)"))

    def test_a_pinned_list_ends_with_the_plain_line(self):
        self.assertEqual(self.last("--envelope", self.dir / "public.json", "--trust", self.dir / "keys.json"),
                         (0, "RESULT: PASS"))

    def test_a_failure_is_only_a_failure(self):
        env = json.loads((self.dir / "public.json").read_text())
        env = env.get("envelope", env)
        env["signatures"][0]["sig"] = "A" * 86 + "=="
        bad = self.dir / "bad.json"
        bad.write_text(json.dumps(env))
        self.assertEqual(self.last("--envelope", bad, "--keys", self.dir / "keys.json"), (1, "RESULT: FAIL"))


class Versions(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(methods.get("tests.pass").version, "1.2.0")
        self.assertEqual(methods.get("compute.figure").version, "1.3.0")
        self.assertEqual(methods.get("claim.matches-quote").version, "1.1.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.36.0")
