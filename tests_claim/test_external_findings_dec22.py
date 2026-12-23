"""An outside tester's report (22 Dec 2026, private checks on prod, forwarded by Michal): three false SUPPORTED results and an
unclear reason. tests.pass 1.1.0, compute.figure 1.2.0, library 1.35.0, README decision 277.

F1 tests.pass: a JUnit file cut down to one passing suite was a pass although its own root still declared tests="528"
   failures="6". Now each <testsuite>/<testsuites> that declares totals is compared with the test cases it holds: declared
   failures + errors above the counted ones is tests-failed; declared tests that match neither the cases run nor the cases
   run plus skipped (generators differ on counting skipped tests) gives no finding, detail totals "inconsistent".
F2 compute.figure: a chosen `decimals` or `significant` widened the tolerance past the stated number's own digits ("27.6"
   with decimals 0, or "25" with 1 significant figure, matched a true 28). Now the chosen place is honoured only down to the
   stated number's last non-zero digit: "13,000" may mean 2 significant figures, "25" cannot mean 1.
F4 tests.pass: a readable log that holds no test report said only "unreadable". Now detail log says why: "no-test-report"
   for text no parser recognises, "not-utf-8" for bytes that are not UTF-8."""
import unittest

from claim_witness import methods
from tests_claim.helpers import sha


def log(data, media_type="application/xml"):
    return methods.run("tests.pass", {}, {"log": {"slot": "log", "kind": "object", "sha256": sha(data),
                                                     "media_type": media_type, "name": "x", "data": data}})


def figure(params, csv):
    return methods.run("compute.figure", params, {"table": {"slot": "table", "kind": "object", "sha256": sha(csv),
                                                             "media_type": "text/csv", "name": "t.csv", "data": csv}})


CUT_DOWN = b"""<?xml version="1.0" encoding="UTF-8"?>
<testsuites id="" name="" tests="528" failures="6" skipped="0" errors="0" time="300.1">
<testsuite name="login.spec.ts" timestamp="2026-12-21T10:00:00" hostname="chromium" tests="1" failures="0" skipped="0" time="2.0" errors="0">
<testcase name="logs in" classname="login.spec.ts" time="2.0"></testcase>
</testsuite>
</testsuites>"""

DECLARES_MORE = b"""<testsuite name="s" tests="5" failures="0" errors="0"><testcase classname="a" name="one"/></testsuite>"""

CONSISTENT_WITH_SKIPPED = b"""<testsuites tests="3" failures="0" errors="0">
<testsuite name="s" tests="3" failures="0" errors="0" skipped="1">
<testcase classname="a" name="one"/><testcase classname="a" name="two"/>
<testcase classname="a" name="three"><skipped/></testcase></testsuite></testsuites>"""

NO_TOTALS = b"""<testsuite name="s"><testcase classname="a" name="one"/></testsuite>"""

SUM28 = b"k,v\na,10\nb,18\n"


class F1JUnitDeclaredTotals(unittest.TestCase):
    def test_a_cut_down_file_whose_root_declares_failures_is_not_a_pass(self):
        r = log(CUT_DOWN)
        self.assertEqual(r.finding, "tests-failed", r.detail)
        self.assertEqual(r.detail["declared_failures"], 6)

    def test_declared_tests_the_file_does_not_hold_give_no_finding(self):
        r = log(DECLARES_MORE)
        self.assertIsNone(r.finding)
        self.assertEqual(r.reason, "unreadable")
        self.assertEqual(r.detail["totals"], "inconsistent")

    def test_totals_that_count_skipped_tests_or_not_both_stand(self):
        self.assertEqual(log(CONSISTENT_WITH_SKIPPED).finding, "tests-passed")
        no_skip_count = CONSISTENT_WITH_SKIPPED.replace(b'tests="3"', b'tests="2"')
        self.assertEqual(log(no_skip_count).finding, "tests-passed")

    def test_declared_errors_count_as_failures_too(self):  # mutant: errors ignored
        r = log(b'<testsuite name="s" tests="1" failures="0" errors="1"><testcase classname="a" name="one"/></testsuite>')
        self.assertEqual((r.finding, r.detail["declared_failures"]), ("tests-failed", 1))

    def test_an_inner_suite_is_compared_when_the_root_declares_nothing(self):  # mutant: root suite only
        r = log(b'<testsuites><testsuite name="s" tests="528" failures="6"><testcase classname="a" name="one"/>'
                b'</testsuite></testsuites>')
        self.assertEqual((r.finding, r.detail["declared_failures"]), ("tests-failed", 6))

    def test_a_file_without_totals_is_read_as_before(self):
        self.assertEqual(log(NO_TOTALS).finding, "tests-passed")


class F2FigureRoundingNeverWiderThanTheStatedDigits(unittest.TestCase):
    def test_decimals_coarser_than_the_written_digits_do_not_widen(self):
        r = figure({"operation": "sum", "stated": "27.6", "columns": ["v"], "decimals": 0}, SUM28)
        self.assertEqual(r.finding, "computed-differs", r.detail)
        self.assertEqual(r.detail["decimals"], 1)

    def test_significant_figures_coarser_than_the_written_digits_do_not_widen(self):
        r = figure({"operation": "sum", "stated": "25", "columns": ["v"], "significant": 1}, SUM28)
        self.assertEqual(r.finding, "computed-differs", r.detail)
        self.assertEqual(r.detail["decimals"], 0)

    def test_trailing_zeros_may_still_be_read_at_the_chosen_place(self):
        self.assertEqual(figure({"operation": "sum", "stated": "30", "columns": ["v"], "significant": 1}, SUM28).finding,
                         "computed-matches")
        big = b"k,v\nx,12345\ny,\"1,000\"\n"
        r = figure({"operation": "sum", "stated": "13,000", "columns": ["v"], "significant": 2}, big)
        self.assertEqual((r.finding, r.detail["decimals"]), ("computed-matches", -3))

    def test_zeros_written_after_the_point_are_written_digits(self):  # trilix F2b on fa6660f
        r = figure({"operation": "sum", "stated": "28.0", "columns": ["v"], "decimals": 0}, b"k,v\na,10\nb,18.3\n")
        self.assertEqual((r.finding, r.detail["decimals"]), ("computed-differs", 1), r.detail)
        r = figure({"operation": "sum", "stated": "1.50", "columns": ["v"], "decimals": 1}, b"k,v\na,1\nb,0.54\n")
        self.assertEqual((r.finding, r.detail["decimals"]), ("computed-differs", 2), r.detail)
        r = figure({"operation": "sum", "stated": "0.0280", "columns": ["v"], "significant": 2},
                   b"k,v\na,0.02\nb,0.0083\n")
        self.assertEqual((r.finding, r.detail["decimals"]), ("computed-differs", 4), r.detail)

    def test_an_integer_still_matches_at_its_written_units(self):
        r = figure({"operation": "sum", "stated": "28", "columns": ["v"], "decimals": 0}, b"k,v\na,10\nb,18.3\n")
        self.assertEqual((r.finding, r.detail["decimals"]), ("computed-matches", 0), r.detail)

    def test_a_finer_chosen_place_still_narrows(self):
        self.assertEqual(figure({"operation": "sum", "stated": "28", "columns": ["v"], "decimals": 2}, SUM28).finding,
                         "computed-matches")
        self.assertEqual(figure({"operation": "sum", "stated": "28", "columns": ["v"], "decimals": 2},
                                b"k,v\na,10\nb,18.01\n").finding, "computed-differs")


class F4WhyALogIsUnreadable(unittest.TestCase):
    def test_readable_text_with_no_test_report(self):
        r = log(b"Running 528 tests using 4 workers\n  6 failed\n  522 passed (5.0m)\n", "text/plain")
        self.assertEqual((r.finding, r.reason, r.detail.get("log")), (None, "unreadable", "no-test-report"))

    def test_bytes_that_are_not_utf_8(self):
        r = log(b"\xff\xfe\x00bad", "text/plain")
        self.assertEqual((r.finding, r.reason, r.detail.get("log")), (None, "unreadable", "not-utf-8"))


class Versions(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(methods.get("tests.pass").version, "1.2.0")
        self.assertEqual(methods.get("compute.figure").version, "1.3.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.36.0")
