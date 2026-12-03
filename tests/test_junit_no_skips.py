"""tools/junit_no_skips.py: the CI fetcher job fails when pytest skipped any test (trilix's review of #28). The integration
tests skip with a reason when the runner cannot make a namespace or has no Chromium, so a runner change would otherwise turn
them into green skips. The tool reads pytest's --junitxml report: exit 0 only if at least one test ran and none skipped,
failed or errored; it prints the counts and the skip reasons either way."""
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import junit_no_skips  # noqa: E402

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "junit_no_skips.py")

CASE_OK = '<testcase classname="t" name="ok%d" time="0.1"/>'
CASE_SKIP = ('<testcase classname="t" name="needs_ns" time="0"><skipped type="pytest.skip" '
             'message="unshare cannot make a user + network namespace">skip</skipped></testcase>')


def report(cases, wrapped=True, **counts):
    attrs = dict(tests=len(cases), skipped=0, failures=0, errors=0)
    attrs.update(counts)
    suite = '<testsuite name="pytest" %s>%s</testsuite>' % (
        " ".join('%s="%s"' % kv for kv in attrs.items()), "".join(cases))
    return '<?xml version="1.0" encoding="utf-8"?>' + ("<testsuites>%s</testsuites>" % suite if wrapped else suite)


class NoSkips(unittest.TestCase):
    def check(self, xml):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write(xml)
        self.addCleanup(os.unlink, f.name)
        out = io.StringIO()
        with redirect_stdout(out):
            code = junit_no_skips.main([f.name])
        return code, out.getvalue()

    def test_all_passed_is_0(self):
        code, out = self.check(report([CASE_OK % i for i in range(3)]))
        self.assertEqual(code, 0)
        self.assertIn("tests 3 skipped 0 failures 0 errors 0", out)

    def test_one_skip_is_1_and_names_the_reason(self):
        code, out = self.check(report([CASE_OK % 1, CASE_SKIP], skipped=1))
        self.assertEqual(code, 1)
        self.assertIn("t::needs_ns", out)
        self.assertIn("unshare cannot make a user + network namespace", out)

    def test_no_tests_is_1(self):
        code, _ = self.check(report([]))
        self.assertEqual(code, 1)

    def test_failures_or_errors_are_1(self):
        self.assertEqual(self.check(report([CASE_OK % 1], failures=1))[0], 1)
        self.assertEqual(self.check(report([CASE_OK % 1], errors=1))[0], 1)

    def test_a_bare_testsuite_root_is_read_too(self):
        self.assertEqual(self.check(report([CASE_OK % 1], wrapped=False))[0], 0)
        self.assertEqual(self.check(report([CASE_SKIP], wrapped=False, skipped=1))[0], 1)

    def test_a_missing_report_is_1_not_a_pass(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(junit_no_skips.main(["/nonexistent/report.xml"]), 1)

    def test_the_script_runs_as_a_command(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write(report([CASE_SKIP], skipped=1))
        self.addCleanup(os.unlink, f.name)
        p = subprocess.run([sys.executable, TOOL, f.name], capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
