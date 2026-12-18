"""Step 1, the local check: run a folder's unittest tests and write the result as a JUnit XML log that names the commit.

    python3 run_tests.py sample --out test-log.xml

The log is what the claim witness reads (its tests.pass method reads JUnit XML, pytest -rA, go test -json and Jest --json).
It names the commit of the checked-out code (git rev-parse HEAD), so the witness can tie the result to that commit.
A work tree with uncommitted changes anywhere in it is refused: the commit would not be the code that ran. Python's own
__pycache__ files and the log file itself do not count. Pass --allow-dirty to run anyway; the log then says so (property
dirty=true) and names no commit.
Every failure reaches the log: a failed or errored subTest, an unexpected success, and a run that failed without naming a
test (an import error) are all written as failing cases, so a failed run can never be logged as passing.
Exit code: 0 when every test passed, 1 when any failed or errored, 2 when nothing could run. Python 3.9+, standard library only.
"""
import argparse
import os
import subprocess
import sys
import time
import unittest
import xml.etree.ElementTree as ET


def git(folder, *args):
    out = subprocess.run(["git", "-C", folder, *args], capture_output=True, text=True, check=True)
    return out.stdout


def uncommitted(folder, out_path):
    """The work tree's uncommitted changes (anywhere in it, not only in folder), minus __pycache__/ and the log file.
    Files git ignores are not seen: a change in an ignored file the tests import goes unnoticed."""
    top = git(folder, "rev-parse", "--show-toplevel").strip()
    out_rel = os.path.relpath(os.path.abspath(out_path), top).replace(os.sep, "/")
    changes = []
    for line in git(folder, "status", "--porcelain", "--untracked-files=all").splitlines():
        path = line[3:].strip('"')
        if line.startswith("?? ") and ("__pycache__/" in path or path == out_rel):
            continue
        changes.append(line)
    return changes


def split_id(test_id):
    cls, _, name = test_id.rpartition(".")
    return cls, name


class Collect(unittest.TextTestResult):
    """A unittest result that also keeps every test's outcome and time, for the XML log."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.cases = []  # (classname, name, outcome, text, seconds)
        self._t0 = 0.0

    def startTest(self, test):
        self._t0 = time.monotonic()
        super().startTest(test)

    def _add(self, test, outcome, text="", suffix=""):
        if isinstance(test, unittest.TestCase):
            cls, name = split_id(test.id())
        else:  # a class or module fixture that failed (setUpClass, setUpModule): unittest names it "setUpClass (mod.Cls)"
            cls, name = "fixture", test.id()
        self.cases.append((cls, name + suffix, outcome, text, time.monotonic() - self._t0))

    def _kind(self, test, err):
        return "failure" if issubclass(err[0], test.failureException) else "error"

    def addSuccess(self, test):
        super().addSuccess(test)
        self._add(test, "passed")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._add(test, "failure", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self._add(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._add(test, "skipped", reason)

    def addSubTest(self, test, subtest, err):
        # A failing subTest never reaches addFailure/addSuccess for its test: record it here, or it vanishes from the log.
        super().addSubTest(test, subtest, err)
        if err is not None:
            suffix = " " + subtest.id()[len(test.id()):].strip()
            self._add(test, self._kind(test, err), self._exc_info_to_string(err, test), suffix)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._add(test, "skipped", "expected failure")

    def addUnexpectedSuccess(self, test):
        # unittest counts this as not successful; the log must not call it a pass
        super().addUnexpectedSuccess(test)
        self._add(test, "failure", "unexpected success: the test is marked expectedFailure but passed")


def junit_xml(cases, properties):
    """The JUnit XML text for a list of (classname, name, outcome, text, seconds) and a dict of properties."""
    suite = ET.Element("testsuite", name="local-check", tests=str(len(cases)),
                       failures=str(sum(c[2] == "failure" for c in cases)),
                       errors=str(sum(c[2] == "error" for c in cases)),
                       skipped=str(sum(c[2] == "skipped" for c in cases)))
    props = ET.SubElement(suite, "properties")
    for k, v in properties.items():
        ET.SubElement(props, "property", name=k, value=v)
    for cls, name, outcome, text, secs in cases:
        case = ET.SubElement(suite, "testcase", classname=cls, name=name, time=f"{secs:.3f}")
        if outcome in ("failure", "error", "skipped"):
            ET.SubElement(case, outcome, message=text.strip().splitlines()[-1][:200] if text.strip() else "").text = text
    return ET.tostring(suite, encoding="unicode")


def run(folder):
    """Run the folder's tests; return the Collect result. Leaves no module of the folder imported."""
    path = list(sys.path)
    try:
        suite = unittest.defaultTestLoader.discover(folder, top_level_dir=folder)
        return unittest.TextTestRunner(resultclass=Collect, verbosity=2).run(suite)
    finally:  # forget the folder's own modules, so a second run in the same process reads its own folder
        for name, mod in list(sys.modules.items()):
            if (getattr(mod, "__file__", None) or "").startswith(folder + os.sep):
                del sys.modules[name]
        sys.path[:] = path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("folder", help="the folder whose test_*.py files to run")
    ap.add_argument("--out", default="test-log.xml", help="where to write the JUnit XML log (default test-log.xml)")
    ap.add_argument("--allow-dirty", action="store_true", help="run even with uncommitted changes (the log names no commit)")
    a = ap.parse_args(argv)

    folder = os.path.abspath(a.folder)
    try:
        commit = git(folder, "rev-parse", "HEAD").strip()
        changes = uncommitted(folder, a.out)
    except (OSError, subprocess.CalledProcessError):
        print("run_tests: the folder is not in a git checkout, so no commit can be named", file=sys.stderr)
        return 2
    if changes and not a.allow_dirty:
        print("run_tests: uncommitted changes in the work tree; commit them, or pass --allow-dirty:", file=sys.stderr)
        for line in changes[:20]:
            print("  " + line, file=sys.stderr)
        return 2

    result = run(folder)
    cases = result.cases
    if not result.wasSuccessful() and not any(c[2] in ("failure", "error") for c in cases):
        # the floor: a run unittest calls failed is never logged as passing
        cases = cases + [("run", "run", "error", "the run failed but no failing test was recorded", 0.0)]
    props = {"dirty": "true"} if changes else {"commit": commit}
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(junit_xml(cases, props) + "\n")
    print(f"run_tests: wrote {a.out} ({len(cases)} cases, commit {'(none, dirty tree)' if changes else commit})")
    if not cases:
        return 2
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
