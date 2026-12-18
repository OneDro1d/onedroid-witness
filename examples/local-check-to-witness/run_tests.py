"""Step 1, the local check: run a folder's unittest tests and write the result as a JUnit XML log that names the commit.

    python3 run_tests.py sample --out test-log.xml

The log is what the claim witness reads (its tests.pass method reads JUnit XML, pytest -rA, go test -json and Jest --json).
It names the commit of the checked-out code (git rev-parse HEAD), so the witness can tie the result to that commit.
A tree with uncommitted changes is refused: the commit would not be the code that ran. Pass --allow-dirty to run anyway;
the log then says so (property dirty=true) and names no commit.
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
    return out.stdout.strip()


class Collect(unittest.TextTestResult):
    """A unittest result that also keeps every test's outcome and time, for the XML log."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.cases = []
        self._t0 = 0.0

    def startTest(self, test):
        self._t0 = time.monotonic()
        super().startTest(test)

    def _add(self, test, outcome, text=""):
        self.cases.append((test.id(), outcome, text, time.monotonic() - self._t0))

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


def junit_xml(cases, properties):
    """The JUnit XML text for a list of (test id, outcome, text, seconds) and a dict of properties."""
    suite = ET.Element("testsuite", name="local-check", tests=str(len(cases)),
                       failures=str(sum(c[1] == "failure" for c in cases)),
                       errors=str(sum(c[1] == "error" for c in cases)),
                       skipped=str(sum(c[1] == "skipped" for c in cases)))
    props = ET.SubElement(suite, "properties")
    for k, v in properties.items():
        ET.SubElement(props, "property", name=k, value=v)
    for test_id, outcome, text, secs in cases:
        cls, _, name = test_id.rpartition(".")
        case = ET.SubElement(suite, "testcase", classname=cls, name=name, time=f"{secs:.3f}")
        if outcome in ("failure", "error", "skipped"):
            ET.SubElement(case, outcome, message=text.splitlines()[-1][:200] if text else "").text = text
    return ET.tostring(suite, encoding="unicode")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("folder", help="the folder whose test_*.py files to run")
    ap.add_argument("--out", default="test-log.xml", help="where to write the JUnit XML log (default test-log.xml)")
    ap.add_argument("--allow-dirty", action="store_true", help="run even with uncommitted changes (the log names no commit)")
    a = ap.parse_args(argv)

    folder = os.path.abspath(a.folder)
    try:
        commit = git(folder, "rev-parse", "HEAD")
        dirty = bool(git(folder, "status", "--porcelain", "--", "."))
    except (OSError, subprocess.CalledProcessError):
        print("run_tests: the folder is not in a git checkout, so no commit can be named", file=sys.stderr)
        return 2
    if dirty and not a.allow_dirty:
        print("run_tests: uncommitted changes in the folder; commit them, or pass --allow-dirty", file=sys.stderr)
        return 2

    path = list(sys.path)
    try:
        suite = unittest.defaultTestLoader.discover(folder, top_level_dir=folder)
        result = unittest.TextTestRunner(resultclass=Collect, verbosity=2).run(suite)
    finally:  # forget the folder's own modules, so a second run in the same process reads its own folder
        for name, mod in list(sys.modules.items()):
            if (getattr(mod, "__file__", None) or "").startswith(folder + os.sep):
                del sys.modules[name]
        sys.path[:] = path
    props = {"dirty": "true"} if dirty else {"commit": commit}
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(junit_xml(result.cases, props) + "\n")
    print(f"run_tests: wrote {a.out} ({len(result.cases)} tests, commit {'(none, dirty tree)' if dirty else commit})")
    if not result.cases:
        return 2
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
