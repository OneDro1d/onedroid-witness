#!/usr/bin/env python3
"""Fail a pytest --junitxml report that skipped anything (CI fetcher job; trilix's review of #28).

The fetcher's integration tests skip with a reason when the runner cannot make a user + network namespace, Chromium is
missing or the machine is offline (README_FETCHER.md "Tests"). In CI a skip would read as green, so this reads the report
and exits 0 only when at least one test ran and none skipped, failed or errored. It prints the counts and every skip
with its reason. A missing or unreadable report is a failure, never a pass.

  python3 tools/junit_no_skips.py fetcher-junit.xml
"""
import sys
import xml.etree.ElementTree as ET


def main(argv):
    if len(argv) != 1:
        print("usage: junit_no_skips.py REPORT.xml")
        return 2
    try:
        root = ET.parse(argv[0]).getroot()
    except (OSError, ET.ParseError) as e:
        print("cannot read the report %s: %s" % (argv[0], e))
        return 1
    # The suite attributes are a summary the report writer computed; the testcase elements are what it saw. Count both
    # and take the larger, so a report whose summary disagrees with its own testcases can never pass.
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    attrs = {"tests": 0, "skipped": 0, "failures": 0, "errors": 0}
    for s in suites:
        for k in attrs:
            attrs[k] += int(s.get(k, 0))
    cases = list(root.iter("testcase"))
    elements = {"tests": len(cases),
                "skipped": sum(len(c.findall("skipped")) for c in cases),
                "failures": sum(len(c.findall("failure")) for c in cases),
                "errors": sum(len(c.findall("error")) for c in cases)}
    totals = {k: max(attrs[k], elements[k]) for k in attrs}
    print("tests %(tests)d skipped %(skipped)d failures %(failures)d errors %(errors)d" % totals)
    for case in cases:
        for sk in case.findall("skipped"):
            print("SKIPPED %s::%s: %s" % (case.get("classname"), case.get("name"), sk.get("message", "")))
    if totals["tests"] == 0:
        print("no test ran")
        return 1
    if totals["skipped"] or totals["failures"] or totals["errors"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
