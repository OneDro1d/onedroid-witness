"""tests.pass 1.2.0 (SPEC §4): does a test runner's output report at least one test run and no failures?

Parsers, tried in this order: Jest JSON, `go test -json`, JUnit XML (pytest's --junitxml is JUnit XML), the pytest `-rA`
summary. Findings: + tests-passed (at least one test run, none failed or errored), - tests-failed, o commit-mismatch,
o commit-absent; no runner output recognised: no finding (unreadable).

A report must agree with itself (external F1, 1.1.0 JUnit; 1.2.0 every format, decision 279). A failure it shows in one place
and not in another is tests-failed where the format says so itself (a listed failed test, a declared failure, a suite that
failed to run); any other disagreement, or a mark of failure where the counts do not look (_junit_stray, PYTEST_STRAY,
_go_whole), is no finding, detail totals "inconsistent". A JSON report that writes a key twice is no report.

A log "names a commit" when it carries a JUnit <property> called commit, git_commit, git.commit, vcs.revision, revision,
GIT_COMMIT or sha with a 7-40 hex value, or a line of the form `commit: <hex>` / `git_commit=<hex>` (any of those names,
`:` or `=`). expect_commit matches a named commit when one is a prefix of the other, case-insensitive. With expect_commit
set: no commit named gives commit-absent; any named commit that does not match gives commit-mismatch.
"""
import json
import re
import xml.etree.ElementTree as ET

from .result import Result

COMMIT_NAMES = ("commit", "git_commit", "git.commit", "vcs.revision", "revision", "git_sha", "sha")
COMMIT_LINE = re.compile(r"(?i)(?<![A-Za-z0-9_.])(?:git[_.]?commit|vcs\.revision|revision|git_sha|commit|sha)\s*[:=]\s*[\"']?"
                         r"([0-9a-f]{7,40})(?![0-9a-z])")
HEX = re.compile(r"^[0-9a-fA-F]{7,40}$")
PYTEST_FINAL = re.compile(r"^=+ (.*?) in [0-9.]+s(?: \([^)]*\))? =+$")
PYTEST_COUNT = re.compile(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)")
PYTEST_LINE = re.compile(r"^(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS) (\S+)")
PYTEST_NODE = re.compile(r"::|\.py$")  # a test or a file, not a word of captured output ("FAILED to reach the cache")
PYTEST_STRAY = re.compile(
    r"^(?:\S+::.* (?:FAILED|ERROR)\s+\[ *\d+%\]"        # -v: t.py::test_x FAILED   [ 50%]
    r"|\[gw\d+\] \[ *\d+%\] (?:FAILED|ERROR) .*"        # xdist -v
    r"|\S+\.py [.sxXRFE]*[FE][.sxXRFE]*(?:\s+\[ *\d+%\])?"  # t.py .F   [100%]
    r"|=+ (?:FAILURES|ERRORS) =+"
    r"|!+ (?:Interrupted|stopping after)\b.* !+)$")
MAX_STRAY_LINE = 2000  # PYTEST_STRAY backtracks: a longer line is not a result line
PYTEST_PLAIN = re.compile(r"^(\d+ [a-z]+(?:, \d+ [a-z]+)*) in [0-9.]+s(?: \([^)]*\))?$")  # the last line of -q
PYTEST_COLLECTED = re.compile(r"^collected (\d+) items?\b")
GO_FAIL_LINE = re.compile(r"^\s*--- FAIL: (\S+)")
GO_PACKAGE_FAIL = re.compile(r"^FAIL(?:\s|$)")
JUNIT_FAILED_WORDS = ("failed", "failure", "fail", "error", "broken")


def _counts(fmt, passed, failed, errors, skipped):
    return {"format": fmt, "tests": passed + failed + errors, "passed": passed, "failed": failed, "errors": errors,
            "skipped": skipped}


def _inconsistent(detail):
    detail["totals"] = "inconsistent"
    return detail


def _once(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a key written twice")
    return dict(pairs)


def _loads(text):
    return json.loads(text, object_pairs_hook=_once)


def parse_jest(text):
    try:
        doc = _loads(text)
    except ValueError:
        return None
    if not isinstance(doc, dict) or "numTotalTests" not in doc or "testResults" not in doc:
        return None
    try:
        failed_names = []
        listed = {"passed": 0, "failed": 0, "skipped": 0}
        broken = 0  # suites marked failed that list no failed test: they did not run to the end
        for suite in doc.get("testResults") or []:
            before = listed["failed"]
            for a in suite.get("assertionResults") or []:
                status = a.get("status")
                listed[status if status in ("passed", "failed") else "skipped"] += 1
                if status == "failed":
                    failed_names.append(str(a.get("fullName") or a.get("title")))
            if suite.get("status") == "failed" and listed["failed"] == before:
                broken += 1
        total = int(doc.get("numTotalTests") or 0)
        failed = max(int(doc.get("numFailedTests") or 0), listed["failed"])
        passed = int(doc.get("numPassedTests") or 0)
        skipped = int(doc.get("numPendingTests") or 0) + int(doc.get("numTodoTests") or 0)
        errors = max(int(doc.get("numRuntimeErrorTestSuites") or 0), broken)
        if not failed and not errors:
            errors = int(doc.get("numFailedTestSuites") or 0)
    except (TypeError, ValueError, AttributeError):
        return None
    if listed["failed"] and passed + failed > total:  # the totals call the failed test a pass
        passed = listed["passed"]
    if failed or errors:
        return _counts("jest-json", passed, failed, errors, skipped), failed_names
    # external round 2 a (1.2.0): the totals are compared with the listed tests; some runners count skipped tests as passed
    if (total != sum(listed.values()) or passed not in (listed["passed"], listed["passed"] + listed["skipped"])
            or doc.get("success") is False or doc.get("wasInterrupted") is True):
        return _inconsistent(_counts("jest-json", passed, 0, 0, skipped)), failed_names
    return _counts("jest-json", listed["passed"], 0, 0, listed["skipped"]), failed_names


def parse_go(text):
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = _loads(line)
        except ValueError:
            return None
        if not isinstance(e, dict) or "Action" not in e:
            return None
        events.append(e)
    if not events:
        return None
    passed = failed = skipped = errors = 0
    failed_names = []
    for e in events:
        act, test, pkg = e.get("Action"), e.get("Test"), str(e.get("Package") or "")
        if test:
            if act == "pass":
                passed += 1
            elif act == "fail":
                failed += 1
                failed_names.append(f"{pkg}.{test}" if pkg else str(test))
            elif act == "skip":
                skipped += 1
        elif act == "fail":
            # a package that fails with no failing test of its own (a build failure, a panic in init) is an error
            if not any(x.get("Action") == "fail" and x.get("Test") and x.get("Package") == e.get("Package") for x in events):
                errors += 1
                failed_names.append(pkg or "(package)")
    detail = _counts("go-test-json", passed, failed, errors, skipped)
    if not failed and not errors and not _go_whole(events):
        _inconsistent(detail)
    return detail, failed_names


def _go_whole(events):
    """Whether each test and package that starts also ends, and nothing in the log says a test, a package or a build failed
    (1.2.0; asked only when no failure was counted)."""
    open_ = set()
    for e in events:
        act, test, key = e.get("Action"), e.get("Test"), (e.get("Package"), e.get("Test"))
        if act in ("run", "start"):
            open_.add(key)
        elif act in ("pass", "fail", "skip"):
            open_.discard(key)
        elif act == "output":
            m = (GO_FAIL_LINE if test else GO_PACKAGE_FAIL).match(str(e.get("Output") or ""))
            if m and (not test or m.group(1) == test):
                return False
        elif str(act).lower() in ("fail", "build-fail"):
            return False
    return not open_


def parse_junit(text):
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    if root.tag not in ("testsuites", "testsuite"):
        return None
    passed, failed, errors, skipped, failed_names = _tally(root)
    detail = _counts("junit-xml", passed, failed, errors, skipped)
    # External F1 (1.1.0): each suite that declares totals is compared with the test cases it holds
    for suite in [root] + [s for s in root.iter("testsuite") if s is not root]:
        tests, fails, errs = (_declared(suite, a) for a in ("tests", "failures", "errors"))
        s_passed, s_failed, s_errors, s_skipped, _ = _tally(suite)
        if (fails or 0) + (errs or 0) > s_failed + s_errors:
            detail["declared_failures"] = (fails or 0) + (errs or 0)
            return detail, failed_names
        run = s_passed + s_failed + s_errors
        if tests is not None and tests not in (run, run + s_skipped):
            return _inconsistent(detail), failed_names
    if not failed and not errors and _junit_stray(root):
        _inconsistent(detail)
    return detail, failed_names


def _junit_stray(root):
    """Whether a file with no counted failure still marks one: a failure or error element under another parent, name space or
    letter case, a case whose own status says failed, or declared failures that are not a whole number (1.2.0)."""
    for el in root.iter():
        name = el.tag.rsplit("}", 1)[-1].lower()
        if name in ("failure", "error"):
            return True
        if name == "testcase" and any((el.get(a) or "").strip().lower() in JUNIT_FAILED_WORDS for a in ("status", "result")):
            return True
        if name in ("testsuite", "testsuites"):
            for a in ("failures", "errors", "failed"):
                v = (el.get(a) or "").strip()
                if v and (not v.isdigit() or (a == "failed" and int(v))):
                    return True
    return False


def _declared(suite, name):
    """A suite's declared count, or None when it declares none (or not a whole number)."""
    v = (suite.get(name) or "").strip()
    return int(v) if v.isdigit() else None


def _tally(node):
    """(passed, failed, errors, skipped, failing names) over the test cases under node."""
    passed = failed = errors = skipped = 0
    failed_names = []
    for case in node.iter("testcase"):
        name = case.get("name") or ""
        cls = case.get("classname") or ""
        full = f"{cls}.{name}" if cls else name
        if case.find("failure") is not None:
            failed += 1
            failed_names.append(full)
        elif case.find("error") is not None:
            errors += 1
            failed_names.append(full)
        elif case.find("skipped") is not None:
            skipped += 1
        else:
            passed += 1
    return passed, failed, errors, skipped, failed_names


def parse_pytest_summary(text):
    final = None
    finals = []
    stray = False
    collected = []
    names = {"FAILED": [], "ERROR": []}
    for line in text.splitlines():
        line = line.strip()
        m = PYTEST_FINAL.match(line)
        if m and PYTEST_COUNT.search(m.group(1)):
            final = m.group(1)
            finals.append(_pytest_counts(final))
        m = PYTEST_PLAIN.match(line)
        if m:
            c = _pytest_counts(m.group(1))
            stray = stray or bool(c["failed"] or c["error"])
        m = PYTEST_COLLECTED.match(line)
        if m:
            collected.append(int(m.group(1)))
        stray = stray or (len(line) <= MAX_STRAY_LINE and PYTEST_STRAY.match(line) is not None)
        m = PYTEST_LINE.match(line)
        if m and m.group(1) in names:
            names[m.group(1)].append(m.group(2))
    if final is None:
        return None
    c = finals[-1]
    if len(collected) == 1 and len(finals) == 1 and collected[0] > sum(c.values()):
        stray = True  # tests that were collected and are in no count
    detail, failing = _counts("pytest-summary", c["passed"], c["failed"], c["error"], c["skipped"]), names["FAILED"] + names["ERROR"]
    # external round 2 b (1.2.0): a failure an earlier summary or a result line shows and the last summary does not. Captured
    # output can hold such a line too, so it is no finding, not a failure
    if not c["failed"] and not c["error"] and (stray or any(f["failed"] or f["error"] for f in finals)
                                               or any(PYTEST_NODE.search(n) for n in failing)):
        _inconsistent(detail)
    return detail, failing


def _pytest_counts(final):
    c = {"passed": 0, "failed": 0, "error": 0, "skipped": 0, "deselected": 0}
    for n, word in PYTEST_COUNT.findall(final):
        word = word.rstrip("s") if word.startswith("error") else word
        if word in c:
            c[word] += int(n)
        elif word == "xpassed":
            c["passed"] += int(n)
        elif word == "xfailed":
            c["skipped"] += int(n)
    return c


PARSERS = (parse_jest, parse_go, parse_junit, parse_pytest_summary)


def parse_log(text):
    """(counts, failing test names) from the first parser that recognises the text, or None."""
    for p in PARSERS:
        got = p(text)
        if got is not None:
            return got
    return None


def commits_named(text):
    found = set()
    if "<" in text and "<!DOCTYPE" not in text.upper():
        try:
            root = ET.fromstring(text)
            for prop in root.iter("property"):
                if (prop.get("name") or "").lower() in COMMIT_NAMES and HEX.match(prop.get("value") or ""):
                    found.add(prop.get("value").lower())
        except ET.ParseError:
            pass
    for m in COMMIT_LINE.finditer(text.replace("\\n", "\n")):
        found.add(m.group(1).lower())
    return found


def _matches(expect, named):
    e = expect.lower()
    return named.startswith(e) or e.startswith(named)


def run(params, evidence):
    log = evidence["log"]
    vars_ = {"sha": log["sha256"], "expect_commit": params.get("expect_commit")}
    data = log["data"]
    try:
        text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
    except UnicodeDecodeError:
        return Result(None, {"log": "not-utf-8"}, vars_, reason="unreadable")  # external F4: say why
    got = parse_log(text)
    if got is None:
        return Result(None, {"log": "no-test-report"}, vars_, reason="unreadable")
    detail, failing = got
    if detail.get("totals") == "inconsistent":  # external F1 and round 2: the report does not agree with itself
        return Result(None, detail, vars_, reason="unreadable")
    if "declared_failures" in detail:  # external F1: a suite declares failures its cases do not show
        return Result("tests-failed", detail, vars_, failing_tests=failing)
    expect = params.get("expect_commit")
    if expect:
        named = commits_named(text)
        if not named:
            return Result("commit-absent", detail, vars_)
        if not all(_matches(expect, c) for c in named):
            return Result("commit-mismatch", detail, vars_)
    if detail["tests"] >= 1 and detail["failed"] == 0 and detail["errors"] == 0:
        return Result("tests-passed", detail, vars_)
    return Result("tests-failed", detail, vars_, failing_tests=failing)
