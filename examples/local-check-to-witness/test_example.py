"""Offline tests for the example (no network, no key). Run from the repository's top folder:

    PYTHONPATH=. python3 -m unittest discover -s examples/local-check-to-witness -p test_example.py -t examples/local-check-to-witness

They check that the log run_tests.py writes is read by the witness's own tests.pass method (claim_witness/methods): a
failed run, in any form unittest has, must never read as tests-passed. They also check that a dirty work tree is refused,
and that witness_check.py sends the body the witness expects, polls a 202, keeps a public record and prints its address.
"""
import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import run_tests  # noqa: E402
import witness_check  # noqa: E402
from claim_witness.methods import tests_pass  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def case(test_id, outcome, text=""):
    cls, name = run_tests.split_id(test_id)
    return (cls, name, outcome, text, 0.01)


def method(xml, expect_commit=None):
    data = xml.encode()
    log = {"sha256": hashlib.sha256(data).hexdigest(), "data": data}
    return tests_pass.run({"expect_commit": expect_commit} if expect_commit else {}, {"log": log})


class TheLogIsReadByTheWitness(unittest.TestCase):
    def test_a_passing_run_naming_its_commit_is_tests_passed(self):
        xml = run_tests.junit_xml([case("test_calc.Calc.test_add", "passed"), case("test_calc.Calc.test_mean", "passed")],
                                  {"commit": SHA})
        r = method(xml, SHA[:12])
        self.assertEqual(r.finding, "tests-passed")
        self.assertEqual((r.detail["passed"], r.detail["failed"]), (2, 0))

    def test_a_failing_test_is_tests_failed_and_named(self):
        xml = run_tests.junit_xml([case("test_calc.Calc.test_add", "passed"),
                                   case("test_calc.Calc.test_mean", "failure", "AssertionError: 2.0 != 2.5")],
                                  {"commit": SHA})
        r = method(xml, SHA)
        self.assertEqual(r.finding, "tests-failed")
        self.assertEqual(r.failing_tests, ["test_calc.Calc.test_mean"])

    def test_another_commit_is_commit_mismatch(self):
        xml = run_tests.junit_xml([case("t.T.test_a", "passed")], {"commit": SHA})
        self.assertEqual(method(xml, "fedcba9876543").finding, "commit-mismatch")

    def test_a_dirty_tree_log_names_no_commit(self):
        xml = run_tests.junit_xml([case("t.T.test_a", "passed")], {"dirty": "true"})
        self.assertEqual(method(xml, SHA).finding, "commit-absent")
        self.assertEqual(method(xml).finding, "tests-passed")


PASSING = """\
    import unittest
    from lib import double

    class T(unittest.TestCase):
        def test_double(self):
            self.assertEqual(double(2), 4)

        def test_more(self):
            self.assertEqual(double(0), 0)
"""


class RunTestsInARepo(unittest.TestCase):
    """run_tests.py on a temporary git repo: <tmp>/src/lib.py, and the tests in <tmp>/tests."""

    def make_repo(self, test_files, lib="def double(x):\n    return 2 * x\n"):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        os.makedirs(os.path.join(self.tmp, "src"))
        os.makedirs(os.path.join(self.tmp, "tests"))
        self.write("src/lib.py", lib)
        for name, text in test_files.items():
            self.write("tests/" + name, "import sys, os\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))\n"
                       + textwrap.dedent(text))
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "s"]):
            subprocess.run(["git", "-C", self.tmp, *args], check=True, capture_output=True)
        self.head = subprocess.run(["git", "-C", self.tmp, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    def write(self, rel, text, mode="w"):
        with open(os.path.join(self.tmp, rel), mode, encoding="utf-8") as f:
            f.write(text)

    def run_main(self, *args, out=None):
        out = out or os.path.join(self.tmp, "log.xml")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            code = run_tests.main([os.path.join(self.tmp, "tests"), "--out", out, *args])
        return code, out

    def assert_failed_run(self, code, out):
        """A failed run: exit 1, and the witness reads the log as tests-failed, never tests-passed."""
        self.assertEqual(code, 1)
        r = method(read(out), self.head)
        self.assertEqual(r.finding, "tests-failed", read(out))
        return r

    def test_a_passing_run_names_the_head_commit(self):
        self.make_repo({"test_ok.py": PASSING})
        code, out = self.run_main()
        self.assertEqual(code, 0)
        text = read(out)
        self.assertEqual(tests_pass.commits_named(text), {self.head})
        self.assertEqual(method(text, self.head).finding, "tests-passed")
        self.assertEqual(tests_pass.parse_log(text)[0]["passed"], 2)

    def test_the_sample_folder_passes(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copytree(os.path.join(HERE, "sample"), os.path.join(self.tmp, "sample"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "s"]):
            subprocess.run(["git", "-C", self.tmp, *args], check=True, capture_output=True)
        out = os.path.join(self.tmp, "log.xml")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            code = run_tests.main([os.path.join(self.tmp, "sample"), "--out", out])
        self.assertEqual(code, 0)
        self.assertEqual(tests_pass.parse_log(read(out))[0]["passed"], 3)

    def test_a_failing_subtest_is_in_the_log(self):
        # trilix's case: a test failing inside self.subTest never reaches addFailure/addSuccess
        self.make_repo({"test_ok.py": PASSING, "test_sub.py": """\
            import unittest

            class S(unittest.TestCase):
                def test_each(self):
                    for i in range(3):
                        with self.subTest(i=i):
                            self.assertNotEqual(i, 1)
            """})
        r = self.assert_failed_run(*self.run_main())
        self.assertEqual(r.detail["failed"], 1)
        self.assertEqual(len(r.failing_tests), 1)
        self.assertIn("test_each", r.failing_tests[0])
        self.assertIn("i=1", r.failing_tests[0])

    def test_an_erroring_subtest_is_in_the_log(self):
        self.make_repo({"test_sub.py": """\
            import unittest

            class S(unittest.TestCase):
                def test_each(self):
                    for i in range(2):
                        with self.subTest(i=i):
                            if i:
                                raise KeyError(i)
            """})
        r = self.assert_failed_run(*self.run_main())
        self.assertEqual(r.detail["errors"], 1)

    def test_an_unexpected_success_is_a_failure(self):
        self.make_repo({"test_x.py": """\
            import unittest

            class X(unittest.TestCase):
                @unittest.expectedFailure
                def test_marked_broken(self):
                    self.assertTrue(True)
            """})
        r = self.assert_failed_run(*self.run_main())
        self.assertEqual(r.failing_tests, ["test_x.X.test_marked_broken"])

    def test_an_expected_failure_is_skipped_not_failed(self):
        self.make_repo({"test_ok.py": PASSING, "test_x.py": """\
            import unittest

            class X(unittest.TestCase):
                @unittest.expectedFailure
                def test_known_broken(self):
                    self.assertTrue(False)
            """})
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(tests_pass.parse_log(read(out))[0]["skipped"], 1)

    def test_an_import_error_is_in_the_log(self):
        self.make_repo({"test_ok.py": PASSING, "test_broken.py": "import no_such_module_here\n"})
        r = self.assert_failed_run(*self.run_main())
        self.assertGreaterEqual(r.detail["errors"], 1)

    def test_a_failing_setupclass_is_an_error_with_a_readable_name(self):
        self.make_repo({"test_ok.py": PASSING, "test_setup.py": """\
            import unittest

            class Setup(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    raise RuntimeError("no database")

                def test_never_runs(self):
                    pass
            """})
        r = self.assert_failed_run(*self.run_main())
        self.assertEqual(r.detail["errors"], 1)
        self.assertEqual(r.failing_tests, ["fixture.setUpClass (test_setup.Setup)"])

    def test_the_floor_logs_a_failed_run_that_named_no_failing_case(self):
        # whatever unittest does, wasSuccessful() False must leave a failing case in the log
        self.make_repo({"test_ok.py": PASSING})
        real = run_tests.run

        def run_and_hide(folder):
            result = real(folder)
            result.cases = [c for c in result.cases if c[2] not in ("failure", "error")]
            result.failures.append((None, "hidden"))
            return result

        with mock.patch.object(run_tests, "run", run_and_hide):
            self.assert_failed_run(*self.run_main())

    def test_a_change_outside_the_tested_folder_is_refused(self):
        # trilix's case: tests/ imports src/lib.py, and src/lib.py is changed and not committed
        self.make_repo({"test_ok.py": PASSING})
        self.write("src/lib.py", "def double(x):\n    return x + x\n")
        code, out = self.run_main()
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(out))
        code, out = self.run_main("--allow-dirty")
        self.assertEqual(code, 0)
        self.assertEqual(tests_pass.commits_named(read(out)), set())

    def test_an_untracked_new_file_is_refused(self):
        self.make_repo({"test_ok.py": PASSING})
        self.write("src/extra.py", "X = 1\n")
        self.assertEqual(self.run_main()[0], 2)

    def test_a_stray_pyc_outside_pycache_is_refused(self):
        # only __pycache__/ is skipped; a compiled module dropped next to the code could be what runs
        self.make_repo({"test_ok.py": PASSING})
        self.write("src/lib2.pyc", "x")
        self.assertEqual(self.run_main()[0], 2)

    def test_a_second_run_is_not_refused_for_caches_or_its_own_log(self):
        # the first run leaves __pycache__ (not ignored in this repo) and the log inside the work tree
        self.make_repo({"test_ok.py": PASSING})
        self.assertEqual(self.run_main()[0], 0)
        self.assertTrue(any("__pycache__" in d for d, _, _ in os.walk(self.tmp)))
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(tests_pass.commits_named(read(out)), {self.head})


class Stub(http.server.BaseHTTPRequestHandler):
    seen = []
    keep_status = 200

    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Stub.seen.append(("POST", self.path, self.headers.get("Authorization"), body))
        if self.path == "/checks":
            return self.reply(202, {"job_id": "j1", "state": "running"})
        return self.reply(Stub.keep_status, {"kept": Stub.keep_status == 200})

    def do_GET(self):
        Stub.seen.append(("GET", self.path, self.headers.get("Authorization"), None))
        pred = {"outcome": "SUPPORTED", "finding": "tests-passed"}
        env = {"payload": base64.b64encode(json.dumps({"predicate": pred}).encode()).decode()}
        return self.reply(200, {"state": "done", "result": {"record_id": "ab" * 32, "envelope": env, "price": {"credits": 1}}})


class WitnessCheckAgainstAStub(unittest.TestCase):
    def setUp(self):
        Stub.seen = []
        Stub.keep_status = 200
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.base = f"http://127.0.0.1:{self.srv.server_port}"
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.log = os.path.join(self.tmp, "test-log.xml")
        with open(self.log, "w", encoding="utf-8") as f:
            f.write(run_tests.junit_xml([case("t.T.test_a", "passed")], {"commit": SHA}))
        self.keyfile = os.path.join(self.tmp, "key")
        with open(self.keyfile, "w", encoding="utf-8") as f:
            f.write("odk_test_not_a_real_key\n")
        no_wait = mock.patch.object(witness_check.time, "sleep", lambda s: None)
        no_wait.start()
        self.addCleanup(no_wait.stop)

    def test_a_public_check_is_polled_kept_and_its_address_printed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = witness_check.main([self.log, "--commit", SHA[:7], "--public", "--label", "sample tests pass",
                                       "--key-file", self.keyfile, "--base", self.base])
        self.assertEqual(code, 0)
        post = Stub.seen[0]
        self.assertEqual(post[:3], ("POST", "/checks", "Bearer odk_test_not_a_real_key"))
        body = post[3]
        self.assertEqual(body["claim"]["method"], "tests.pass")
        self.assertEqual(body["claim"]["params"], {"expect_commit": SHA[:7]})
        ev = body["evidence"][0]
        self.assertEqual((ev["slot"], ev["kind"], ev["media_type"]), ("log", "object", "application/xml"))
        self.assertEqual(ev["sha256"], hashlib.sha256(read(self.log).encode()).hexdigest())
        self.assertEqual(body["options"], {"visibility": "public"})
        self.assertEqual(body["consent_text_sha256"],
                         "a432fa62d8c782026ae715666ced72580edd19de6bea14f6db415242aef08bcb")
        self.assertEqual(Stub.seen[1][:2], ("GET", "/checks/j1"))
        keep = Stub.seen[2]
        self.assertEqual(keep[1], f"/records/{'ab' * 32}/keep")
        self.assertTrue(keep[3]["consent"])
        self.assertIn("public record: https://onedroid.ai/evidence/r/" + "ab" * 32, out.getvalue())
        self.assertNotIn("odk_test_not_a_real_key", out.getvalue())

    def test_a_public_record_that_is_not_kept_exits_2_without_an_address(self):
        Stub.keep_status = 422
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = witness_check.main([self.log, "--public", "--key-file", self.keyfile, "--base", self.base])
        self.assertEqual(code, 2)
        self.assertNotIn("public record:", out.getvalue())

    def test_a_private_check_is_not_kept(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = witness_check.main([self.log, "--key-file", self.keyfile, "--base", self.base])
        self.assertEqual(code, 0)
        self.assertEqual(Stub.seen[0][3]["options"], {"visibility": "private"})
        self.assertNotIn("consent", Stub.seen[0][3])
        self.assertEqual([s[1] for s in Stub.seen], ["/checks", "/checks/j1"])

    def test_no_key_is_refused_before_any_call(self):
        env = dict(os.environ)
        os.environ.pop("ONEDROID_WITNESS_KEY", None)
        self.addCleanup(os.environ.update, env)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(witness_check.main([self.log, "--base", self.base]), 2)
        self.assertEqual(Stub.seen, [])


if __name__ == "__main__":
    unittest.main()
