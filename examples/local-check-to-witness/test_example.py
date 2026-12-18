"""Offline tests for the example (no network, no key). Run from the repository's top folder:

    PYTHONPATH=. python3 -m unittest discover -s examples/local-check-to-witness -p test_example.py -t examples/local-check-to-witness

They check that the log run_tests.py writes is read by the witness's own tests.pass method (claim_witness/methods), and
that witness_check.py sends the body the witness expects, polls a 202, keeps a public record and prints its address.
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
    return (test_id, outcome, text, 0.01)


class TheLogIsReadByTheWitness(unittest.TestCase):
    def run_method(self, xml, expect_commit=None):
        data = xml.encode()
        log = {"sha256": hashlib.sha256(data).hexdigest(), "data": data}
        return tests_pass.run({"expect_commit": expect_commit} if expect_commit else {}, {"log": log})

    def test_a_passing_run_naming_its_commit_is_tests_passed(self):
        xml = run_tests.junit_xml([case("test_calc.Calc.test_add", "passed"), case("test_calc.Calc.test_mean", "passed")],
                                  {"commit": SHA})
        r = self.run_method(xml, SHA[:12])
        self.assertEqual(r.finding, "tests-passed")
        self.assertEqual((r.detail["passed"], r.detail["failed"]), (2, 0))

    def test_a_failing_test_is_tests_failed_and_named(self):
        xml = run_tests.junit_xml([case("test_calc.Calc.test_add", "passed"),
                                   case("test_calc.Calc.test_mean", "failure", "AssertionError: 2.0 != 2.5")],
                                  {"commit": SHA})
        r = self.run_method(xml, SHA)
        self.assertEqual(r.finding, "tests-failed")
        self.assertEqual(r.failing_tests, ["test_calc.Calc.test_mean"])

    def test_another_commit_is_commit_mismatch(self):
        xml = run_tests.junit_xml([case("t.T.test_a", "passed")], {"commit": SHA})
        self.assertEqual(self.run_method(xml, "fedcba9876543").finding, "commit-mismatch")

    def test_a_dirty_tree_log_names_no_commit(self):
        xml = run_tests.junit_xml([case("t.T.test_a", "passed")], {"dirty": "true"})
        self.assertEqual(self.run_method(xml, SHA).finding, "commit-absent")
        self.assertEqual(self.run_method(xml).finding, "tests-passed")


class RunTestsOnTheSample(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copytree(os.path.join(HERE, "sample"), os.path.join(self.tmp, "sample"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "s"]):
            subprocess.run(["git", "-C", self.tmp, *args], check=True, capture_output=True)
        self.head = subprocess.run(["git", "-C", self.tmp, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    def run_main(self, *args):
        out = os.path.join(self.tmp, "log.xml")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            code = run_tests.main([os.path.join(self.tmp, "sample"), "--out", out, *args])
        return code, out

    def test_the_sample_passes_and_its_log_names_the_head_commit(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        text = read(out)
        self.assertEqual(tests_pass.commits_named(text), {self.head})
        self.assertEqual(tests_pass.parse_log(text)[0]["passed"], 3)

    def test_uncommitted_changes_are_refused(self):
        with open(os.path.join(self.tmp, "sample", "calc.py"), "a", encoding="utf-8") as f:
            f.write("\n# changed\n")
        self.assertEqual(self.run_main()[0], 2)
        code, out = self.run_main("--allow-dirty")
        self.assertEqual(code, 0)
        self.assertEqual(tests_pass.commits_named(read(out)), set())


class Stub(http.server.BaseHTTPRequestHandler):
    seen = []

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
        return self.reply(200, {"kept": True})

    def do_GET(self):
        Stub.seen.append(("GET", self.path, self.headers.get("Authorization"), None))
        pred = {"outcome": "SUPPORTED", "finding": "tests-passed"}
        env = {"payload": base64.b64encode(json.dumps({"predicate": pred}).encode()).decode()}
        return self.reply(200, {"state": "done", "result": {"record_id": "ab" * 32, "envelope": env, "price": {"credits": 1}}})


class WitnessCheckAgainstAStub(unittest.TestCase):
    def setUp(self):
        Stub.seen = []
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
