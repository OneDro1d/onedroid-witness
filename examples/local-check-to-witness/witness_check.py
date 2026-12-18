"""Step 2, the outside witness: send a test log to the OneDroid claim witness and get back a signed record.

    python3 witness_check.py test-log.xml --commit <sha> --public

The claim is "this test output reports at least one test run and no failures, for commit <sha>" (the witness's
tests.pass method). The witness reads the log by rule (no language model), signs its answer with a key the machine that
ran the tests never holds, and seals it in an anchored batch (a public record: on Base mainnet). With --public the record is kept and
anyone can open it at https://onedroid.ai/evidence/r/<record id>; without it the record is private to your account.

Needs an API key: make one at https://evidence.onedroid.ai/account/api-keys and put it in the environment variable
ONEDROID_WITNESS_KEY, or in a file named by --key-file. The key is sent only in the Authorization header and never printed.
A tests.pass check costs 1 credit; a public record also pays its share of the Base mainnet anchor that seals it, at least
1 credit (https://evidence.onedroid.ai/api/witness/price, "seal"). Python 3.9+, standard library only.
Exit code: 0 when the witness answered SUPPORTED (and, with --public, the record was kept), 1 for any other answer, 2 when
the check could not be made or a public record could not be kept.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "https://evidence.onedroid.ai/api/witness"
RECORD_PAGE = "https://onedroid.ai/evidence/r/"
# A public record needs the submitter's consent to this text; the witness checks its sha256:
CONSENT_TEXT = ("I confirm the claim and evidence use only public information, or information I am legally allowed to "
                "publish.")
CONSENT_SHA256 = hashlib.sha256(CONSENT_TEXT.encode()).hexdigest()
MEDIA_TYPES = {".xml": "application/xml", ".json": "application/json"}


def build_check(log_bytes, log_name, commit=None, public=False, label=None):
    """The request body for one tests.pass check on a log."""
    ext = os.path.splitext(log_name)[1].lower()
    params = {"expect_commit": commit.lower()} if commit else {}
    body = {
        "claim": {"method": "tests.pass", "method_major": 1, "assertion": True, "statement": None, "params": params},
        "evidence": [{"slot": "log", "kind": "object", "sha256": hashlib.sha256(log_bytes).hexdigest(),
                      "media_type": MEDIA_TYPES.get(ext, "text/plain"), "name": os.path.basename(log_name),
                      "content_b64": base64.b64encode(log_bytes).decode()}],
        "options": {"visibility": "public" if public else "private"},
    }
    if label:
        body["label"] = label
    if public:
        body["consent"] = True
        body["consent_text_sha256"] = CONSENT_SHA256
    return body


def signed_predicate(answer):
    """The witness's signed statement inside the answer's envelope."""
    return json.loads(base64.b64decode(answer["envelope"]["payload"])).get("predicate", {})


class Witness:
    def __init__(self, key, base=BASE):
        self.key, self.base = key, base.rstrip("/")

    def call(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self.key, "User-Agent": "onedroid-local-check-example"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            raw = e.read()
            e.close()
            try:
                return e.code, json.loads(raw or b"null")
            except ValueError:
                return e.code, {"error": raw[:300].decode("utf-8", "replace")}

    def check(self, body, wait_seconds=600):
        """POST the check; a 202 answer is polled until the job is done."""
        status, answer = self.call("POST", "/checks", body)
        deadline = time.monotonic() + wait_seconds
        while status == 202 and time.monotonic() < deadline:
            time.sleep(5)
            status, job = self.call("GET", "/checks/" + answer["job_id"])
            if status == 200 and job.get("state") == "done":
                return 200, job.get("result") or job.get("answer") or job
            if status == 200 and job.get("state") == "failed":
                return 500, job
            status = 202 if status == 200 else status
        return status, answer

    def keep(self, answer, public):
        body = {"envelope": answer["envelope"]}
        if answer.get("disclosure") is not None:
            body["disclosure"] = answer["disclosure"]
        if public:
            body["consent"] = True
            body["consent_text_sha256"] = CONSENT_SHA256
        return self.call("POST", f"/records/{answer['record_id']}/keep", body)[0]


def read_key(key_file):
    if key_file:
        with open(key_file, encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get("ONEDROID_WITNESS_KEY", "").strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", help="the test log: JUnit XML, pytest -rA output, go test -json or Jest --json")
    ap.add_argument("--commit", help="the commit the tests ran on (7-40 hex); the log must name the same commit")
    ap.add_argument("--public", action="store_true", help="make the record public and keep it (you consent to publish the log)")
    ap.add_argument("--label", help="a short public title for the record, e.g. 'my-project tests pass at abc1234'")
    ap.add_argument("--key-file", help="read the API key from this file instead of ONEDROID_WITNESS_KEY")
    ap.add_argument("--base", default=BASE, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    key = read_key(a.key_file)
    if not key:
        print("witness_check: no API key (set ONEDROID_WITNESS_KEY or pass --key-file)", file=sys.stderr)
        return 2
    with open(a.log, "rb") as f:
        log = f.read()
    w = Witness(key, a.base)
    status, answer = w.check(build_check(log, a.log, a.commit, a.public, a.label))
    if status != 200 or not answer.get("envelope"):
        print(f"witness_check: the witness answered {status}: {json.dumps(answer)[:400]}", file=sys.stderr)
        return 2
    pred = signed_predicate(answer)
    rid = answer["record_id"]
    print("record id:", rid)
    print("outcome:  ", pred.get("outcome"), "| finding:", pred.get("finding"))
    print("statement:", pred.get("statement") or pred.get("rendered_statement") or "")
    print("price:    ", (answer.get("price") or {}).get("credits"), "credit(s)")
    if a.public:
        kept = w.keep(answer, public=True)
        print("kept:     ", kept)
        if kept != 200:
            print("witness_check: the record was not kept, so it is not public", file=sys.stderr)
            return 2
        print("public record:", RECORD_PAGE + rid)
    else:
        print("private record: run with --public to publish it")
    return 0 if pred.get("outcome") == "SUPPORTED" else 1


if __name__ == "__main__":
    sys.exit(main())
