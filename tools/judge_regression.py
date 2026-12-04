#!/usr/bin/env python3
"""Run the public judge regression set (tests_claim/fixtures/judge_regression/cases.jsonl) on a witness and compare.

usage: python3 tools/judge_regression.py --base URL --key-file FILE [--cases PATH] [--only ID ...] [--keep]

Each case is one judge.supports call (a public record, not kept unless --keep: a private one keeps the quotes and exception spans out of
its payload; the case's models, default google/gemma-4-31b-it) on the case's inline evidence text, which is public by the
folder's rule. A case MATCHes when the record's outcome is the expected one and:
- must_quote: some model run's quote overlaps that span of the evidence text;
- must_not_exception: no span the exception check verified overlaps it;
- must_exception: some span the exception check verified overlaps it.
It prints one line per case (case, expected, got, MATCH or MISMATCH, why, credits) and the total credits, and exits 1 on any
mismatch or failed call. It calls models and spends credits, so it is not a CI job. The offline checks of the set itself
are tests_claim/test_judge_regression_set.py.

A pass on this set is NOT a quality measure: these are public cases the judge's builder tunes against (see the folder's
README.md). The D106 re-run and trilix's sealed holdout measure quality.

The key file is either one key on a line, or a JSON object {key: issued} (the dev keys file: the earliest is used). The key
goes only into the Authorization header and is never printed."""
import argparse
import base64
import hashlib
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

try:  # run as a file; piped on stdin into a pod (python3 -I - ... < tools/judge_regression.py) pass --cases
    DEFAULT_CASES = str(pathlib.Path(__file__).resolve().parent.parent / "tests_claim" / "fixtures" / "judge_regression"
                        / "cases.jsonl")
except NameError:
    DEFAULT_CASES = None
DEFAULT_MODELS = ["google/gemma-4-31b-it"]


def load_cases(path):
    rows = []
    for n, line in enumerate(pathlib.Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            rows.append(json.loads(line))
    return rows


def read_key(path):
    text = pathlib.Path(path).read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        keys = json.loads(text)
        return sorted(keys, key=lambda k: keys[k])[0]
    return text.splitlines()[0].strip()


def overlaps(span, spans):
    a, b = span
    return any(s.get("start", 0) < b and a < s.get("end", 0) for s in spans)


def compare(case, pred):
    """(match, why) for one record predicate against its case. Pure."""
    got = pred.get("outcome")
    j = pred.get("judgment") or {}
    why = []
    if got != case["expected"]:
        why.append(f"outcome {got} (reason {pred.get('reason')}), expected {case['expected']}")
    quotes = [q for r in j.get("runs") or [] for q in (r.get("quotes") or []) if q.get("source", 0) == 0]
    exc = [s for s in ((j.get("exception_check") or {}).get("verified") or []) if s.get("source", 0) == 0]
    if case.get("must_quote") and not overlaps(case["must_quote"], quotes):
        why.append(f"no run quoted {case['must_quote']} (quotes {[[q.get('start'), q.get('end')] for q in quotes]})")
    if case.get("must_not_exception") and overlaps(case["must_not_exception"], exc):
        why.append(f"the exception check fired on {case['must_not_exception']} (verified "
                   f"{[[s.get('start'), s.get('end')] for s in exc]})")
    caught_by_runs = False
    if case.get("must_exception") and not overlaps(case["must_exception"], exc):
        # the exception check runs only after an agreed judged-supports (judge_supports.exception_check_applies, 1.3.0):
        # when the judge's own runs already contradict the claim, the check never runs. Only a row marked outcome_only
        # accepts that (it guards the outcome, not the check); every other must_exception row needs the check itself, so a
        # fix that switches the check off fails it (trilix's review of #41: per row, never global).
        if case.get("outcome_only") and pred.get("reason") == "judged-contradicted" and got == "NOT_SUPPORTED":
            caught_by_runs = True
        else:
            why.append(f"the exception check did not fire on {case['must_exception']} (verified "
                       f"{[[s.get('start'), s.get('end')] for s in exc]})")
    if why:
        return False, "; ".join(why)
    return True, ("ok (outcome_only row: caught by the judge's own runs, judged-contradicted; the exception check did not run)"
                  if caught_by_runs else "ok")


def request_body(case):
    data = case["evidence"]["text"].encode("utf-8")
    item = {"slot": "evidence", "kind": "object", "sha256": hashlib.sha256(data).hexdigest(),
            "media_type": case["evidence"].get("media_type", "text/plain"), "name": case["evidence"].get("name", "evidence.txt"),
            "content_b64": base64.b64encode(data).decode("ascii")}
    claim = {"method": "judge.supports", "method_major": 1, "assertion": True, "statement": case["statement"], "params": {}}
    # public: a private record keeps the judgment's quotes and exception spans out of its payload (the body is committed,
    # not disclosed), so the span checks could not run. Every case's evidence is public by the folder's rule.
    options = {"visibility": "public", "models": {"ids": case.get("models") or DEFAULT_MODELS}}
    return {"claim": claim, "evidence": [item], "options": options}


def call(base, key, method, path, body=None):
    h = {"Authorization": "Bearer " + key}
    if body is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers=h)
    try:
        with urllib.request.urlopen(req, timeout=400) as r:
            code, out = r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except ValueError:
            return e.code, None
    if code == 202 and isinstance(out, dict) and out.get("job_id"):  # a long call answers as a job
        for _ in range(200):
            time.sleep(2)
            jc, job = call(base, key, "GET", f"/v1/jobs/{out['job_id']}")
            if jc == 200 and job.get("state") == "done":
                return 200, job["answer"]
            if jc != 200 or job.get("state") == "failed":
                return (job or {}).get("http_status") or jc, (job or {}).get("error") or job
    return code, out


def main(argv=None, out=sys.stdout):
    ap = argparse.ArgumentParser(prog="judge_regression")
    ap.add_argument("--base", required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--cases", default=DEFAULT_CASES)
    ap.add_argument("--cases-b64", help="the cases file as base64 (piped into a pod whose filesystem is read-only)")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--keep", action="store_true",
                    help="keep each record (POST /v1/records/<id>/keep with its envelope), so others can read it later; "
                         "an unkept record answers 404 once it expires")
    a = ap.parse_args(argv)
    key, base = read_key(a.key_file), a.base.rstrip("/")
    if a.cases_b64:
        rows = [json.loads(x) for x in base64.b64decode(a.cases_b64).decode("utf-8").splitlines() if x.strip()]
    elif a.cases:
        rows = load_cases(a.cases)
    else:
        ap.error("--cases or --cases-b64")
    cases = [c for c in rows if not a.only or c["id"] in a.only]
    bad, total = 0, 0
    for c in cases:
        code, rec = call(base, key, "POST", "/v1/witness", request_body(c))
        if code != 200:
            bad += 1
            print(f"{c['id']}  expected {c['expected']}  got HTTP {code}  MISMATCH  {json.dumps(rec)[:300]}", file=out)
            continue
        pred = json.loads(base64.b64decode(rec["envelope"]["payload"]))["predicate"]
        credits = (rec.get("price") or {}).get("credits", 0)
        total += credits or 0
        ok, why = compare(c, pred)
        bad += 0 if ok else 1
        mode = "  [outcome_only]" if c.get("outcome_only") else ("  [strict]" if c.get("must_exception") else "")
        kept = ""
        if a.keep:
            kc, _ = call(base, key, "POST", f"/v1/records/{rec['record_id']}/keep", {"envelope": rec["envelope"]})
            kept = f" | keep HTTP {kc}"
            if kc != 200:
                bad += 1
        print(f"{c['id']}{mode}  expected {c['expected']}  got {pred.get('outcome')} ({pred.get('reason')})  "
              f"{'MATCH' if ok else 'MISMATCH'}  {why}  | record {rec['record_id']} | judge.supports "
              f"{(pred.get('method') or {}).get('version')} | credits {credits}{kept}", file=out)
    print(f"{len(cases) - bad} of {len(cases)} match | credits {total}", file=out)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
