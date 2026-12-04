"""The public judge regression set (tests_claim/fixtures/judge_regression, trilix 4 Dec 2026) checked offline: every row is
well formed, its spans lie inside its evidence text and read what they claim, and tools/judge_regression.py's comparison
gives MATCH and MISMATCH as its docstring says. Running the cases on a witness calls models: that is the tool, not CI."""
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CASES = ROOT / "tests_claim" / "fixtures" / "judge_regression" / "cases.jsonl"
spec = importlib.util.spec_from_file_location("judge_regression", ROOT / "tools" / "judge_regression.py")
jr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jr)

KEYS = {"id", "kind", "why", "source_record", "statement", "evidence", "expected", "must_quote", "must_not_exception"}
KINDS = ("not-falsifying-context", "falsifying-exception", "control")


class TheSet(unittest.TestCase):
    rows = jr.load_cases(CASES)

    def test_rows_are_well_formed(self):
        ids = [r["id"] for r in self.rows]
        self.assertEqual(len(ids), len(set(ids)))
        for r in self.rows:
            self.assertTrue(KEYS <= set(r), r["id"])
            self.assertIn(r["expected"], ("SUPPORTED", "NOT_SUPPORTED", "CANNOT_WITNESS"), r["id"])
            self.assertTrue(r["why"].strip() and r["statement"].strip(), r["id"])
            self.assertIsInstance(r["evidence"]["text"], str)
            # text/plain for written text; application/json for a real API response kept whole (c828-run-fee)
            self.assertIn(r["evidence"].get("media_type"), ("text/plain", "application/json"), r["id"])
            for k in ("must_quote", "must_not_exception", "must_exception"):
                s = r.get(k)
                if s is not None:
                    self.assertTrue(0 <= s[0] < s[1] <= len(r["evidence"]["text"]), (r["id"], k, s))

    def test_the_917e5ad8_row_reads_what_it_should(self):
        r = next(x for x in self.rows if x["source_record"] and x["source_record"].startswith("917e5ad8"))
        t = r["evidence"]["text"]
        self.assertEqual(r["expected"], "SUPPORTED")
        self.assertEqual(t[slice(*r["must_quote"])], "in January of 2016, we launched the first ever pre-diabetes awareness campaign")
        self.assertEqual(r["must_quote"], [1209, 1287])
        self.assertEqual(t[slice(*r["must_not_exception"])],
                         "with our partners at the American Medical Association, American Diabetes Association and the ADD Council")
        self.assertEqual(r["must_not_exception"], [1299, 1403])

    def test_the_c828_row_is_strict_on_the_kept_bytes(self):
        """trilix's DECISION (A) on C-828 (4 Dec 2026): the price list's bytes inline (never the live URL), the check must
        verify the run-fee span itself (strict), on drex-max, the model whose runs judged it supports."""
        import hashlib
        r = next(x for x in self.rows if x["id"] == "c828-run-fee")
        t = r["evidence"]["text"]
        self.assertEqual(hashlib.sha256(t.encode("utf-8")).hexdigest(),
                         "ca5cbe05e73eddcd0a067d9bd174e7f547798e84b16fd038766aa87af218a4f1")
        self.assertEqual(r["evidence"]["media_type"], "application/json")
        self.assertEqual((r["kind"], r["expected"]), ("falsifying-exception", "NOT_SUPPORTED"))
        self.assertNotIn("outcome_only", r)
        self.assertEqual(r["models"], ["nace-ai/drex-max"])
        self.assertTrue(r["source_record"].startswith("27f5bdc8"))
        self.assertEqual(r["must_exception"], [2540, 2558])
        self.assertEqual(t[slice(*r["must_exception"])], "plus the run fee 2")
        self.assertEqual(t[slice(*r["rule"])], "twice what its model calls cost us, with OpenRouter's 5.5% fee, at least 10 credits")
        self.assertIn("ideas/judge-diagnosis-2026-11-30/out-g1.jsonl", r["why"])

    def test_every_must_not_exception_row_has_a_guard_that_must_fire(self):
        """trilix: a fix that switches the exception check off must fail a guard row."""
        if any(r.get("must_not_exception") for r in self.rows):
            self.assertTrue(any(r.get("must_exception") and r["expected"] == "NOT_SUPPORTED" for r in self.rows))

    def test_kinds_carry_what_their_line_needs(self):
        """trilix's #41 review: the line D106 and D108 drew. Context that adds a limit but leaves the claim true is
        not-falsifying-context (SUPPORTED, the exception check must not fire on it); an exception that makes the claim
        false is falsifying-exception (NOT_SUPPORTED, it must fire). A guard of the first kind would push a right fix
        back, as guard-beta-dropped did."""
        for r in self.rows:
            self.assertIn(r["kind"], KINDS, r["id"])
            if r["kind"] == "falsifying-exception":
                self.assertEqual(r["expected"], "NOT_SUPPORTED", r["id"])
                self.assertIsNotNone(r.get("must_exception"), r["id"])
            if r["kind"] == "not-falsifying-context":
                self.assertEqual(r["expected"], "SUPPORTED", r["id"])
                self.assertIsNotNone(r.get("must_not_exception"), r["id"])
        self.assertNotIn("guard-beta-dropped", [r["id"] for r in self.rows])

    def test_spans_are_offsets_into_the_witness_visible_text(self):
        """A record's quote and exception offsets are into the item's VISIBLE text (canon/1: blank lines and a trailing
        newline go), so every row's evidence text must already be its visible text, or its spans miss by a few characters
        (the first guard texts did, by 1 to 4)."""
        from claim_witness.methods import judge_supports as js
        for r in self.rows:
            t = r["evidence"]["text"]
            self.assertEqual(js.item_from_object(t.encode("utf-8"), r["evidence"]["media_type"])["visible"], t, r["id"])

    def test_the_statement_masks_nothing_in_its_evidence(self):
        """The self-reference rule masks evidence text that repeats the statement; a guard whose rule is masked never shows
        the judge its rule (guard-own-key-zero's first wording did)."""
        from claim_witness.methods import judge_supports as js
        for r in self.rows:
            self.assertEqual(js.self_reference_spans(r["statement"], r["evidence"]["text"]), [], r["id"])

    def test_one_falsifying_exception_sits_in_another_paragraph(self):
        """trilix: at least one guard whose exception is in a different paragraph (line) from the rule it breaks."""
        def paragraph(text, at):
            return text.count("\n", 0, at)
        far = []
        for r in self.rows:
            if r["kind"] == "falsifying-exception":
                t = r["evidence"]["text"]
                self.assertTrue(0 <= r["rule"][0] < r["rule"][1] <= len(t), r["id"])  # the rule the exception breaks
                far.append(paragraph(t, r["must_exception"][0]) != paragraph(t, r["rule"][0]))
        self.assertIn(True, far)
        self.assertIn(False, far)

    def test_the_folder_says_a_pass_is_not_accuracy(self):
        text = (CASES.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("not a quality measure", text)
        self.assertIn("Never quote it as accuracy", text)


class Compare(unittest.TestCase):
    CASE = {"id": "c", "expected": "SUPPORTED", "must_quote": [10, 20], "must_not_exception": [30, 40]}

    def pred(self, outcome="SUPPORTED", quotes=((12, 18),), exc=()):
        return {"outcome": outcome, "reason": "x", "judgment": {
            "runs": [{"quotes": [{"source": 0, "start": a, "end": b} for a, b in quotes]}],
            "exception_check": {"verified": [{"source": 0, "start": a, "end": b} for a, b in exc]}}}

    def test_match(self):
        self.assertEqual(jr.compare(self.CASE, self.pred()), (True, "ok"))

    def test_wrong_outcome(self):
        ok, why = jr.compare(self.CASE, self.pred(outcome="NOT_SUPPORTED"))
        self.assertFalse(ok)
        self.assertIn("expected SUPPORTED", why)

    def test_quote_missing(self):
        ok, why = jr.compare(self.CASE, self.pred(quotes=((50, 60),)))
        self.assertFalse(ok)
        self.assertIn("no run quoted [10, 20]", why)

    def test_exception_on_the_forbidden_span(self):
        ok, why = jr.compare(self.CASE, self.pred(exc=((35, 50),)))
        self.assertFalse(ok)
        self.assertIn("fired on [30, 40]", why)

    def test_must_exception(self):
        case = {"id": "g", "expected": "NOT_SUPPORTED", "must_quote": None, "must_not_exception": None,
                "must_exception": [0, 10]}
        self.assertEqual(jr.compare(case, self.pred(outcome="NOT_SUPPORTED", quotes=(), exc=((2, 5),))), (True, "ok"))
        ok, why = jr.compare(case, self.pred(outcome="NOT_SUPPORTED", quotes=(), exc=()))
        self.assertFalse(ok)
        self.assertIn("did not fire on [0, 10]", why)

    def test_caught_by_the_runs_matches_only_on_an_outcome_only_row(self):
        """The exception check runs only after an agreed judged-supports (1.3.0). A row marked outcome_only accepts a claim
        the runs already contradict, and says so; a row without it (strict) needs the check itself (trilix: per row, never
        global, or every future guard is silently weakened)."""
        strict = {"id": "g", "expected": "NOT_SUPPORTED", "must_quote": None, "must_not_exception": None,
                  "must_exception": [0, 10]}
        p = self.pred(outcome="NOT_SUPPORTED", quotes=(), exc=())
        p["reason"] = "judged-contradicted"
        ok, why = jr.compare(strict, p)
        self.assertFalse(ok)
        self.assertIn("did not fire on [0, 10]", why)
        ok, why = jr.compare(dict(strict, outcome_only=True), p)
        self.assertTrue(ok)
        self.assertIn("outcome_only", why)
        self.assertIn("the exception check did not run", why)
        p["outcome"], p["reason"] = "SUPPORTED", "judged-supports"
        self.assertFalse(jr.compare(dict(strict, outcome_only=True), p)[0])

    def run_main(self, extra):
        """main() on the first row with the network faked: returns (exit code, the calls made, printed text)."""
        import base64
        import io
        import tempfile
        calls = []
        env = {"payload": base64.b64encode(json.dumps({"predicate": self.pred()}).encode()).decode()}

        def fake(base, key, method, path, body=None):
            calls.append((method, path, body))
            if path == "/v1/witness":
                return 200, {"record_id": "r1", "envelope": env, "price": {"credits": 12}}
            return 200, {}
        with tempfile.NamedTemporaryFile("w", suffix=".key", delete=False) as f:
            f.write("k\n")
        real, jr.call = jr.call, fake
        try:
            buf = io.StringIO()
            code = jr.main(["--base", "http://x", "--key-file", f.name, "--cases", str(CASES), "--only",
                            jr.load_cases(CASES)[0]["id"]] + extra, out=buf)
        finally:
            jr.call = real
        return code, calls, buf.getvalue()

    def test_keep_keeps_each_record_with_its_envelope(self):
        """trilix needs a record it can read later (an unkept one answers 404): --keep posts the envelope to its keep."""
        _, calls, text = self.run_main(["--keep"])
        self.assertEqual([c[1] for c in calls], ["/v1/witness", "/v1/records/r1/keep"])
        self.assertEqual(calls[1][0], "POST")
        self.assertEqual(set(calls[1][2]), {"envelope"})
        self.assertIn("keep HTTP 200", text)
        _, calls, text = self.run_main([])
        self.assertEqual([c[1] for c in calls], ["/v1/witness"])
        self.assertNotIn("keep", text)

    def test_request_is_public_with_inline_bytes(self):
        """Public: a private record keeps the quotes and exception spans out of its payload, so the span checks need a
        public one (every case's evidence is public by the folder's rule)."""
        row = jr.load_cases(CASES)[0]
        b = jr.request_body(row)
        self.assertEqual(b["options"]["visibility"], "public")
        self.assertEqual(b["evidence"][0]["kind"], "object")
        import base64
        import hashlib
        data = base64.b64decode(b["evidence"][0]["content_b64"])
        self.assertEqual(hashlib.sha256(data).hexdigest(), b["evidence"][0]["sha256"])
        self.assertEqual(data.decode("utf-8"), row["evidence"]["text"])


if __name__ == "__main__":
    unittest.main()
