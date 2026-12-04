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

KEYS = {"id", "why", "source_record", "statement", "evidence", "expected", "must_quote", "must_not_exception"}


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
            self.assertEqual(r["evidence"].get("media_type"), "text/plain", r["id"])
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

    def test_every_must_not_exception_row_has_a_guard_that_must_fire(self):
        """trilix: a fix that switches the exception check off must fail a guard row."""
        if any(r.get("must_not_exception") for r in self.rows):
            self.assertTrue(any(r.get("must_exception") and r["expected"] == "NOT_SUPPORTED" for r in self.rows))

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
