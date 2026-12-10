"""The exception check's wiring, on the regression set's own rows, with fake models (trilix's review of #41, choice 3).

Dev's real models catch every falsifying exception in their own runs (4 Dec 2026: gemma-4-31b-it on 8 written candidates,
the four decision models on guard-own-key-zero), so no live row exercises the check. These tests do, mechanically: the fake
runs answer judged-supports, and
- for every falsifying-exception row the fake check quotes the row's must_exception passage: the record must come out
  judged-partly-supported (NOT_SUPPORTED) with exactly that span verified, and the set's strict comparison (outcome_only
  dropped) must MATCH;
- for every not-falsifying-context row the fake check answers no exception: the record must stay SUPPORTED.
A rubric change to the exception check must keep these green. Switching the check off fails the first kind."""
import importlib.util
import json
import pathlib
import unittest

from tests_claim import fake_models as fm
from tests_claim.test_d122_judge_a import AGREE, CHECK, JUDGE, ThroughTheApi, chat, claim, obj_item, q, request

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("judge_regression", ROOT / "tools" / "judge_regression.py")
jr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jr)
ROWS = jr.load_cases(ROOT / "tests_claim" / "fixtures" / "judge_regression" / "cases.jsonl")


def span_text(row, key):
    s, e = row[key]
    return row["evidence"]["text"][s:e]


def exceptions(row, passage):
    """judge.supports 1.16.0 (D135): the passage with claim words, here the row's whole statement."""
    return json.dumps({"exceptions": [{"source": 0, "text": passage, "claim_words": row["statement"]}]})


class SetWiring(ThroughTheApi):
    agree_model = AGREE  # 1.16.0: the agree model gives the check's answer, so the check's passage narrows

    def run_row(self, row, supporting, check_answer):
        text, media_type = row["evidence"]["text"], row["evidence"]["media_type"]  # sent as the live run sends it
        items = [{"visible": fm.visible_of(text.encode(), media_type)}]
        self.fake.script(JUDGE, fm.content(chat("judged-supports", [q(items, supporting)])))
        self.fake.script(CHECK, fm.content(check_answer))
        self.fake.script(AGREE, fm.content(check_answer))
        body = request(claim("judge.supports", {}, True, row["statement"]),
                       [obj_item("evidence", text.encode(), media_type, row["evidence"]["name"])], "public",
                       models={"ids": [JUDGE]})
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        return self.pred(out)

    def test_falsifying_rows_are_caught_by_the_check_when_the_runs_say_supports(self):
        rows = [r for r in ROWS if r["kind"] == "falsifying-exception"]
        self.assertTrue(rows)
        for row in rows:
            with self.subTest(row=row["id"]):
                p = self.run_row(row, span_text(row, "rule"), exceptions(row, span_text(row, "must_exception")))
                self.assertEqual((p["finding"], p["outcome"]), ("judged-partly-supported", "NOT_SUPPORTED"))
                verified = [[v["start"], v["end"]] for v in p["judgment"]["exception_check"]["verified"]]
                self.assertEqual(verified, [row["must_exception"]])
                strict = {k: v for k, v in row.items() if k != "outcome_only"}
                self.assertEqual(jr.compare(strict, p), (True, "ok"))

    def test_not_falsifying_rows_stay_supported_when_the_check_finds_nothing(self):
        rows = [r for r in ROWS if r["kind"] == "not-falsifying-context"]
        self.assertTrue(rows)
        for row in rows:
            with self.subTest(row=row["id"]):
                p = self.run_row(row, span_text(row, "must_quote"), json.dumps({"exceptions": []}))
                self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
                self.assertEqual(p["judgment"]["exception_check"]["verified"], [])
                self.assertEqual(jr.compare(row, p), (True, "ok"))


if __name__ == "__main__":
    unittest.main()
