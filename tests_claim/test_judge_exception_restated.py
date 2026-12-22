"""judge.supports 1.12.0: the exception check does not quote a passage that restates the claim (D106 run 3, trilix a89d9aec).

Run 3 turned two judged-supports claims down to judged-partly-supported (NOT_SUPPORTED) on a check quote that limits nothing:
one quoted where the claim's backported fixes came from (an origin, which 1.11.0's carve-out did not name), the other a lone
heading word. Both pages SAY the statement; the check quoted the passage that says it. 1.12.0 makes two changes to the
exception prompt and nothing else:
1. the 1.11.0 carve-out names one more kind of passage that keeps the claim true: where something came from (its source or
   origin);
2. right after the example, one test the model applies before quoting: if the passage is true, is every word of the
   STATEMENT still true? If yes, it is not quoted.
The five other prompts are 1.11.0's byte for byte. Whether the model follows the prompt is measured live on dev's check model
(the public set, which gains two rows of these shapes, written for it: restated-with-origin, restated-number-change), not
here. The run-3 cases are private and are not in this repository."""
import hashlib
import unittest

from claim_witness.methods import judge_supports as js

LIST_1_11_0 = "a co-actor, a partner, a means or a place,"
LIST_1_12_0 = "a co-actor, a partner, a means, a place, or where something came from (its source or origin),"
EXAMPLE_END = "the museum still built it)."
TEST = (" Before you quote a passage, ask: if the passage is true, is every word of the STATEMENT still true? If yes, do not"
        " quote it.")
EXCEPTIONS_1_11_0 = "a632c9b203a09afb8fc66d7d31c3edfae467f85ee891fc4008a4065a4fa05ee6"
OTHERS_1_11_0 = {  # suffix -> sha256 of the 1.11.0 file
    "": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
    "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
    "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
    "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae",
    "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
}
# words of the public regression set's rows, the two new ones included: none may be in the prompt
SET_WORDS = ("CDC", "American Medical Association", "campaign", "Starter", "exports", "run fee", "own model key", "credits",
             "quillkit", "Lumen", "backports", "beta", "log retention", "basic accounts", "days of logs")


def text_1_11_0(text):
    """The 1.11.0 exception prompt, from 1.12.0's by undoing its two changes (each must occur once)."""
    assert text.count(LIST_1_12_0) == 1 and text.count(EXAMPLE_END + TEST) == 1
    return text.replace(EXAMPLE_END + TEST, EXAMPLE_END).replace(LIST_1_12_0, LIST_1_11_0)


class ExceptionPrompt(unittest.TestCase):
    def test_version(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(js.EXCEPTION_PROMPT_FILE.name, "judge.supports-1.18.0-exceptions.txt")

    def test_the_prompt_is_1_11_0_with_two_changes(self):
        text = js.exception_prompt_text()
        self.assertEqual(text.count(LIST_1_12_0), 1)
        self.assertEqual(text.count(TEST), 1)
        self.assertTrue(text.split(TEST)[0].endswith(EXAMPLE_END))  # the test follows the example it extends
        self.assertEqual(hashlib.sha256(text_1_11_0(text).encode("utf-8")).hexdigest(), EXCEPTIONS_1_11_0)
        self.assertEqual(js.exception_prompt_sha256(), hashlib.sha256(text.encode("utf-8")).hexdigest())

    def test_no_word_of_the_regression_set_is_in_the_prompt(self):
        text = js.exception_prompt_text()
        for w in SET_WORDS:
            self.assertNotIn(w, text, w)

    def test_the_other_prompts_are_1_11_0_byte_for_byte(self):
        d = js.EXCEPTION_PROMPT_FILE.parent
        for suffix, sha in OTHERS_1_11_0.items():
            p = d / f"judge.supports-1.18.0{suffix}.txt"
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha, p.name)

    def test_the_set_has_the_two_restated_rows(self):
        import json
        import pathlib
        p = pathlib.Path(__file__).resolve().parent / "fixtures" / "judge_regression" / "cases.jsonl"
        rows = {r["id"]: r for r in map(json.loads, p.read_text(encoding="utf-8").splitlines())}
        a, b = rows["restated-with-origin"], rows["restated-number-change"]
        self.assertEqual(a["evidence"]["text"][slice(*a["must_not_exception"])],
                         "backports of security fixes from quillkit 5.0.beta3")
        self.assertEqual(b["evidence"]["text"][slice(*b["must_not_exception"])], "30 days of logs for basic accounts, up from 14!")
        for r in (a, b):
            self.assertEqual((r["kind"], r["expected"]), ("not-falsifying-context", "SUPPORTED"))


if __name__ == "__main__":
    unittest.main()
