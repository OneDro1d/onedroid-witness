"""judge.supports 1.11.0: the exception check's prompt leaves out context that keeps the claim true (trilix's gate on #41).

The 1.10.0 check asks for every "condition, limit, exception or qualification which the STATEMENT leaves out". It fired on
"with our partners" beside "the CDC launched the campaign" (record 917e5ad8, judge.supports 1.8.0, deterministic;
regression row cdc-campaign-with-partners). 1.11.0 adds ONE sentence: a passage that only adds detail, context, a co-actor, a
partner, a means or a place, while the statement stays true as worded, is not such a passage. Its example is not taken from
the regression set, so the set stays a check rather than a tuning target. Everything else in the prompt, and the five other
prompts, are byte for byte those of 1.10.0. Whether the model follows the sentence is measured live (the set, then trilix's
D106 re-run), not here."""
import hashlib
import unittest

from claim_witness.methods import judge_supports as js

SENTENCE = (" A passage that only adds detail, context, a co-actor, a partner, a means or a place, while the STATEMENT stays true "
            "as worded, is not such a passage (for example, \"the museum built the new wing\" beside \"built it with a grant "
            "from the city\": the museum still built it).")
EXCEPTIONS_1_10_0 = "8751214a8a182b3e2a3f4988da84c763fbc8cb2536bcb6ca3b9251bcb8366a45"
OTHERS_1_10_0 = {  # suffix -> sha256 of the 1.10.0 file
    "": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
    "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
    "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
    "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae",
    "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
}
# words of the public regression set's cases (tests_claim/fixtures/judge_regression/cases.jsonl): none may be in the prompt
SET_WORDS = ("CDC", "American Medical Association", "campaign", "Starter", "exports", "run fee", "own model key", "credits")


class ExceptionPrompt(unittest.TestCase):
    """Since 1.12.0 (test_judge_exception_restated) the current prompt changes this sentence's list and adds one more; the
    1.11.0 text is rebuilt from it (text_1_11_0) and checked here as before."""

    def test_the_prompt_is_1_10_0_plus_one_sentence(self):
        from tests_claim.test_judge_exception_restated import text_1_11_0
        text = text_1_11_0(js.exception_prompt_text())
        self.assertEqual(text.count(SENTENCE), 1)
        anchor = "so that the STATEMENT as worded says more than the EVIDENCE allows."
        self.assertTrue(text.split(SENTENCE)[0].endswith(anchor))  # right after the task it narrows
        old = text.replace(SENTENCE, "").encode("utf-8")
        self.assertEqual(hashlib.sha256(old).hexdigest(), EXCEPTIONS_1_10_0)

    def test_the_example_is_not_from_the_regression_set(self):
        text = js.exception_prompt_text()
        for w in SET_WORDS:
            self.assertNotIn(w, text, w)

    def test_the_other_prompts_are_1_10_0_byte_for_byte(self):
        d = js.EXCEPTION_PROMPT_FILE.parent
        for suffix, sha in OTHERS_1_10_0.items():
            p = d / f"judge.supports-{js.VERSION}{suffix}.txt"
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha, p.name)


if __name__ == "__main__":
    unittest.main()
