"""D135 follow-up (trilix's gate on PR #68, surviving mutant M8): an exception's claim words get a floor of their own.

Until this commit the claim words an exception names were held only to the quote floor (MIN_QUOTE_CHARS = 2 non-space
characters, via claim_words_span). A model that answers claim words "is" or "on" then names a verbatim span of almost any
statement, both models "agree" on it, and the passage narrows the claim: the claim-words rule D135 rests on goes hollow.

Now a kept passage's claim words must hold at least one word of MIN_CLAIM_WORD_LETTERS (4) or more letters that is not in
CLAIM_WORD_STOPWORDS, a small explicit list of English function words (articles, pronouns, auxiliary and modal verbs,
prepositions, conjunctions). Words that LIMIT or QUANTIFY ("only", "never", "every", "each", "none", "without", "unless",
"until", ...) are content: they are exactly what an exception is about. A passage whose claim words fail the floor is dropped
(never narrows) with its own why, "claim-words-too-short" (js.CLAIM_WORDS_TOO_SHORT), in the check reading and the agree
reading alike, as claim-words-not-in-statement is: fail open, the judge's finding stands.

The fake models cannot reason: the tests script their answers."""
import json
import unittest

from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import test_judge_exception_agree as base

TOO_SHORT = "claim-words-too-short"
# the statement holds "is" as a word: a verbatim span the quote floor (2 characters) lets through
STATEMENT = "A OneDroid Evidence record is checked offline"
PAGE = base.VERIFY_DOC
PASSAGE = base.ANCHOR
JUDGE_RUN = base.decision(8765, 350, 885, 8148)


def decide(first, second):
    return js.decide(STATEMENT, True, [base.item(PAGE)], [JUDGE_RUN], 1, check_output=first, agree_output=second)


def whys(reading):
    return [x["why"] for x in reading["dropped"]]


class Floor(unittest.TestCase):
    """js.claim_words_enough(words): at least one word of 4+ letters that is not a stopword."""

    def test_the_named_why_and_the_numbers(self):
        self.assertEqual(js.CLAIM_WORDS_TOO_SHORT, TOO_SHORT)
        self.assertEqual(js.MIN_CLAIM_WORD_LETTERS, 4)
        self.assertNotEqual(js.CLAIM_WORDS_TOO_SHORT, js.WORDS_NOT_IN_STATEMENT)
        self.assertNotEqual(js.CLAIM_WORDS_TOO_SHORT, js.NO_CLAIM_WORDS)

    def test_short_spans_fail(self):
        for w in ("is", "on", "a", "x", "ab", "abc", "GPT", "v2", "4.0", "1 2 3", "", "   ", "--"):
            with self.subTest(w=w):
                self.assertFalse(js.claim_words_enough(w))

    def test_stopword_only_spans_fail(self):
        for w in ("the", "has a", "is on", "with their", "this", "that", "these those", "from", "into", "than then",
                  "there here", "have", "will", "would", "should", "could", "does", "This", "THEIR", "with, from: into"):
            with self.subTest(w=w):
                self.assertFalse(js.claim_words_enough(w))

    def test_a_content_word_passes(self):
        for w in ("offline", "checked offline", "is offline", "the warranty", "Linux", "runs on Linux and macOS",
                  "withdrawCollateral", "KST1 loan", "open-source"):
            with self.subTest(w=w):
                self.assertTrue(js.claim_words_enough(w))

    def test_a_limiting_word_alone_passes(self):
        for w in ("only", "Only", "never", "every", "each", "none", "nobody", "without", "except", "unless", "until",
                  "before", "after"):
            with self.subTest(w=w):
                self.assertTrue(js.claim_words_enough(w))

    def test_limiting_and_quantifying_words_are_never_stopwords(self):
        for w in ("only", "never", "every", "each", "none", "nobody", "all", "any", "some", "without", "except", "unless",
                  "until", "before", "after", "over", "under", "within", "since", "most", "least", "always"):
            with self.subTest(w=w):
                self.assertNotIn(w, js.CLAIM_WORD_STOPWORDS)

    def test_the_brief_s_function_words_are_stopwords(self):
        for w in ("the", "a", "an", "is", "are", "was", "be", "been", "on", "in", "at", "of", "to", "for", "with", "and",
                  "or", "but", "this", "that", "these", "those", "its", "their", "from", "into", "than", "then", "there",
                  "here", "have", "has", "will", "would", "should", "could", "does"):
            with self.subTest(w=w):
                self.assertIn(w, js.CLAIM_WORD_STOPWORDS)

    def test_not_a_string_fails(self):
        for w in (None, 4, ["offline"]):
            with self.subTest(w=w):
                self.assertFalse(js.claim_words_enough(w))


class BothModelsAnswerIs(unittest.TestCase):
    """trilix's M8: both models return the same passage with claim words "is", a verbatim span of the statement."""

    def test_the_span_is_verbatim_so_only_the_floor_can_drop_it(self):
        self.assertIsNotNone(js.claim_words_span("is", STATEMENT))

    def test_dropped_too_short_and_the_support_stands(self):
        ans = base.exc((PASSAGE, "is"))
        d = decide(ans, ans)
        self.assertEqual((d["finding"], d["reason"], base.outcome(d)), ("judged-supports", "judged-supports", "SUPPORTED"))
        ec = d["exception_check"]
        self.assertEqual(ec["state"], "ok")
        self.assertEqual(ec["verified"], [])
        self.assertEqual(whys(ec), [TOO_SHORT])
        self.assertEqual(ec["agreement"], {"state": "not-asked"})  # nothing kept: no second call

    def test_the_agree_reading_drops_it_too(self):
        d = decide(base.exc((PASSAGE, "offline")), base.exc((PASSAGE, "is")))
        self.assertEqual((d["finding"], base.outcome(d)), ("judged-supports", "SUPPORTED"))
        a = d["exception_check"]["agreement"]
        self.assertEqual(a["state"], "disagree")
        self.assertEqual(a["verified"], [])
        self.assertEqual(whys(a), [TOO_SHORT])

    def test_other_verbatim_spans_without_a_content_word_are_dropped_the_same_way(self):
        for w in ("is", "ne", "rd is"):  # "ne" and "rd is": verbatim fragments of "OneDroid" / "record is"
            with self.subTest(w=w):
                self.assertIsNotNone(js.claim_words_span(w, STATEMENT))
                ans = base.exc((PASSAGE, w))
                d = decide(ans, ans)
                self.assertEqual(d["finding"], "judged-supports")
                self.assertEqual(whys(d["exception_check"]), [TOO_SHORT])

    def test_a_content_word_beside_a_stopword_is_kept(self):
        for w in ("is checked", "record is"):  # "checked", "record": content words of 4+ letters
            with self.subTest(w=w):
                ans = base.exc((PASSAGE, w))
                self.assertEqual(decide(ans, ans)["finding"], "judged-partly-supported")

    def test_exception_check_drops_it_with_its_own_why(self):
        items = js.prepare(STATEMENT, True, [base.item(PAGE)])["items"]
        chk = js.exception_check(base.exc((PASSAGE, "is")), items, STATEMENT)
        self.assertEqual(chk["verified"], [])
        self.assertEqual(len(chk["dropped"]), 1)
        self.assertEqual(chk["dropped"][0]["why"], TOO_SHORT)
        self.assertEqual(set(chk["dropped"][0]), {"source", "start", "end", "why"})  # offsets only, no prose

    def test_not_in_the_statement_is_said_before_too_short(self):
        items = js.prepare(STATEMENT, True, [base.item(PAGE)])["items"]
        chk = js.exception_check(base.exc((PASSAGE, "on")), items, STATEMENT)  # the statement holds "On", never "on"
        self.assertEqual(whys(chk), [js.WORDS_NOT_IN_STATEMENT])
        chk = js.exception_check(base.exc((PASSAGE, "  ")), items, STATEMENT)
        self.assertEqual(whys(chk), [js.NO_CLAIM_WORDS])


class AContentWordStillNarrows(unittest.TestCase):
    def test_offline_both_agree_narrows(self):
        ans = base.exc((PASSAGE, "offline"))
        d = decide(ans, ans)
        self.assertEqual((d["finding"], base.outcome(d)), ("judged-partly-supported", "NOT_SUPPORTED"))
        ec = d["exception_check"]
        self.assertEqual(ec["verified"][0]["claim"]["words"], "offline")
        self.assertEqual(ec["agreement"]["state"], "agree")

    def test_the_nine_real_cases_are_unchanged(self):
        for c in base.UNFAIR:
            with self.subTest(rid=c.rid):
                self.assertEqual(c.decide()["finding"], "judged-supports")
        for c in base.FAIR:
            with self.subTest(rid=c.rid):
                self.assertEqual(c.decide()["finding"], "judged-partly-supported")
                for reading in (c.decide()["exception_check"], c.decide()["exception_check"]["agreement"]):
                    self.assertNotIn(TOO_SHORT, whys(reading))


class YouCanOnlyBuy(unittest.TestCase):
    """trilix 9af1b69a: the real C-015 claim words "you can only buy" hold one 4+ letter word, "only", a limiting word.
    They pass the floor, and when both models name them the passage still narrows the claim. A floor that put "only"
    among the stopwords (mutant M9) would drop this passage and let a real limit through."""

    ONLY_BUY_STATEMENT = "On this site you can only buy the token"

    def only_buy_decide(self, first, second):
        return js.decide(self.ONLY_BUY_STATEMENT, True, [base.item(PAGE)], [JUDGE_RUN], 1,
                         check_output=first, agree_output=second)

    def test_you_can_only_buy_passes_the_floor(self):
        self.assertTrue(js.claim_words_enough("you can only buy"))
        self.assertIsNotNone(js.claim_words_span("you can only buy", self.ONLY_BUY_STATEMENT))

    def test_you_can_only_buy_narrows_when_both_models_agree(self):
        ans = base.exc((PASSAGE, "you can only buy"))
        d = self.only_buy_decide(ans, ans)
        self.assertEqual((d["finding"], base.outcome(d)), ("judged-partly-supported", "NOT_SUPPORTED"))
        ec = d["exception_check"]
        self.assertEqual(ec["verified"][0]["claim"]["words"], "you can only buy")
        self.assertNotIn(TOO_SHORT, whys(ec))
        self.assertEqual(ec["agreement"]["state"], "agree")


class DatamarkedClaimWords(unittest.TestCase):
    """trilix (M12): the model returns claim words DATAMARKED ("canˆbuy", U+02C6 between words, as in the C-007 raw
    output). ˆ counts as a letter, so the raw "canˆbuy" reads as one 7-letter word and would pass a floor run on the
    model's text. The floor reads the statement span the words map to ("can buy": no word of 4+ letters that is not a
    stopword), so the passage is dropped claim-words-too-short in both readings and the support stands."""

    DM_STATEMENT = "You can buy with any token on Arbitrum."
    DM_WORDS = "canˆbuy"

    def dm_decide(self, first, second):
        return js.decide(self.DM_STATEMENT, True, [base.item(PAGE)], [JUDGE_RUN], 1, check_output=first, agree_output=second)

    def test_the_datamarked_words_map_to_a_short_span(self):
        span = js.claim_words_span(self.DM_WORDS, self.DM_STATEMENT)
        self.assertIsNotNone(span)
        self.assertEqual(self.DM_STATEMENT[span[0]:span[1]], "can buy")
        self.assertFalse(js.claim_words_enough("can buy"))

    def test_datamarked_short_words_are_dropped_in_the_check_reading(self):
        ans = base.exc((PASSAGE, self.DM_WORDS))
        d = self.dm_decide(ans, ans)
        self.assertEqual((d["finding"], base.outcome(d)), ("judged-supports", "SUPPORTED"))
        self.assertEqual(whys(d["exception_check"]), [TOO_SHORT])
        self.assertEqual(d["exception_check"]["agreement"], {"state": "not-asked"})

    def test_datamarked_short_words_are_dropped_in_the_agree_reading(self):
        d = self.dm_decide(base.exc((PASSAGE, "token on Arbitrum")), base.exc((PASSAGE, self.DM_WORDS)))
        self.assertEqual((d["finding"], base.outcome(d)), ("judged-supports", "SUPPORTED"))
        a = d["exception_check"]["agreement"]
        self.assertEqual(a["state"], "disagree")
        self.assertEqual(whys(a), [TOO_SHORT])


class ThroughTheApi(base.ThroughTheApi):
    """The witness end to end: both fake models answer claim words "be" (a verbatim span of C_3CEF0751's statement "A OneDroid
    Evidence record can be checked offline"): dropped, the agree model is not asked, SUPPORTED."""

    def test_both_answer_be_supported_and_the_agree_model_is_not_asked(self):
        ans = base.exc((PASSAGE, "be"))
        self.fake.script(base.CHECK, fm.content(ans))
        self.fake.script(base.AGREE, fm.content(ans))
        out, p = self.call()
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertEqual(self.models_asked(), [base.JUDGE, base.CHECK])
        ec = p["judgment"]["exception_check"]
        self.assertEqual(ec["verified"], [])
        self.assertEqual(whys(ec), [TOO_SHORT])
        self.assertEqual(ec["agreement"], {"state": "not-asked"})
        self.assertNotIn('"be"', json.dumps(ec))  # the dropped passage keeps offsets and why, not the claim words


if __name__ == "__main__":
    unittest.main()
