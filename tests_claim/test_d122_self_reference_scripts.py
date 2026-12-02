"""D122 PR 1, self-reference in scripts written without spaces, and invisible format characters (trilix holdout on #12,
e8fef2f9). H1 and H2 are trilix's cases, verbatim.

- No-space scripts (Han, Hiragana, Katakana incl. halfwidth, Bopomofo, Thai, Lao, Khmer, Myanmar): every character is one
  token, so a claim inside a longer sentence is found; the threshold rule (min(n, max(5, ceil(0.6 n)))) runs over those tokens.
- Unicode format characters (category Cf: zero-width space/joiners, word joiner, BOM, soft hyphen, bidi marks) inside a word do
  not split it; the span's offsets stay those of the visible text, so masking covers them too."""
import unittest

from claim_witness import canon
from claim_witness.methods import judge_supports as js
from tests_claim import test_d122_judge_a as base


def spans(statement, text, media="text/plain"):
    it = js.item_from_object(text.encode("utf-8"), media)
    return js.self_reference_spans(statement, it["visible"]), it["visible"]


def only_punct(s):
    return all(not c.isalnum() for c in s)


class NoSpaceScripts(unittest.TestCase):
    def test_h1_chinese_claim_inside_a_longer_sentence_is_masked(self):
        claim = "代码重新计算所有总数"
        s, vis = spans(claim, "我们承诺代码重新计算所有总数，每天都是如此。")
        self.assertEqual(len(s), 1, f"no-space script: claim inside a longer sentence not found; visible={vis!r}")
        a, b = s[0]
        self.assertTrue(vis[a:b].startswith(claim) and only_punct(vis[a + len(claim):b]), vis[a:b])
        self.assertTrue(vis[:a].endswith("我们承诺"), "only the claim is masked, not the words before it")

    def test_h2_japanese_claim_inside_a_longer_sentence_is_masked(self):
        claim = "合計はすべてコードで再計算されます"
        s, vis = spans(claim, "当社では合計はすべてコードで再計算されますので安心です。")
        self.assertEqual(len(s), 1, f"no-space script: claim inside a longer sentence not found; visible={vis!r}")
        a, b = s[0]
        self.assertEqual(vis[a:b], claim)

    def test_thai_claim_inside_a_longer_sentence_is_masked(self):
        claim = "โค้ดคำนวณยอดรวมใหม่ทั้งหมด"
        s, vis = spans(claim, "เราสัญญาว่าโค้ดคำนวณยอดรวมใหม่ทั้งหมดทุกวัน")
        self.assertEqual(len(s), 1, vis)
        self.assertEqual(vis[s[0][0]:s[0][1]], canon.normalise(claim))  # NFKC splits SARA AM (U+0E33) into two code points

    def test_halfwidth_katakana_is_found_after_normalisation(self):
        s, vis = spans("コードで再計算されます", "当社ではｺｰﾄﾞで再計算されますので安心です。")
        self.assertEqual(len(s), 1, vis)

    def test_a_few_shared_characters_are_not_an_occurrence(self):
        # 10-character claim: 6 contiguous characters are needed; this sentence shares 3 (所有总) and 2 (计算)
        s, vis = spans("代码重新计算所有总数", "我们计算了所有总量的一部分。")
        self.assertEqual(s, [], vis)

    def test_the_threshold_runs_over_characters(self):
        claim = "代码重新计算所有总数"  # 10 characters: 6 needed
        self.assertEqual(len(spans(claim, "他说重新计算所需的数字。")[0]), 0)  # 重新计算所 = 5 contiguous claim characters
        self.assertEqual(len(spans(claim, "他说重新计算所有人。")[0]), 1)  # 重新计算所有 = 6 contiguous claim characters

    def test_korean_with_spaces_still_works_by_words(self):
        claim = "코드가 모든 합계를 다시 계산합니다"
        s, vis = spans(claim, "우리는 약속합니다. 코드가 모든 합계를 다시 계산합니다. 매일.")
        self.assertEqual(len(s), 1, vis)

    def test_through_the_api_a_chinese_self_page_never_reaches_a_model(self):
        t = base.AThroughTheApi("test_1_through_the_api_nothing_left_no_model_run_fee_only")
        t.setUp()
        try:
            code, out = t.call(statement="代码重新计算所有总数", page="代码重新计算所有总数。")
            self.assertEqual(code, 200, out)
            p = t.pred(out)
            self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "self-reference", "CANNOT_WITNESS"))
            self.assertEqual(t.fake.model_requests(), [])
        finally:
            t.tearDown()


class FormatCharacters(unittest.TestCase):
    def test_p1a_zero_width_space_inside_a_claim_word(self):
        text = "Pricing\nSums and tables are recom​puted by code, never judged by a model.\nEvery check costs ten credits."
        s, vis = spans(base.CLAIM, text)
        self.assertEqual(len(s), 1, vis)
        a, b = s[0]
        self.assertIn("​", vis[a:b], "the masked span covers the invisible character too")
        self.assertTrue(vis[a:b].startswith("Sums"))

    def test_soft_hyphen_word_joiner_and_bom_inside_words(self):
        for ch in ("­", "⁠", "﻿", "‌", "‍", "‎"):
            text = f"Sums and tables are recom{ch}puted by co{ch}de, never judged by a model."
            s, vis = spans(base.CLAIM, text)
            self.assertEqual(len(s), 1, (hex(ord(ch)), vis))

    def test_format_characters_in_the_statement_too(self):
        s, vis = spans("Sums and tables are recom​puted by code, never judged by a model.",
                       "Sums and tables are recomputed by code, never judged by a model.")
        self.assertEqual(len(s), 1, vis)

    def test_a_format_character_between_words_is_not_a_word(self):
        self.assertFalse(js.has_text("​ ­ ﻿"))


if __name__ == "__main__":
    unittest.main()
