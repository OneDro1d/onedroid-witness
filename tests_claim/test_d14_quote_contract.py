"""D14 contract 2 (Michal's "D14 A", Slack C0CDYK0D6KW/1797816709.669759): the quote check. Generated inputs, fixed seeds,
standard library only.

quote.in-source answers whether a source holds a passage after canon/1 on both, and judge.supports verifies a model's quote
"as quote.in-source does" (find_quote). Readers and agents copy quotes out of the canon/1 text the witness shows them, so a
passage copied from that text must be found again, at the same place, by both. Until now only fixed examples checked it.

The contract, over generated plain-text sources (curly quotes, dashes, ellipses, ligatures, fullwidth letters, combining
marks, odd spaces, CR/LF, relative times):
  Q1  canon/1 is stable: normalise(normalise(t)) == normalise(t), and canon1 of canon1's own text gives the same text.
  Q2  a passage copied from the canon/1 text is found: for any piece of the text (line breaks read as spaces), quote.in-source
      answers quote-found, and the found span holds the piece as normalise gives it (only edge spaces trimmed).
  Q3  the judge agrees: judge_supports.find_quote over the same source finds the same span as quote.in-source.
  Q4  a passage the text does not hold is quote-absent (a piece with one character changed to one the text lacks).
Known defect D1 (KnownDefects): a passage cut where a relative time begins ("just now" after "ago" with no space) is not
found, because RELTIME reads word boundaries and the cut makes one. Q2 leaves such pieces to D1."""
import hashlib
import random
import unittest

from claim_witness import methods
from claim_witness.methods import canon
from claim_witness.methods import judge_supports as js
from claim_witness.methods import quote_in_source

SEEDS = (1, 2, 3, 20261221)
PER_SEED = 400
PIECES = ("a", "b", "Z", "7", "42", " ", "  ", "\t", "\u00a0", "\u2003", "\u3000", "\n", "\r\n", "\r", "\u2018", "\u2019",
          "\u201c", "\u201d", "\u2013", "\u2014", "\u2212", "\u2026", "\ufb01", "\uff21", "e\u0301", "\u00e9", ".", ",",
          "price", "up to", "3 days ago", "1 hour ago", "yesterday", "just now", "\u00bd", "\u2460", "\U0001f600")
ABSENT = "\u0416"  # Cyrillic Zhe: never generated


def gen_text(rng):
    return "".join(rng.choice(PIECES) for _ in range(rng.randint(1, 40)))


def quote_run(text, quote):
    data = text.encode("utf-8")
    ev = {"source": {"data": data, "media_type": "text/plain", "sha256": hashlib.sha256(data).hexdigest()}}
    return quote_in_source.run({"quote": quote}, ev)


class Stability(unittest.TestCase):
    def test_q1_canon_is_stable(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                t = gen_text(rng)
                once = canon.normalise(t)
                self.assertEqual(canon.normalise(once), once, f"seed {seed} text {n}: {t!r}")
                c = canon.canon1(t.encode("utf-8"), "text/plain")
                self.assertEqual(canon.canon1(c.encode("utf-8"), "text/plain"), c, f"seed {seed} text {n}: {t!r}")


class Found(unittest.TestCase):
    def test_q2_q3_a_copied_passage_is_found_by_both(self):
        tried = 0
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                t = gen_text(rng)
                flat = canon.canon1(t.encode("utf-8"), "text/plain").replace("\n", " ")
                if not flat.strip():
                    continue
                i = rng.randrange(len(flat))
                j = rng.randint(i + 1, len(flat))
                piece = flat[i:j]
                want = canon.normalise(piece).replace("\n", " ")
                if not want or canon.RELTIME.search(piece):  # D1 below: a cut that makes a relative time, pinned there
                    continue
                tried += 1
                r = quote_run(t, piece)
                msg = f"seed {seed} text {n}: {t!r} piece {piece!r}"
                self.assertEqual(r.finding, "quote-found", msg)
                self.assertEqual(flat[r.detail["start"]:r.detail["end"]], want, msg)
                item = js.item_from_object(t.encode("utf-8"), "text/plain")
                self.assertEqual(js.find_quote(piece, item["visible"]), (r.detail["start"], r.detail["end"]), msg)
        self.assertGreater(tried, 1000)  # the generator reaches the property, or the test proves nothing

    def test_q4_a_passage_the_text_lacks_is_absent(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                t = gen_text(rng)
                flat = canon.canon1(t.encode("utf-8"), "text/plain").replace("\n", " ")
                if len(flat.strip()) < 2:
                    continue
                k = rng.randrange(len(flat))
                piece = (flat[:k] + ABSENT + flat[k + 1:]).strip()
                self.assertEqual(quote_run(t, piece).finding, "quote-absent", f"seed {seed} text {n}: {t!r}")


class KnownDefects(unittest.TestCase):
    """Found by this contract on its first run (seed 1, text 117), pinned so a fix flips it (expectedFailure fails on an
    unexpected success, so whoever fixes it must move this test into Found)."""

    @unittest.expectedFailure
    def test_d1_a_passage_cut_where_a_relative_time_begins_is_found(self):
        # canon/1 keeps "1 hour agojust now" (no word boundary, so RELTIME does not match in the page), but the copied passage
        # "just now..." starts at a boundary, so normalise turns it into "<reltime>..." and the witness's own text no longer
        # holds it
        t = "price 1 hour agojust now\u2026"
        flat = canon.canon1(t.encode("utf-8"), "text/plain").replace("\n", " ")
        piece = flat[flat.index("just"):]
        self.assertEqual(piece, "just now...")
        self.assertEqual(quote_run(t, piece).finding, "quote-found")


class Registry(unittest.TestCase):
    def test_the_method_under_test_is_the_registered_one(self):
        self.assertIs(methods.METHODS["quote.in-source"]._run, quote_in_source.run)


if __name__ == "__main__":
    unittest.main()
