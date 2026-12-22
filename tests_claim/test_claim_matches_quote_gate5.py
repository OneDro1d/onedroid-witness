"""claim.matches-quote, trilix's gate of PR #83 at 3ef3983 (FAIL, 22 Dec 2026, nuntius c4bc0494): five more shapes, each now a
test.

F12 (blocking) "from a to b" is a change only after a change verb (rose, fell, grew, increased, went up ... within the three
    words before "from"); after any other word it is a range ("It has from five to ten million users").
F13 (blocking) a suffix the number reader leaves (the "m" of "EUR 5m") does not break a pair when the high end carries the
    same suffix: "€5m–€10m" is a range.
F14 the year guard: a bare 1900-2099 is a year only after in, since, from, by, until, till, during, through, before or
    after; "It has 1999 to 5,000 users" is a range.
F15 the front-currency guard is gone: "between 5 and $10" is a range from $5 to $10.
F16 a vague range is one vague phrase: "a few to several thousand", "tens to hundreds of thousands"."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F12FromToWithoutAVerb(unittest.TestCase):
    def test_from_to_after_has_is_a_range(self):
        r = run("It has five million users", "five to ten million users", "It has from five to ten million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_from_to_after_costs_is_a_range(self):
        r = run("It costs $5", "costs from", "It costs from $5 to $10.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_from_to_after_a_change_verb_is_a_change(self):
        for s in ("Revenue rose from $5 million to $10 million.", "Revenue went up from $5 million to $10 million.",
                  "Revenue grew sharply from $5 million to $10 million.", "Revenue increased from $5 million to $10 million."):
            with self.subTest(s=s):
                self.assertEqual(run("Revenue was $5 million", "Revenue", s).finding, "claim-matches")

    def test_a_range_word_still_makes_a_range(self):
        r = run("Prices are $5", "Prices", "Prices range from $5 to $10.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))


class F13SuffixLeftByTheReader(unittest.TestCase):
    def test_currency_on_both_ends_with_an_en_dash(self):
        r = run("Revenue is \u20ac5m", "Revenue", "Revenue is \u20ac5m\u2013\u20ac10m.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_restated_and_short_forms_unchanged(self):
        self.assertEqual(run("Revenue is \u20ac5m\u2013\u20ac10m", "Revenue", "Revenue is \u20ac5m\u2013\u20ac10m.").finding,
                         "claim-matches")
        r = run("Revenue is \u20ac5m", "Revenue", "Revenue is \u20ac5-10m.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_different_suffixes_are_no_pair(self):  # "5am-10pm": the reader left "am" and "pm"
        self.assertEqual(run("It opens at 5am", "opens", "It opens 5am-10pm.").finding, "claim-matches")


class F14YearGuard(unittest.TestCase):
    def test_a_count_in_the_year_span_still_pairs(self):
        r = run("It has 1999 users", "users", "It has 1999 to 5,000 users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_year_after_in_does_not_pair(self):
        self.assertEqual(run("Revenue grew 20% in 2025.", "Revenue grew 20% in 2025",
                             "Revenue grew 20% in 2025 to $4,000 million.").finding, "claim-matches")
        self.assertEqual(run("Sales grew in 2025.", "Sales grew in 2025", "Sales grew in 2025 to 4,000 million.").finding,
                         "claim-matches")

    def test_a_year_after_by_or_since_does_not_pair(self):
        self.assertEqual(run("It shipped by 2025", "It shipped", "It shipped by 2025 to 4,000 stores.").finding,
                         "claim-matches")
        self.assertEqual(run("It has run since 2020", "It has run", "It has run since 2020 to 300 sites.").finding,
                         "claim-matches")


class F15FrontCurrency(unittest.TestCase):
    def test_between_a_bare_and_a_priced_end_is_a_range(self):
        r = run("It costs $10", "costs", "It costs between 5 and $10.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_takes_the_currency(self):
        self.assertEqual(run("It costs between $5 and $10", "costs", "It costs between 5 and $10.").finding,
                         "claim-matches")


class F16VagueRange(unittest.TestCase):
    def test_a_few_to_several_thousand_is_one_phrase(self):
        c = "Several thousand users signed up"
        r = run(c, "users signed up", "A few to several thousand users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Several thousand"))

    def test_tens_to_hundreds_of_thousands_is_one_phrase(self):
        c = "Hundreds of thousands of users signed up"
        r = run(c, "users signed up", "Tens to hundreds of thousands of users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Hundreds of thousands"))

    def test_the_same_vague_range_matches(self):
        for c in ("A few to several thousand users signed up", "Tens to hundreds of thousands of users signed up"):
            with self.subTest(c=c):
                self.assertEqual(run(c, "users signed up", c + ".").finding, "claim-matches")


if __name__ == "__main__":
    unittest.main()
