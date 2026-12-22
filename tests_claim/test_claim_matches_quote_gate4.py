"""claim.matches-quote, trilix's gate of PR #83 at ca86c14 (FAIL, 22 Dec 2026, nuntius 6d00c8dd): two more ways a dropped
condition was signed as claim-matches, each now a test.

F10 (blocking) a range is read after each end's unit, scale and currency, and from number words: "5 million to 10 million",
    "between 5 million and 10 million", "5 million-10 million", "$5 to $10", "5k-10k", "ten to twenty", "five to ten
    percent". Separators: a hyphen or en dash (spaces around it or not), "to", and "between ... and". Then F3 (both ends
    kept or the range is dropped), F3b (from a to b with no range word is a change), F5 and F9 (a second end's unit or
    scale carries to a first written without one) apply as before.
F11 (blocking) "scores of" is a vague quantity. And a floor that does not depend on the list: a vague quantity carrying a
    scale (thousand, million, billion, trillion) that the context gives right before or inside the quote must have its
    scale in the claim, or the condition "scale" is dropped."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F10RangeAfterUnits(unittest.TestCase):
    def test_a_dropped_range_with_units_on_both_ends(self):
        for c, q, s in (("It has 5 million users", "5 million to 10 million", "It has 5 million to 10 million users."),
                        ("It has 5 million users", "5 million and 10 million", "It has between 5 million and 10 million users."),
                        ("It has 5 million users", "5 million-10 million", "It has 5 million-10 million users."),
                        ("It has 5 million users", "5 million - 10 million", "It has 5 million - 10 million users."),
                        ("It has 5 million users", "5 million\u201310 million", "It has 5 million\u201310 million users."),
                        ("It costs $5", "$5 to $10", "It costs $5 to $10."),
                        ("It has 5k users", "5k-10k", "It has 5k-10k users."),
                        ("It has ten users", "ten to twenty users", "It has ten to twenty users."),
                        ("Churn is five percent", "five to ten percent", "Churn is five to ten percent.")):
            with self.subTest(s=s):
                r = run(c, q, s)
                self.assertEqual(r.finding, "condition-dropped")
                self.assertEqual(dropped(r), (1, "range"))

    def test_still_right(self):  # trilix's case that was right at ca86c14
        r = run("Churn is 5%", "5% to 10%", "Churn is 5% to 10%.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_restated_ranges_match(self):
        for c in ("It has 5 million to 10 million users", "It has between 5 million and 10 million users",
                  "It costs $5 to $10", "It has 5k-10k users", "It has ten to twenty users", "Churn is five to ten percent"):
            with self.subTest(c=c):
                self.assertEqual(run(c, "users" if "users" in c else c.split()[-1], c + ".").finding, "claim-matches")

    def test_the_same_range_in_other_forms_matches(self):
        self.assertEqual(run("It has 5-10 million users", "users", "It has 5 million to 10 million users.").finding,
                         "claim-matches")
        self.assertEqual(run("It has 5 million to 10 million users", "users", "It has 5-10 million users.").finding,
                         "claim-matches")
        self.assertEqual(run("Churn is 5% to 10%", "Churn", "Churn is five to ten percent.").finding, "claim-matches")

    def test_a_change_with_units_is_no_range(self):  # F3b
        self.assertEqual(run("Revenue was $5 million", "Revenue rose", "Revenue rose from $5 million to $10 million.").finding,
                         "claim-matches")

    def test_a_range_word_makes_it_a_range(self):
        r = run("Prices are $5", "Prices", "Prices range from $5 to $10.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_ends_must_be_low_to_high(self):  # "10 million to 5 million" is no range (F3b's rule)
        self.assertEqual(run("It fell to 5 million users", "users", "It fell 10 million to 5 million users.").finding,
                         "claim-matches")

    def test_an_iso_date_is_still_no_range(self):
        self.assertEqual(run("Released on 2026-12-21", "Released", "Released on 2026-12-21.").finding, "claim-matches")

    def test_a_year_before_a_figure_is_no_pair(self):  # the year takes no unit or scale from the figure after it
        self.assertEqual(run("Revenue grew 20% in 2025.", "Revenue grew 20% in 2025",
                             "Revenue grew 20% in 2025 to $4,000 million.").finding, "claim-matches")
        self.assertEqual(run("Sales grew in 2025.", "Sales grew in 2025", "Sales grew in 2025 to 4,000 million.").finding,
                         "claim-matches")

    def test_years_still_make_a_range(self):
        r = run("It ran in 2020", "It ran", "It ran 2020-2025.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_bare_number_before_a_written_currency_pairs(self):  # F15 (gate of 3ef3983) removed the guard
        r = run("Cut 3 seats", "seats", "Cut 3 to $10 seats.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_scale_that_reaches_the_high_end_does_not_carry(self):  # "twenty to two hundred" keeps 20
        r = run("It has twenty users", "users", "It has twenty to two hundred users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_longer_hyphenated_run_is_no_range(self):  # mutant G11
        self.assertEqual(run("It needs 4 parts", "It needs", "It needs 4-10-2 parts.").finding, "claim-matches")

    def test_a_scale_in_words_carries(self):  # mutant G43: "ten million" carries its million to "five"
        r = run("It has five million users", "users", "It has five to ten million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_wrong_end_is_still_a_missing_number(self):
        c = "It costs $7"
        r = run(c, "$5 to $10", "It costs $5 to $10.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "$7"))


class F11Scores(unittest.TestCase):
    def test_scores_is_not_scores_of_thousands(self):
        c = "Scores of users signed up"
        r = run(c, "users signed up", "Scores of thousands of users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Scores"))

    def test_scores_is_kept_by_itself(self):
        self.assertEqual(run("Scores of users signed up", "users signed up", "Scores of users signed up.").finding,
                         "claim-matches")

    def test_a_score_is_unchanged(self):  # trilix: right at ca86c14
        self.assertEqual(run("A score of users", "users", "20 users.").finding, "claim-matches")

    def test_test_scores_are_no_quantity(self):  # "scores" counts only before "of"
        self.assertEqual(run("The test scores rose 5%", "rose 5%", "The results rose 5%.").finding, "claim-matches")


class F11ScaleFloor(unittest.TestCase):
    def test_an_unknown_quantity_word_does_not_drop_the_scale(self):
        r = run("Oodles of users signed up", "users signed up", "Oodles of thousands of users signed up.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "scale"))

    def test_the_scale_kept_in_the_claim_matches(self):
        self.assertEqual(run("Oodles of thousands of users signed up", "users signed up",
                             "Oodles of thousands of users signed up.").finding, "claim-matches")
        self.assertEqual(run("Thousands of users signed up", "users signed up", "Thousands of users signed up.").finding,
                         "claim-matches")

    def test_a_scale_inside_the_quote_counts(self):
        r = run("Oodles of users signed up", "of millions of users", "Oodles of millions of users signed up.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "scale"))

    def test_a_scale_further_before_the_quote_is_not_this_floor(self):  # mutant G57
        self.assertEqual(run("Then users signed up", "users signed up",
                             "Thousands of fans came and then users signed up.").finding, "claim-matches")

    def test_a_claim_number_at_that_scale_keeps_it(self):  # mutant G59: 5k is at the thousands' scale
        self.assertEqual(run("5k users signed up", "users signed up", "Thousands of users signed up, 5k in all.").finding,
                         "claim-matches")

    def test_a_scale_away_from_the_quote_is_not_this_floor(self):
        self.assertEqual(run("It has 5 million users", "5 million users", "It has 5 million users and thousands of fans.")
                         .finding, "claim-matches")


if __name__ == "__main__":
    unittest.main()
