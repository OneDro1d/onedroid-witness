"""claim.matches-quote, trilix's gate of PR #83 at 781af29 (FAIL, 21 Dec 2026, nuntius 3e15d75b): three more ways the method gave
a finding that misstates the claim, each now a test.

F7 (blocking) a quantity word with no value is the whole phrase: the vague word with every multiplier attached to it
   ("hundreds of thousands", "a few hundred", "several thousand", "a couple hundred"). Claim and context agree only on the
   same vague word with the same multipliers; "hundreds" is not kept by "hundreds of thousands", nor "several thousand" by
   "several hundred". "half a dozen" (and half a hundred, thousand, million ...) is a number with a value, 6.
F8 (blocking, a regression) a range written with a multiplier after its high end ("5-10 million", "between 5 and 10 million",
   "$5-10 billion") restated in the claim is claim-matches: the range is read at its scale, and so is the claim's.
F9 (should fix, F5's class) the high end's multiplier carries to a bare low end, as its unit does: "5-10 million" holds
   5 million, so a claim of "5 million" drops the range (condition-dropped), it does not miss its number."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F7VagueWholePhrase(unittest.TestCase):
    def test_hundreds_is_not_hundreds_of_thousands(self):
        c = "Hundreds of users signed up"
        r = run(c, "users signed up", "Hundreds of thousands of users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Hundreds"))

    def test_a_few_is_not_a_few_hundred(self):
        c = "A few users signed up"
        r = run(c, "users signed up", "A few hundred users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "A few"))

    def test_several_thousand_is_not_several_hundred(self):  # the claim's own "thousand" counts
        c = "Several thousand users signed up"
        r = run(c, "users signed up", "Several hundred users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Several thousand"))

    def test_a_couple_is_not_a_couple_hundred(self):
        c = "A couple of bugs were fixed"
        r = run(c, "bugs were fixed", "A couple hundred bugs were fixed.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "A couple"))

    def test_half_is_not_half_a_dozen(self):
        c = "Half of the bugs were fixed"
        r = run(c, "bugs were fixed", "Half a dozen bugs were fixed.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Half"))

    def test_hundreds_of_thousands_is_not_hundreds(self):  # the other way round
        c = "Hundreds of thousands of users signed up"
        r = run(c, "users signed up", "Hundreds of users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Hundreds of thousands"))

    def test_still_right(self):  # trilix's three that were right at 781af29
        self.assertEqual(run("Tens of millions of users", "users", "Tens of thousands of users.").finding, "number-absent")
        self.assertEqual(run("A third of users stay", "of users stay", "Two-thirds of users stay.").finding, "number-absent")
        self.assertEqual(run("Hundreds of users signed up", "users signed up", "Then users signed up. Hundreds came.").finding,
                         "number-absent")

    def test_the_same_whole_phrase_matches(self):
        for c in ("Hundreds of thousands of users signed up", "A few hundred users signed up",
                  "Several thousand users signed up", "A couple hundred users signed up", "Tens of millions of users signed up",
                  "Hundreds of users signed up", "A few dozen users signed up"):
            with self.subTest(c=c):
                self.assertEqual(run(c, "users signed up", c + ".").finding, "claim-matches")

    def test_the_same_magnitude_in_other_words_matches(self):  # "of" and the plural do not change the magnitude
        self.assertEqual(run("A couple of hundred bugs were fixed", "bugs were fixed",
                             "A couple hundred bugs were fixed.").finding, "claim-matches")
        self.assertEqual(run("Several thousands of users signed up", "users signed up",
                             "Several thousand users signed up.").finding, "claim-matches")


class F7HalfADozenIsANumber(unittest.TestCase):
    def test_half_a_dozen_is_six(self):
        self.assertEqual(run("Half a dozen bugs were fixed", "bugs were fixed", "6 bugs were fixed.").finding,
                         "claim-matches")
        self.assertEqual(run("6 bugs were fixed", "bugs were fixed", "Half a dozen bugs were fixed.").finding,
                         "claim-matches")
        c = "Half a dozen bugs were fixed"
        r = run(c, "bugs were fixed", "12 bugs were fixed.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Half a dozen"))

    def test_half_a_million_is_500_thousand(self):
        self.assertEqual(run("It has half a million users", "users", "It has 500,000 users.").finding, "claim-matches")
        self.assertEqual(run("It has half a million users", "users", "It has 1 million users.").finding, "number-absent")

    def test_half_alone_is_still_a_half(self):
        self.assertEqual(run("Half of the bugs were fixed", "bugs were fixed", "Half of the bugs were fixed.").finding,
                         "claim-matches")


class F8RangeWithAMultiplier(unittest.TestCase):
    def test_restated_ranges_match(self):
        for c, q in (("It has 5-10 million users", "5-10 million"),
                     ("It has between 5 and 10 million users", "5 and 10 million"),
                     ("Revenue is $5-10 billion", "$5-10 billion"),
                     ("It has 5 to 10 million users", "5 to 10 million")):
            with self.subTest(c=c):
                self.assertEqual(run(c, q, c + ".").finding, "claim-matches")

    def test_percent_range_still_matches(self):
        self.assertEqual(run("Churn is 5-10%", "5-10%", "Churn is 5-10%.").finding, "claim-matches")

    def test_a_range_at_another_scale_is_not_kept(self):
        c = "It has 5-10 million users"
        r = run(c, "users", "It has 5-10 thousand users.")
        self.assertEqual(r.finding, "number-absent")

    def test_the_claims_range_unit_carries_too(self):  # "5-10%" in the claim holds 5%, as it does in the context
        self.assertEqual(run("Churn is 5-10%", "10%", "Churn is 5% to 10%.").finding, "claim-matches")
        self.assertEqual(run("It has 5-10 million users", "users", "It has 5 million to 10 million users.").finding,
                         "claim-matches")


class F9RangeMultiplierCarries(unittest.TestCase):
    def test_the_low_end_of_a_hyphen_range(self):
        r = run("It has 5 million users", "5-10 million", "It has 5-10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_of_between_and(self):
        r = run("It has 5 million users", "5 and 10 million", "It has between 5 and 10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_with_a_currency(self):
        r = run("Revenue is $5 billion", "$5-10 billion", "Revenue is $5-10 billion.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_still_right(self):  # trilix's two that were right at 781af29
        r = run("It has 10 million users", "5-10 million", "It has 5-10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))
        c = "It has 7 million users"
        r = run(c, "5-10 million", "It has 5-10 million users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "7 million"))

    def test_the_carried_scale_is_still_checked(self):
        c = "It has 5 thousand users"
        r = run(c, "5-10 million", "It has 5-10 million users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "5 thousand"))

    def test_a_carried_scale_replaces_the_bare_reading(self):  # unlike F5's unit: 5 of "5-10 million" is 5 million, never 5
        c = "It has 5 users"
        r = run(c, "5-10 million", "It has 5-10 million users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "5"))


if __name__ == "__main__":
    unittest.main()
