"""claim.matches-quote, trilix's gate of PR #83 at 68e7c14 (FAIL, 21 Dec 2026, nuntius 4ebe673a): two more ways the method gave
a finding that misstates the claim, each now a test.

F6 (blocking) number words are numbers. The claim's "ten users" is 10 and "3 users" in the context does not keep it; "three
   users" in the context keeps the claim's "3 users". Read both ways: zero to nineteen, the tens and their compounds
   (twenty-five, twenty five), hundred, thousand, million, billion and trillion after a number word or "a", dozen, twice,
   double, triple, half; "percent" or "per cent" after one is %, "times" is x. Floor: a number word the reader cannot value
   ("hundreds of", "several", "a few") is kept only by the same word in the context, never by any number.
F5 (should fix) in a pair of numbers written a-b, a to b or between a and b, the second number's unit carries to a first
   number written without one: "5-10%" holds 5%, so a claim of "5%" against "5-10%" drops the range (condition-dropped), it
   does not miss its number."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F6NumberWordsInTheClaim(unittest.TestCase):
    def test_ten_is_not_three(self):
        c = "It has ten users"
        r = run(c, "3 users", "It has 3 users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "ten"))

    def test_four_times_is_not_3x(self):
        c = "It is four times faster"
        r = run(c, "3x faster", "It is 3x faster.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "four times"))

    def test_five_percent_is_not_52_percent(self):
        c = "It scores five percent"
        r = run(c, "scores 52%", "It scores 52%.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "five percent"))

    def test_a_million_is_not_four_thousand(self):
        c = "The app has a million users"
        r = run(c, "4,000 users", "The app has 4,000 users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "a million"))

    def test_twice_is_not_3x(self):
        c = "It is twice as fast"
        r = run(c, "3x as fast", "It is 3x as fast.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "twice"))

    def test_one_user_is_not_three(self):
        self.assertEqual(run("It has one user", "3 users", "It has 3 users.").finding, "number-absent")

    def test_a_number_word_opening_the_claim_is_a_number_not_a_name(self):
        c = "Ten users signed up"
        r = run(c, "3 users signed up", "3 users signed up.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Ten"))
        self.assertEqual(run(c, "Ten users signed up", "Ten users signed up.").finding, "claim-matches")


class F6NumberWordsKept(unittest.TestCase):
    def test_a_million_is_one_million(self):
        self.assertEqual(run("The app has a million users", "1,000,000 users", "The app has 1,000,000 users.").finding,
                         "claim-matches")
        self.assertEqual(run("The app has a million users", "1 million users", "The app has 1 million users.").finding,
                         "claim-matches")

    def test_twice_is_2x(self):
        self.assertEqual(run("It is twice as fast", "2x as fast", "It is 2x as fast.").finding, "claim-matches")
        self.assertEqual(run("It is 2x as fast", "twice as fast", "It is twice as fast.").finding, "claim-matches")

    def test_compounds(self):
        self.assertEqual(run("It has twenty-five users", "25 users", "It has 25 users.").finding, "claim-matches")
        self.assertEqual(run("It has twenty five users", "25 users", "It has 25 users.").finding, "claim-matches")
        self.assertEqual(run("It has three hundred and twenty users", "320 users", "It has 320 users.").finding,
                         "claim-matches")
        self.assertEqual(run("It has two dozen users", "24 users", "It has 24 users.").finding, "claim-matches")
        self.assertEqual(run("It has two million users", "2,000,000 users", "It has 2,000,000 users.").finding,
                         "claim-matches")

    def test_units_after_words(self):
        self.assertEqual(run("It scores five percent", "scores 5%", "It scores 5%.").finding, "claim-matches")
        self.assertEqual(run("It scores five per cent", "scores 5%", "It scores 5%.").finding, "claim-matches")
        self.assertEqual(run("It is four times faster", "4x faster", "It is 4x faster.").finding, "claim-matches")

    def test_a_word_is_not_a_percent(self):
        self.assertEqual(run("It scores five", "scores 5%", "It scores 5%.").finding, "number-absent")

    def test_a_million_rounds_as_1_million_does(self):
        self.assertEqual(run("It has a million users", "1.2 million users", "It has 1.2 million users.").finding,
                         "claim-rounded")

    def test_the_first_half_is_a_period_not_a_number(self):
        self.assertEqual(run("Sales rose 3% in the first half", "rose 3%", "Sales rose 3% in the first six months.").finding,
                         "claim-matches")

    def test_double_digit_is_no_number(self):
        self.assertEqual(run("Sales grew double-digit", "grew 12%", "Sales grew 12%.").finding, "claim-matches")

    def test_one_of_is_no_number(self):
        self.assertEqual(run("It is one of the 3 best tools", "3 best tools", "It is among the 3 best tools.").finding,
                         "claim-matches")


class F6NumberWordsInTheSource(unittest.TestCase):
    def test_three_in_the_source_keeps_3_in_the_claim(self):
        self.assertEqual(run("It has 3 users", "three users", "It has three users.").finding, "claim-matches")

    def test_four_in_the_source_does_not_keep_3(self):
        c = "It has 3 users"
        r = run(c, "four users", "It has four users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "3"))

    def test_both_words(self):
        self.assertEqual(run("It has ten users", "ten users", "It has ten users.").finding, "claim-matches")


class F6Floor(unittest.TestCase):
    def test_hundreds_of_is_not_three(self):
        c = "Hundreds of users joined"
        r = run(c, "3 users joined", "3 users joined.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Hundreds"))

    def test_hundreds_of_is_kept_by_itself(self):
        self.assertEqual(run("Hundreds of users joined", "users joined", "Hundreds of users joined.").finding,
                         "claim-matches")

    def test_several_is_not_two(self):
        self.assertEqual(run("It has several users", "2 users", "It has 2 users.").finding, "number-absent")

    def test_a_few_is_not_two(self):
        self.assertEqual(run("It has a few users", "2 users", "It has 2 users.").finding, "number-absent")

    def test_a_fraction_is_not_a_percent(self):
        c = "A third of users churn"
        r = run(c, "50% of users churn", "50% of users churn.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "A third"))
        c = "Two thirds of users stay"
        r = run(c, "of users stay", "60% of users stay.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "Two thirds"))  # the numerator is no number of its own
        self.assertEqual(run("It took one and a half years", "took 3 years", "It took 3 years.").finding, "number-absent")

    def test_a_fraction_is_kept_by_itself(self):
        self.assertEqual(run("A third of users churn", "of users churn", "A third of users churn.").finding,
                         "claim-matches")


class F5RangeUnit(unittest.TestCase):
    def test_the_low_end_of_a_hyphen_range(self):
        r = run("Churn is 5% of users", "10% of users", "Churn is 5-10% of users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_of_between_and(self):
        r = run("Churn is 5% of users", "10% of users", "Churn is between 5 and 10% of users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_of_ranges_from_to(self):
        r = run("Churn is 5% of users", "10% of users", "Churn ranges from 5 to 10% of users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_of_varies_from_to(self):  # trilix's probe
        r = run("Churn is 5%", "10%", "Churn varies from 5 to 10%.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_low_end_of_a_change(self):  # F3b: "from a to b" with no range word is a change, not a range
        self.assertEqual(run("Churn was 5% of users", "10% of users", "Churn rose from 5 to 10% of users.").finding,
                         "claim-matches")

    def test_the_carried_unit_is_still_checked(self):
        c = "Churn is 5x of users"
        r = run(c, "10% of users", "Churn is 5-10% of users.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "5x"))

    def test_both_ends_kept_with_units(self):
        self.assertEqual(run("Between 5% and 10% of users churn", "10% of users", "Between 5-10% of users churn.").finding,
                         "claim-matches")


if __name__ == "__main__":
    unittest.main()
