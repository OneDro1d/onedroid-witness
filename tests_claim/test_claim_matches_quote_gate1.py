"""claim.matches-quote, trilix's gate of PR #83 at 968be41 (FAIL, 21 Dec 2026, nuntius 006ed116): four ways the method gave a
finding that misstates the claim, each now a test.

F1 (blocking) a sign before a number is part of its value: -12.5% (or U+2212, which canon/1 reads as -) is not 12.5% and not
   +12.5%. A hyphen after a word or a digit is no sign ("5-10%", "COVID-19").
F2 (blocking) a currency before a number is part of its unit ($ € £ ¥, US$ C$ A$, or a code USD EUR GBP JPY CHF PLN CAD AUD
   before or after it): when both the claim's number and the context's have one, they must agree; a number with none matches
   either ("5" still matches "$5").
F3 a range in the context ("5-10%", "5 to 10%", "between 5 and 10%") is a condition, kept only when the claim keeps both
   ends. An ISO date (2026-12-21) is no range.
F4 a quote that occurs more than once is compared at each occurrence and the most favourable finding is kept (claim-matches,
   claim-rounded, subject-missing, condition-dropped, negation-differs, number-absent); detail.occurrences counts them.
Nit: "3 times" is "3x"."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F1Sign(unittest.TestCase):
    def test_a_minus_is_not_a_plus(self):
        c = "Revenue changed +12.5% year on year"
        r = run(c, "12.5% year on year", "Revenue changed -12.5% year on year.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "+12.5%"))

    def test_a_unicode_minus_is_not_an_unsigned_number(self):
        c = "Revenue changed 12.5% year on year"
        r = run(c, "12.5% year on year", "Revenue changed \u221212.5% year on year.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "12.5%"))

    def test_the_same_sign_matches(self):
        r = run("Margin moved -3% in Q2", "moved -3% in Q2", "Margin moved -3% in Q2.")
        self.assertEqual(r.finding, "claim-matches")

    def test_a_plus_and_no_sign_are_the_same(self):
        r = run("Sales grew 4% in 2025", "grew +4% in 2025", "Sales grew +4% in 2025.")
        self.assertEqual(r.finding, "claim-matches")

    def test_a_range_hyphen_is_no_sign(self):
        r = run("Between 5-10% of users churn", "5-10% of users churn", "Between 5-10% of users churn.")
        self.assertEqual(r.finding, "claim-matches")

    def test_a_word_join_is_no_sign(self):
        r = run("The COVID-19 study enrolled 300 people", "enrolled 300 people",
                "The COVID-19 study enrolled 300 people.")
        self.assertEqual(r.finding, "claim-matches")


class F2Currency(unittest.TestCase):
    def test_dollars_are_not_euros(self):
        c = "The plan costs $5 a month"
        r = run(c, "5 a month", "The plan costs \u20ac5 a month.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "$5"))

    def test_euros_are_not_pounds_the_other_way(self):
        c = "The plan costs \u00a35 a month"
        r = run(c, "costs \u20ac5 a month", "The plan costs \u20ac5 a month.")
        self.assertEqual(r.finding, "number-absent")

    def test_a_code_and_its_sign_agree(self):
        r = run("The plan costs USD 5 a month", "costs $5 a month", "The plan costs $5 a month.")
        self.assertEqual(r.finding, "claim-matches")

    def test_a_code_after_the_number(self):
        c = "The plan costs 5 EUR a month"
        r = run(c, "costs $5 a month", "The plan costs $5 a month.")
        self.assertEqual(r.finding, "number-absent")

    def test_a_number_without_currency_matches_either(self):
        self.assertEqual(run("The plan costs 5 a month", "costs $5 a month", "The plan costs $5 a month.").finding,
                         "claim-matches")
        self.assertEqual(run("The plan costs $5 a month", "costs 5 a month", "The plan costs 5 a month.").finding,
                         "claim-matches")


class F3Range(unittest.TestCase):
    def test_a_dropped_range_end(self):
        r = run("10% of users churn", "10% of users", "Between 5-10% of users churn.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_range_written_with_to(self):
        r = run("Churn is 10% of users", "10% of users", "Churn is 5 to 10% of users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_range_written_between_and(self):
        r = run("Churn is 10% of users", "10% of users", "Churn is between 5 and 10% of users.")
        self.assertEqual(r.finding, "condition-dropped")

    def test_both_ends_kept(self):
        r = run("Between 5 and 10% of users churn", "10% of users", "Between 5-10% of users churn.")
        self.assertEqual(r.finding, "claim-matches")

    def test_an_iso_date_is_no_range_when_the_claim_keeps_only_the_year(self):
        r = run("Version 2 shipped in 2026", "version 2 shipped", "On 2026-12-21 version 2 shipped.")
        self.assertEqual(r.finding, "claim-matches")

    def test_an_iso_date_is_no_range(self):
        r = run("On 2026-12-21 version 2 shipped", "version 2 shipped", "On 2026-12-21 version 2 shipped.")
        self.assertEqual(r.finding, "claim-matches")

    # F3b (found carrying W1 into W3, 21 Dec): "from a to b" is a change, and two numbers that merely meet at "to" are no range
    def test_from_to_is_a_change_not_a_range(self):
        r = run("Throughput rose to 300 requests per second", "300 requests per second",
                "Throughput rose from 100 to 300 requests per second.")
        self.assertEqual(r.finding, "claim-matches")

    def test_a_fall_from_to_is_no_range(self):
        r = run("Margin fell to 9% this year", "to 9% this year", "Margin fell from 12% to 9% this year.")
        self.assertEqual(r.finding, "claim-matches")

    def test_numbers_meeting_at_to_are_no_range(self):
        r = run("Sales reached 250 units in 2025", "250 units in 2025",
                "Sales rose from 200 units in 2024 to 250 units in 2025.")
        self.assertEqual(r.finding, "claim-matches")

    def test_range_from_to_is_a_range(self):
        r = run("Prices are 12 dollars", "12 dollars", "Prices range from 10 to 12 dollars.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_varies_from_to_is_a_range(self):
        r = run("Delivery takes 5 days", "5 days", "Delivery varies from 2 to 5 days.")
        self.assertEqual(r.finding, "condition-dropped")


class F4Twice(unittest.TestCase):
    def test_the_second_occurrence_backs_the_claim(self):
        r = run("Q2 revenue was $9B", "revenue was", "Q1 revenue was $5B. Q2 revenue was $9B.")
        self.assertEqual(r.finding, "claim-matches")
        self.assertEqual(r.detail["occurrences"], 2)

    def test_no_occurrence_backs_it(self):
        r = run("Q3 revenue was $7B", "revenue was", "Q1 revenue was $5B. Q2 revenue was $9B.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(r.detail["occurrences"], 2)

    def test_once(self):
        r = run("Q1 revenue was $5B", "revenue was", "Q1 revenue was $5B.")
        self.assertEqual(r.detail["occurrences"], 1)


class Nits(unittest.TestCase):
    def test_times_is_x(self):
        self.assertEqual(run("It is 3x faster", "3 times faster", "It is 3 times faster.").finding, "claim-matches")

    def test_percentage_points_are_not_percent(self):  # trilix's P8: correct today, keep it
        self.assertEqual(run("Share rose 5%", "rose 5 percentage points", "Share rose 5 percentage points.").finding,
                         "number-absent")


if __name__ == "__main__":
    unittest.main()
