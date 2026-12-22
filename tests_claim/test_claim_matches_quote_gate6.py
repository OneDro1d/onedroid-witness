"""claim.matches-quote, trilix's gate of PR #83 at ce8479b (FAIL, 22 Dec 2026, nuntius 34eff111): F17 blocking, F18 and F19
should-fix, each now a test.

F17 a scale letter the number reader does not take on its own (m, b, t: "EUR 500m") is read as million, billion, trillion
    when the number has a currency, or when it is one end of a pair whose other end has a currency or a scale. So a range
    whose ends carry different scale letters ("EUR 500m-EUR 1bn", "500k-1m") is a range at each end's own scale. A bare
    "5m" with no currency and no such pair is left as it was (a length, perhaps).
F18 "from a to b" is a change when a change verb is among the six words before "from" in the same clause (the clause stops
    at , ; : . ! ? and at and, but, while, which, that).
F19 "many" and "some" are ends of a vague range ("a few to many thousands", "some to many users"); a vague range of the
    context the claim does not keep whole drops the condition "range"."""
import unittest

from tests_claim.test_claim_matches_quote import dropped, missing, run


class F17MixedScaleLetters(unittest.TestCase):
    def test_a_claim_of_one_end_drops_the_range(self):
        for c, s in (("Revenue is \u20ac500m", "Revenue is \u20ac500m\u2013\u20ac1bn."),
                     ("Revenue is \u20ac1bn", "Revenue is \u20ac500m\u2013\u20ac1bn."),
                     ("Revenue is $500m", "Revenue is $500m-$1bn."),
                     ("Revenue is $500m", "Revenue is $500m to $1bn."),
                     ("It has 500k users", "It has 500k-1m users.")):
            with self.subTest(c=c, s=s):
                r = run(c, "Revenue" if "Revenue" in c else "users", s)
                self.assertEqual(r.finding, "condition-dropped")
                self.assertEqual(dropped(r), (1, "range"))

    def test_the_word_form_is_unchanged(self):
        r = run("Revenue is 500 million", "Revenue", "Revenue is 500 million to 1 billion.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_restated_mixed_ranges_match(self):
        for c in ("Revenue is \u20ac500m\u2013\u20ac1bn", "It has 500k-1m users"):
            with self.subTest(c=c):
                self.assertEqual(run(c, "Revenue" if "Revenue" in c else "users", c + ".").finding, "claim-matches")

    def test_a_priced_m_is_a_million(self):
        self.assertEqual(run("Revenue is $5 million", "Revenue", "Revenue is $5m.").finding, "claim-matches")
        c = "Revenue is $5"
        r = run(c, "Revenue", "Revenue is $5m.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "$5"))

    def test_a_bare_m_is_left_alone(self):  # no currency, no pair: "a 5m wall" is no million
        self.assertEqual(run("It has a 5m wall", "wall", "It has a 5m wall.").finding, "claim-matches")
        self.assertEqual(run("It has a 5 wall", "wall", "It has a 5m wall.").finding, "claim-matches")

    def test_unpriced_same_letters_pair_as_written(self):  # mutants G63 G74: F13 keeps "5m-10m" a range of 5 to 10
        r = run("The wall is 5m", "wall", "The wall is 5m-10m.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_letter_beside_a_price_but_not_paired_is_left_alone(self):  # mutant G75
        self.assertEqual(run("It costs $5 for 10 users", "users", "It costs $5 for 10m users.").finding, "claim-matches")

    def test_am_pm_stays_no_pair(self):
        self.assertEqual(run("It opens at 5am", "opens", "It opens 5am-10pm.").finding, "claim-matches")

    def test_the_short_form_stays_right(self):  # trilix: "EUR 5-10m" claim EUR 5m is condition-dropped
        r = run("Revenue is \u20ac5m", "Revenue", "Revenue is \u20ac5-10m.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))


class F18ChangeVerbInTheClause(unittest.TestCase):
    def test_a_verb_four_words_back_is_a_change(self):
        self.assertEqual(run("Users rose to 10 million", "Users rose",
                             "Users rose over the year from 5 to 10 million.").finding, "claim-matches")

    def test_a_verb_in_another_clause_does_not_count(self):
        r = run("It has 5 million users", "users", "Revenue grew, and it has from 5 to 10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_stop_word_ends_the_clause(self):  # mutant G68
        r = run("It has 5 million users", "users", "Revenue grew and it has from 5 to 10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_semicolon_ends_the_clause(self):  # mutant G69
        r = run("It has 5 million users", "users", "Revenue grew; it has from 5 to 10 million users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_a_verb_too_far_back_does_not_count(self):
        r = run("It has 5 million users", "users",
                "Users grew in the long cold year with many other big events from 5 to 10 million users.")
        self.assertEqual(r.finding, "condition-dropped")


class F19ManyAndSome(unittest.TestCase):
    def test_a_few_to_many_thousands(self):
        r = run("Many thousands of users signed up", "users signed up", "A few to many thousands of users signed up.")
        self.assertNotEqual(r.finding, "claim-matches")

    def test_several_to_many_hundreds(self):
        r = run("It has many hundreds of users", "users", "It has several to many hundreds of users.")
        self.assertNotEqual(r.finding, "claim-matches")

    def test_some_to_many_users_drops_the_range(self):
        r = run("It has many users", "users", "It has some to many users.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(dropped(r), (1, "range"))

    def test_the_same_vague_range_matches(self):
        self.assertEqual(run("It has some to many users", "users", "It has some to many users.").finding, "claim-matches")

    def test_many_alone_is_still_no_quantity(self):
        self.assertEqual(run("Many users like it", "users like it", "Our users like it.").finding, "claim-matches")


if __name__ == "__main__":
    unittest.main()
