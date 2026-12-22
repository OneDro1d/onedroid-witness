"""claim.matches-quote, trilix's gate of PR #83 at 3e1a1b8 (PASS, 22 Dec 2026), SHOULD-FIX F20: a noun spelled like a
change verb ("the rose garden", "the cut", "the drop zone") made "from a to b" a change, so a claim of one end matched.

F20 a word in CHANGE_VERBS is no verb when the word before it is a determiner (the, a, an, this, that, its, our ...) or
when a finite verb (has, is, holds, contains, offers, spans ...) stands between it and "from". "from a to b" then stays
a range: a claim of one end is condition-dropped. A real change ("Revenue rose from", "Sales have grown from", "Prices
were cut from") is unchanged.
"""
import unittest

from tests_claim.test_claim_matches_quote import dropped, run


class F20NounsSpelledLikeChangeVerbs(unittest.TestCase):
    def assertRange(self, claim, subject, context):
        r = run(claim, subject, context)
        self.assertEqual(r.finding, "condition-dropped", context)
        self.assertEqual(dropped(r), (1, "range"), context)

    def test_rose_garden(self):
        self.assertRange("The rose garden has 10 beds", "rose garden", "The rose garden has from 5 to 10 beds.")

    def test_the_cut(self):
        self.assertRange("The cut has 10 layers", "cut", "The cut has from 5 to 10 layers.")

    def test_drop_zone(self):
        self.assertRange("The drop zone holds 5 people", "drop zone", "The drop zone holds from 5 to 10 people.")

    def test_a_possessive_makes_a_noun(self):
        self.assertRange("Its increase is 10 percent", "increase", "Its increase is from 5 to 10 percent.")

    def test_a_finite_verb_between_without_a_determiner(self):
        self.assertRange("Drop zones hold 10 people", "Drop zones", "Drop zones hold from 5 to 10 people.")

    def test_a_determiner_alone_makes_a_noun(self):  # mutant G81: no finite verb between
        self.assertRange("A rose garden with 10 beds", "rose garden", "A rose garden with from 5 to 10 beds.")

    def test_a_noun_change_is_a_range_accepted_false_flag(self):  # README 274 (14): strict side, accepted
        self.assertRange("Revenue saw a rise to 10 percent", "Revenue", "Revenue saw a rise from 5 to 10 percent.")

    def test_the_restated_range_still_matches(self):
        self.assertEqual(run("The rose garden has from 5 to 10 beds", "rose garden",
                             "The rose garden has from 5 to 10 beds.").finding, "claim-matches")


class F20RealChangesStay(unittest.TestCase):
    def test_rose_after_a_noun(self):
        self.assertEqual(run("Revenue rose to 10 million", "Revenue",
                             "Revenue rose from 5 to 10 million.").finding, "claim-matches")

    def test_an_auxiliary_before_the_verb(self):
        self.assertEqual(run("Sales have grown to 10 million", "Sales",
                             "Sales have grown from 5 to 10 million.").finding, "claim-matches")

    def test_a_passive_cut(self):
        self.assertEqual(run("Prices were cut to 10 dollars", "Prices",
                             "Prices were cut from 5 to 10 dollars.").finding, "claim-matches")

    def test_a_verb_six_words_back_is_a_change(self):  # mutant G84
        self.assertEqual(run("Users rose to 10 million", "Users rose",
                             "Users rose over the long cold year from 5 to 10 million.").finding, "claim-matches")

    def test_the_f18_verb_four_words_back(self):
        self.assertEqual(run("Users rose to 10 million", "Users rose",
                             "Users rose over the year from 5 to 10 million.").finding, "claim-matches")


class F18ClauseWithoutAFiniteVerb(unittest.TestCase):
    """F20's finite-verb guard also stops the F18 cases ("Revenue grew and it has from"): these keep the clause stops
    pinned with no finite verb between the earlier verb and "from" (mutants G68 G69)."""
    def assertRange(self, context):
        r = run("Prices were 10 dollars", "prices", context)
        self.assertEqual(r.finding, "condition-dropped", context)
        self.assertEqual(dropped(r), (1, "range"), context)

    def test_a_stop_word_ends_the_clause(self):  # mutant G68
        self.assertRange("Sales fell but prices ranged from 5 to 10 dollars.")

    def test_a_semicolon_ends_the_clause(self):  # mutant G69
        self.assertRange("Sales fell; prices ranged from 5 to 10 dollars.")


if __name__ == "__main__":
    unittest.main()
