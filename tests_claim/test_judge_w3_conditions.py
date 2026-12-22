"""judge.supports 1.18.0, D13 W3 (Michal's D13 A, 21 Dec 2026; Xyntherium lessons page Engram 2da0f0d4 W3): with the second
question, a support also needs every CONDITION of the quoted sentences kept in the claim and every NUMBER of the claim backed
by those sentences, as figures or as simple arithmetic over them. Code only, after agreement; no model is asked.

- The context of a verified quote is the sentence or sentences that hold it (claim_matches_quote._context, W1's rule).
- Conditions: W1's closed list (claim_matches_quote._conditions): a bound kept by any bound of its class, a hedge by any hedge,
  any other listed word only by itself. A condition of a context the claim drops makes the support judged-partly-supported;
  condition_check.dropped lists the dropped words in the closed list's own form (never source text).
- Numbers: each number of the claim (outside names) is in a context with the same value and unit, or within half a unit of its
  last written place (W1's equal and rounded), or DERIVED from two numbers of the contexts: difference (|a - b|, same unit; a
  difference of two percentages may be written with no unit, as points), percent change ((b - a) / a x 100, written with %),
  ratio (b / a, written with x) or sum (a + b, same unit). A number after an approximate bound (about, nearly, roughly, ...)
  may be within 10% of the derived value; any other must match within half a unit. A number neither found nor derived is
  unbacked: the support is judged-partly-supported and the number (as the statement writes it) joins `uncovered`.
- Without the second question nothing changes, and no condition_check is given."""
import json
import unittest

from claim_witness.methods import judge_supports as js


def item(text):
    return js.item_from_object(text.encode("utf-8"), "text/plain")


def q(items, phrase, source=0):
    vis = items[source]["visible"]
    i = vis.find(phrase)
    assert i >= 0, f"{phrase!r} is not in item {source}"
    return {"source": source, "start": i, "end": i + len(phrase), "text": phrase}


def supports(items, statement, phrase):
    """A chat run answering supports, the whole statement one fact, shown by `phrase`."""
    quote = q(items, phrase)
    return json.dumps({"finding": "judged-supports", "quotes": [quote],
                       "facts": [{"fact": js.statement_text(statement), "quotes": [quote]}]})


def decide(page, statement, phrase, second_question=True):
    items = [item(page)]
    return js.decide(statement, True, items, [supports(items, statement, phrase)], 1, second_question=second_question)


class Conditions(unittest.TestCase):
    def test_dropped_upper_bound_is_partly(self):
        out = decide("The Pro plan includes up to 5 seats.", "The Pro plan includes 5 seats.", "includes up to 5 seats")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["up to"])
        self.assertEqual(out["uncovered"], [])

    def test_kept_bound_stands(self):
        out = decide("The Pro plan includes up to 5 seats.", "The Pro plan includes at most 5 seats.",
                     "includes up to 5 seats")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["dropped"], [])

    def test_dropped_exact_word_is_partly(self):
        out = decide("Refunds are paid only if the order is unopened.", "A refund is given if the box was never opened.",
                     "Refunds are paid only if the order is unopened")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["only"])

    def test_condition_in_the_quoted_sentence_outside_the_quote_counts(self):
        out = decide("In the EU, if you order before noon, delivery is free.", "Delivery is free in the EU.",
                     "delivery is free")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["if"])

    def test_dropped_hedge_is_partly(self):
        out = decide("The update could reach 2 million users.", "The update reaches 2 million users.",
                     "could reach 2 million users")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["could"])


    def test_another_hedge_keeps_a_hedge(self):
        out = decide("The update could reach 2 million users.", "The update may reach 2 million users.",
                     "could reach 2 million users")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["dropped"], [])


class Numbers(unittest.TestCase):
    def test_number_in_quote_stands(self):
        out = decide("Revenue was 422 million in 2025.", "In 2025 the company earned 422 million in revenue.",
                     "Revenue was 422 million")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"], {"dropped": [], "unbacked": [], "derived": []})

    def test_rounded_number_stands(self):
        out = decide("The model has 422.1B parameters.", "The model has 422B parameters.", "422.1B parameters")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_unbacked_number_is_partly_and_uncovered(self):
        out = decide("Revenue was 422 million in 2025.", "Revenue was 450 million in 2025.", "Revenue was 422 million")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["450 million"])
        self.assertEqual(out["uncovered"], ["450 million"])

    def test_difference_in_points_with_approx_bound(self):
        out = decide("Model A scores 86.8% and Model B scores 58.5%.", "Model A beats Model B by nearly 30 points.",
                     "Model A scores 86.8% and Model B scores 58.5%")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "30", "op": "difference"}])

    def test_difference_without_bound_must_be_exact(self):
        out = decide("Model A scores 86.8% and Model B scores 58.5%.", "Model A beats Model B by 30 points.",
                     "Model A scores 86.8% and Model B scores 58.5%")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["30"])

    def test_exact_difference_stands(self):
        out = decide("Model A scores 86.8% and Model B scores 58.5%.", "Model A beats Model B by 28.3 points.",
                     "Model A scores 86.8% and Model B scores 58.5%")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "28.3", "op": "difference"}])

    def test_percent_change(self):
        out = decide("Sales rose from 200 units in 2024 to 250 units in 2025.", "Sales rose 25% from 2024 to 2025.",
                     "Sales rose from 200 units in 2024 to 250 units in 2025")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "25%", "op": "percent-change"}])

    def test_ratio(self):
        out = decide("Throughput went from 100 to 300 requests per second.", "Throughput is 3x higher at 300 requests "
                     "per second.", "Throughput went from 100 to 300 requests per second")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "3x", "op": "ratio"}])

    def test_sum(self):
        out = decide("The team has 12 engineers in Paris and 8 engineers in Rome.", "The team has 20 engineers.",
                     "The team has 12 engineers in Paris and 8 engineers in Rome")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "20", "op": "sum"}])

    def test_a_sum_of_two_counted_things_is_unbacked(self):  # W3 gate F21 floor: changed, 20 people was a sum before
        out = decide("The team has 12 engineers and 8 designers.", "The team has 20 people.",
                     "The team has 12 engineers and 8 designers")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["20"])

    def test_percent_change_needs_percent_unit(self):
        out = decide("Sales rose from 200 units in 2024 to 250 units in 2025.", "Sales rose by 25 units in 2025.",
                     "Sales rose from 200 units in 2024 to 250 units in 2025")
        self.assertEqual(out["finding"], js.PARTLY)  # 25 is not a difference (50), and 25 without % is no percent change
        self.assertEqual(out["condition_check"]["unbacked"], ["25"])


class W1GateCarry(unittest.TestCase):
    """W1's gate fixes (trilix FAIL 006ed116, fixed c9297d8) read numbers as W3 must: a sign is part of the value (F1), a
    currency is part of the unit and a bare number agrees with any one currency (F2, units_agree), and a range is a
    condition kept only with both ends (F3). A difference or a percent change is a size, so a signed claim number is
    compared by its absolute value."""

    def test_signed_difference(self):
        out = decide("Margin fell from 12% to 9% this year.", "Margin changed by -3 points this year.",
                     "Margin fell from 12% to 9%")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "-3", "op": "difference"}])

    def test_signed_percent_change(self):
        out = decide("Sales fell from 250 units to 200 units.", "Sales changed by -20%.",
                     "Sales fell from 250 units to 200 units")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "-20%", "op": "percent-change"}])

    def test_bare_number_agrees_with_a_currency(self):
        # reworded so the self-reference guard (a claim copied from its evidence) does not mask it
        out = decide("The plan costs $49 a month.", "Each month, subscribers pay 49 for this plan.",
                     "The plan costs $49 a month")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_other_currency_is_unbacked(self):
        out = decide("The plan costs EUR 49 a month.", "The plan costs $49 a month.", "The plan costs EUR 49 a month")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["$49"])

    def test_currency_difference_written_bare(self):
        out = decide("The price went from $59 to $49.", "The price dropped by 10.", "The price went from $59 to $49")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "10", "op": "difference"}])

    def test_sum_of_two_currencies_is_unbacked(self):
        out = decide("The kit costs EUR 30 and the case $20.", "The bundle costs $50.",
                     "The kit costs EUR 30 and the case $20")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["$50"])

    def test_dropped_range_is_partly(self):
        out = decide("The battery lasts 10-12 hours.", "The battery lasts 12 hours.", "The battery lasts 10-12 hours")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_kept_range_stands(self):
        out = decide("The battery lasts 10-12 hours.", "The battery lasts 10 to 12 hours.",
                     "The battery lasts 10-12 hours")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["dropped"], [])


class W1GateF6F5Carry(unittest.TestCase):
    """W1's second gate (trilix FAIL 4ebe673a on 68e7c14, fixed 5f32e38 and ce4c371) read the same way here: a number written
    in words is a number in the statement and in the quoted contexts (F6); a quantity word or fraction with no value is backed
    only by the same words in a context (the floor); in a pair a-b the second number's unit carries to the first (F5)."""

    def test_a_word_number_in_the_statement_is_read(self):
        out = decide("The team has 3 engineers.", "Ten engineers work on the team.", "The team has 3 engineers")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["Ten"])

    def test_a_word_number_in_the_source_backs_a_digit(self):
        out = decide("The team has three engineers.", "Its engineering staff numbers 3.", "The team has three engineers")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_twice_is_not_3x(self):
        out = decide("The new engine is 3x faster.", "The engine now runs twice as fast.", "The new engine is 3x faster")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["twice"])

    def test_a_quantity_word_is_not_a_number(self):
        out = decide("The tool has 2 users.", "Several people use this tool.", "The tool has 2 users")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["Several"])

    def test_the_low_end_of_a_range_keeps_the_high_end_unit(self):
        out = decide("Churn is 5-10% of users.", "Users churn at a 5% rate.", "Churn is 5-10% of users")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])
        self.assertEqual(out["condition_check"]["unbacked"], [])


class W1GateF7F9Carry(unittest.TestCase):
    """W1's third gate (trilix FAIL 3e15d75b on 781af29, fixed 7574949) read the same way here: a quantity word with no value
    is the whole phrase with its multipliers, backed only by the same phrase (F7); a range's scale after its high end scales
    the range in the contexts and in the statement (F8) and carries to a bare low end, replacing its reading (F9)."""

    def test_hundreds_is_not_backed_by_hundreds_of_thousands(self):
        out = decide("Hundreds of thousands of users signed up.", "Hundreds of users signed up.", "users signed up")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["Hundreds"])

    def test_several_thousand_is_not_backed_by_several_hundred(self):
        out = decide("Several hundred users signed up.", "Several thousand users signed up.", "users signed up")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["Several thousand"])

    def test_the_same_phrase_in_other_words_is_backed(self):
        out = decide("A couple hundred bugs were fixed.", "A couple of hundred bugs were fixed.", "bugs were fixed")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_a_restated_range_with_a_scale_is_kept(self):
        out = decide("The app has 5-10 million users worldwide.", "Between 5 and 10 million people use the app.",
                     "has 5-10 million users worldwide")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["dropped"], [])
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_the_statements_range_low_end_is_read_at_its_scale(self):  # mutant W25: "5" of "5 and 10 million" is never 5
        out = decide("The app has 5 million to 10 million users.", "Between 5 and 10 million people use the app.",
                     "has 5 million to 10 million users")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_the_statements_range_low_end_takes_its_unit(self):  # mutant W25: "5" of "5-10%" is 5%, never a bare 5
        out = decide("Churn is 5% to 10% of users.", "Between 5-10% of the users churn.", "Churn is 5% to 10% of users")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["unbacked"], [])
        self.assertEqual(out["condition_check"]["derived"], [])

    def test_the_low_end_keeps_the_high_end_scale(self):
        out = decide("It has 5-10 million users.", "It has 5 million users.", "5-10 million")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_a_carried_scale_replaces_the_bare_low_end(self):
        out = decide("It has 5-10 million users.", "It has 5 users.", "5-10 million")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["5"])


class W1GateF10F11Carry(unittest.TestCase):
    """W1's fourth gate (trilix FAIL 6d00c8dd on ca86c14, fixed f53facc) read the same way here: a range is read with each
    end's unit and scale (F10); "scores of" is vague, and a quantity phrase carrying a scale at or right before a verified
    quote must keep that scale in the statement, else the condition "scale" is dropped (F11)."""

    def test_a_range_with_scales_on_both_ends(self):
        out = decide("It has 5 million to 10 million users.", "The app has 5 million users.",
                     "has 5 million to 10 million users")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_a_range_with_currency_on_both_ends(self):
        out = decide("Plans cost $5 to $10 a month.", "Plans cost $5 a month.", "cost $5 to $10 a month")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_scores_is_not_backed_by_scores_of_thousands(self):
        out = decide("Scores of thousands of users signed up.", "Scores of users signed up.", "users signed up")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["unbacked"], ["Scores"])

    def test_a_quoted_quantity_keeps_its_scale(self):
        out = decide("Oodles of thousands of users signed up.", "Oodles of people joined.", "thousands of users signed up")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["scale"])

    def test_the_quote_is_placed_in_its_own_sentence(self):  # mutant W28: offsets into the context, not the source
        out = decide("The launch went well. Oodles of thousands of users signed up.", "Oodles of people joined.",
                     "thousands of users signed up")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["scale"])

    def test_from_to_without_a_change_verb_is_a_range(self):  # W1's fifth gate, F12, read through cmq._pairs
        out = decide("It has from five to ten million users.", "The app has five million users.",
                     "has from five to ten million users")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_a_mixed_letter_range_is_a_range(self):  # W1's sixth gate, F17, read through cmq._all_numbers
        out = decide("Revenue is $500m-$1bn this year.", "The company makes $500m.", "Revenue is $500m-$1bn this year")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_a_dropped_vague_range_is_a_dropped_range(self):  # W1's sixth gate, F19
        out = decide("It has some to many users today.", "The product has many users.", "It has some to many users today")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_a_noun_spelled_like_a_change_verb_keeps_a_range(self):  # W1's seventh gate, F20, read through cmq._pairs
        out = decide("The rose garden has from 5 to 10 beds.", "The rose garden has 10 beds.",
                     "The rose garden has from 5 to 10 beds")
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["condition_check"]["dropped"], ["range"])

    def test_the_scale_kept_in_the_statement_stands(self):
        out = decide("Oodles of thousands of users signed up.", "Oodles of thousands of people joined.",
                     "thousands of users signed up")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["dropped"], [])


class W3GateF21DerivedOperands(unittest.TestCase):
    """trilix's gate of #90 at d2d21bb (FIX, F21): _derived took any two numbers of the quoted sentences, so a wrong claim
    number passed whenever an unrelated sum, difference or percent change equalled it. (a) The two operands count the same
    thing: when each has a counted noun (the word after it, outside units and scales) they match, and for a sum or a
    difference the claim number's noun matches them when it has one. (b) A sum never adds the two ends of a range or a
    from-to change; difference, percent change and ratio over them stay."""

    def assertUnbacked(self, page, statement, phrase, number):
        out = decide(page, statement, phrase)
        self.assertEqual(out["finding"], js.PARTLY, out["condition_check"])
        self.assertEqual(out["condition_check"]["unbacked"], [number])
        self.assertEqual(out["condition_check"]["derived"], [])

    def test_the_ends_of_a_change_are_not_summed(self):  # (b)
        self.assertUnbacked("Revenue rose from $40m to $50m.", "Revenue was $90m.", "Revenue rose from $40m to $50m", "$90m")

    def test_the_ends_of_a_range_are_not_summed(self):  # (b)
        self.assertUnbacked("The team has between 5 and 10 engineers.", "The team has 15 engineers.",
                            "The team has between 5 and 10 engineers", "15")

    def test_a_difference_of_two_counted_things_is_unbacked(self):  # (a)
        self.assertUnbacked("The team has 12 engineers and 5 designers.", "The team has 7 engineers.",
                            "The team has 12 engineers and 5 designers", "7")

    def test_a_sum_of_two_counted_things_is_unbacked(self):  # (a)
        self.assertUnbacked("The team has 12 engineers and 5 designers.", "The team has 17 engineers.",
                            "The team has 12 engineers and 5 designers", "17")

    def test_a_percent_change_between_two_counted_things_is_unbacked(self):  # (a)
        self.assertUnbacked("The team has 12 engineers and 5 designers.", "Headcount grew 140%.",
                            "The team has 12 engineers and 5 designers", "140%")

    def test_the_claim_noun_must_match_for_a_sum(self):  # (a), claim side
        self.assertUnbacked("The office has 12 engineers in Paris and 5 engineers in Rome.", "The office has 17 desks.",
                            "The office has 12 engineers in Paris and 5 engineers in Rome", "17")

    def test_a_sum_of_the_same_counted_thing_stands(self):
        out = decide("The team has 12 engineers in Paris and 5 engineers in Rome.", "The team has 17 engineers.",
                     "The team has 12 engineers in Paris and 5 engineers in Rome")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "17", "op": "sum"}])

    def test_difference_and_percent_change_over_a_change_stand(self):  # (b) leaves these
        for statement, number, op in (("Revenue grew by $10m.", "$10m", "difference"),
                                      ("Revenue grew 25%.", "25%", "percent-change")):
            out = decide("Revenue rose from $40m to $50m.", statement, "Revenue rose from $40m to $50m")
            self.assertEqual(out["finding"], "judged-supports", statement)
            self.assertEqual(out["condition_check"]["derived"], [{"number": number, "op": op}], statement)

    def test_a_number_never_pairs_with_its_own_carried_reading(self):  # mutant W33: 5 and its carried $5 make no $10
        self.assertUnbacked("Seats cost between 5 and $8 each.", "Seats cost $10 each.", "Seats cost between 5 and $8 each",
                            "$10")

    def test_singular_and_plural_count_the_same_thing(self):  # mutant W34
        out = decide("The team has 1 engineer in Paris and 16 engineers in Rome.", "The team has 17 engineers.",
                     "The team has 1 engineer in Paris and 16 engineers in Rome")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "17", "op": "sum"}])

    def test_the_noun_is_read_past_a_scale_letter(self):  # mutant W36: the "m" the reader leaves is no counted thing
        self.assertUnbacked("The site has 5m users and 3m bots.", "The site has 8m users.",
                            "The site has 5m users and 3m bots", "8")

    def test_a_ratio_over_a_change_of_one_counted_thing_stands(self):
        out = decide("Output went from 20 units to 60 units.", "Output grew 3x.", "Output went from 20 units to 60 units")
        self.assertEqual(out["finding"], "judged-supports")
        self.assertEqual(out["condition_check"]["derived"], [{"number": "3x", "op": "ratio"}])


class W3GateF22LabelledOperands(unittest.TestCase):
    """trilix's PASS of #90 at c25b31a (SHOULD-FIX, F22): two amounts of different things still combined when neither had a
    counted noun ("$40m in sales and $10m in profit" made $50m in sales). An amount's LABEL is the noun after "in" right
    after it ("$40m in sales") or the noun right before "of", "was", "were", "is", "are", "reached" or "at" before it
    ("revenue of $40m", "the add-on at $10"), plural folded. When both operands have a label and they differ, they are not
    the same thing (as F21's counted nouns). A year or a capitalised place after "in" is no label ("$40m in 2024", "$40m in
    Europe"), and neither is a function word or a pronoun before ("it was $40m")."""

    def assertUnbacked(self, page, statement, phrase, number):
        out = decide(page, statement, phrase)
        self.assertEqual(out["finding"], js.PARTLY, out["condition_check"])
        self.assertEqual(out["condition_check"]["unbacked"], [number])
        self.assertEqual(out["condition_check"]["derived"], [])

    def assertDerived(self, page, statement, phrase, number, op):
        out = decide(page, statement, phrase)
        self.assertEqual(out["finding"], "judged-supports", out["condition_check"])
        self.assertEqual(out["condition_check"]["derived"], [{"number": number, "op": op}])

    def test_a_sum_of_two_labelled_things_is_unbacked(self):  # label after: "in <noun>"
        self.assertUnbacked("The company made $40m in sales and $10m in profit.", "The company made $50m in sales.",
                            "The company made $40m in sales and $10m in profit", "$50m")

    def test_a_difference_of_two_labelled_things_is_unbacked(self):  # label before: "<noun> at"
        self.assertUnbacked("The plan is priced at $40 and the add-on at $10.", "The base subscription costs $30.",
                            "The plan is priced at $40 and the add-on at $10", "$30")

    def test_a_label_before_of_counts(self):  # label before: "<noun> of"
        self.assertUnbacked("Revenue of $40m and profit of $10m were reported.", "Revenue was $50m.",
                            "Revenue of $40m and profit of $10m were reported", "$50m")

    def test_a_label_before_was_counts(self):  # label before: "<noun> was" / "<noun> were"
        self.assertUnbacked("Revenue was $40m and profit was $10m.", "Revenue was $30m higher.",
                            "Revenue was $40m and profit was $10m", "$30m")

    def test_years_are_no_labels(self):
        self.assertDerived("Sales were $40m in 2024 and $50m in 2025.", "Sales grew 25%.",
                           "Sales were $40m in 2024 and $50m in 2025", "25%", "percent-change")

    def test_places_are_no_labels(self):
        self.assertDerived("The firm made $40m in Europe and $10m in Asia.", "The firm made $50m.",
                           "The firm made $40m in Europe and $10m in Asia", "$50m", "sum")

    def test_the_same_label_stands(self):
        self.assertDerived("The firm made $40m in sales in Europe and $10m in sales in Asia.", "The firm made $50m in sales.",
                           "The firm made $40m in sales in Europe and $10m in sales in Asia", "$50m", "sum")

    def test_a_pronoun_is_no_label(self):
        self.assertDerived("Revenue was $50m this year. It was $40m a year earlier.", "Revenue grew by $10m.",
                           "Revenue was $50m this year. It was $40m a year earlier", "$10m", "difference")

    def test_one_label_alone_does_not_refuse(self):
        self.assertDerived("Revenue was $40m in 2024 and $50m in 2025.", "Revenue grew by $10m.",
                           "Revenue was $40m in 2024 and $50m in 2025", "$10m", "difference")

    def test_an_auxiliary_verb_after_an_amount_is_no_counted_thing(self):
        self.assertEqual(js._counted("$10m were reported", (0, "$10m")), None)
        self.assertEqual(js._counted("12 engineers were hired", (0, "12")), "engineer")


class Scope(unittest.TestCase):
    def test_without_second_question_nothing_changes(self):
        out = decide("The Pro plan includes up to 5 seats.", "The Pro plan includes 5 seats.", "includes up to 5 seats",
                     second_question=False)
        self.assertEqual(out["finding"], "judged-supports")
        self.assertNotIn("condition_check", out)

    def test_other_findings_untouched(self):
        items = [item("The Pro plan includes up to 5 seats.")]
        out = js.decide("The Pro plan includes 5 seats.", True, items,
                        [json.dumps({"finding": "judged-silent", "quotes": [], "facts": []})], 1, second_question=True)
        self.assertEqual(out["finding"], "judged-silent")
        self.assertNotIn("condition_check", out)

    def test_a_number_in_a_fact_not_shown_is_uncovered_once(self):
        items = [item("The Model X widget ships with a two-year warranty.")]
        statement = "The Model X widget has a two-year warranty and ships in 3 days."
        st = js.statement_text(statement)
        quote = q(items, "two-year warranty")
        run = json.dumps({"finding": "judged-supports", "quotes": [quote],
                          "facts": [{"fact": st[:st.index(" and")], "quotes": [quote]},
                                    {"fact": "ships in 3 days", "quotes": []}]})
        out = js.decide(statement, True, items, [run], 1, second_question=True)
        self.assertEqual(out["finding"], js.PARTLY)
        self.assertEqual(out["uncovered"], ["ships in 3 days"])
        self.assertEqual(out["condition_check"]["unbacked"], [])

    def test_method_version(self):
        self.assertEqual(js.VERSION, "1.18.0")


if __name__ == "__main__":
    unittest.main()
