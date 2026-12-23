"""D13 W1 claim.matches-quote 1.0.0 (Michal's D13 A, Slack C0CDYK0D6KW/1797816709.669759; Xyntherium lessons page W1): does
the claim keep what its quote says? Code only, no model, a mechanical check (1 credit).

Params {claim, quote}. Slot `source`: one object, read as quote.in-source reads it (canon/1, case kept, a line break is a space).
The quote must be in the source. The claim is then compared with the CONTEXT: the sentence or sentences that hold the quote
(a sentence ends at a line break, or at . ! ? followed by a space). Checks, all on the context:
- numbers and dates: each number in the claim (with %, k/K, M, B, T, x or thousand/million/billion/trillion, bn, mn, tn;
  comma groups and decimals) is in the context with the same value and unit (rounded: within half a unit of the claim's last
  written place, e.g. 422B for 422.1B); each month name in the claim is in the context.
- names: each run of capitalised words in the claim, with a version number that follows it (Gemini 3 Pro, GPT-5), is in the
  context, case ignored. The claim's first word counts unless it is a common opening word (The, It, This, In ...). Month names
  are dates, not names.
- negation: not, no, never, none, nothing, neither, nor, without, cannot or n't in the claim, and in the quote with the three
  words before it, must agree (both or neither). "no more than" / "no less than" are bounds, not negation.
- conditions, a closed list: bounds before a number (up to, at most, as much as, as many as, no more than, under, less than,
  fewer than, below | at least, no less than, more than, over, above | about, around, roughly, approximately, nearly, almost,
  ~); a bound kept by any phrase of its own class. Hedges (may, might, could, expected to, estimated, projected, plans to): kept
  by any hedge. Every other listed word (if, unless, except, excluding, provided that, as long as, subject to, only, beta,
  preview, pilot) must be in the claim itself.
Finding, first that applies: quote-absent (-), number-absent (-), negation-differs (-), condition-dropped (-),
subject-missing (neutral: the context does not name what the claim is about), claim-rounded (+), claim-matches (+).
Common words are not compared (a stated limit): "molecular biology" against "biology" matches."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import methods, tarball, verify
from claim_witness.methods import ParamsError
from tests_claim import helpers as h
from tests_claim import test_keep_api as k
from tests_claim.helpers import claim, obj_item, request

MID = "claim.matches-quote"


def obj(data, media_type="text/plain", name="source.txt"):
    if isinstance(data, str):
        data = data.encode()
    return {"slot": "source", "kind": "object", "sha256": h.sha(data), "media_type": media_type, "name": name, "data": data}


def run(claim_text, quote, source, media_type="text/plain"):
    return methods.run(MID, {"claim": claim_text, "quote": quote}, {"source": obj(source, media_type)})


def missing(r, claim_text, kind="number"):
    """(how many, the first one as the claim writes it): detail is scalars only (schemas._detail), so the first missing number
    or name is given as offsets into the claim."""
    a, b = r.detail[f"{kind}_missing_at"], r.detail[f"{kind}_missing_end"]
    return r.detail[f"{kind}s_missing"], claim_text[a:b]


def dropped(r):
    """(how many conditions were dropped, the first, in the closed list's own words)."""
    return r.detail["conditions_dropped"], r.detail["condition_dropped"]


class Registered(unittest.TestCase):
    def test_method_is_registered_mechanical_and_pure(self):
        m = methods.get(MID)
        self.assertIsNotNone(m)
        self.assertEqual((m.id, m.major, m.version), (MID, 1, "1.1.0"))
        self.assertEqual(m.slots, {"source": ("object",)})
        self.assertEqual(m.findings, {"claim-matches": "positive", "claim-rounded": "positive", "quote-absent": "negative",
                                      "number-absent": "negative", "negation-differs": "negative",
                                      "condition-dropped": "negative", "subject-missing": "neutral"})
        self.assertTrue(m.mechanical)
        self.assertTrue(m.pure)
        self.assertEqual(m.determinism, "pure")
        self.assertEqual(methods.LIBRARY_VERSION, "1.36.0")

    def test_params_are_checked(self):
        methods.get(MID).check_params({"claim": "Revenue grew 20%.", "quote": "Revenue grew 20%"})
        for bad in ({}, {"claim": "x"}, {"quote": "x"}, {"claim": "", "quote": "x"}, {"claim": "x", "quote": " "},
                    {"claim": "x", "quote": "y", "extra": 1}, {"claim": "e\u0301", "quote": "y"}, {"claim": "x" * 4001, "quote": "y"},
                    {"claim": "a\x00b", "quote": "y"}):
            with self.assertRaises(ParamsError, msg=bad):
                methods.get(MID).check_params(bad)


class Findings(unittest.TestCase):
    def test_a_claim_that_keeps_its_quote_matches(self):
        src = "Revenue grew 20% in 2025 to $4,000 million. Costs were flat."
        r = run("Revenue grew 20% in 2025.", "Revenue grew 20% in 2025", src)
        self.assertEqual(r.finding, "claim-matches")
        self.assertEqual(methods.finding_class(MID, "claim-matches"), "positive")
        self.assertEqual((r.detail["start"], r.detail["end"]), (0, len("Revenue grew 20% in 2025")))
        self.assertEqual((r.detail["context_start"], r.detail["context_end"]), (0, len("Revenue grew 20% in 2025 to $4,000 million.")))

    def test_the_same_value_written_differently_matches(self):
        src = "On the hardest test it scores 52.0% and costs 4,000 credits."
        self.assertEqual(run("It scores 52% and costs 4000 credits.", "it scores 52.0% and costs 4,000 credits", src).finding,
                         "claim-matches")
        self.assertEqual(run("It costs 4 thousand credits.", "costs 4,000 credits", src).finding, "claim-matches")

    def test_a_rounded_number_is_claim_rounded(self):
        src = "The model has 422.1B parameters in total."
        r = run("The model has 422B parameters.", "The model has 422.1B parameters", src)
        self.assertEqual(r.finding, "claim-rounded")
        self.assertEqual(methods.finding_class(MID, "claim-rounded"), "positive")
        self.assertEqual((r.detail["numbers_rounded"], r.detail["numbers_missing"]), (1, 0))
        self.assertEqual(run("The model has 422 billion parameters.", "422.1B parameters", src).finding, "claim-rounded")

    def test_a_number_more_than_half_a_unit_away_is_absent(self):
        c = "The model has 421B parameters."
        r = run(c, "The model has 422.1B parameters", "The model has 422.1B parameters in total.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(missing(r, c), (1, "421B"))

    def test_a_number_the_context_does_not_hold_is_absent(self):
        src = "Each token is routed to the top-10 experts plus a shared expert."
        c = "Each token uses 11 active experts."
        r = run(c, "routed to the top-10 experts plus a shared expert", src)
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual(methods.finding_class(MID, "number-absent"), "negative")
        self.assertEqual(missing(r, c), (1, "11"))

    def test_percent_and_plain_numbers_are_different_units(self):
        r = run("Usage grew 40%.", "usage grew by 40 points", "Last year usage grew by 40 points.")
        self.assertEqual((r.finding, missing(r, "Usage grew 40%.")), ("number-absent", (1, "40%")))

    def test_a_month_the_context_does_not_hold_is_absent(self):
        c = "The model was released in April 2026."
        r = run(c, "released in March 2026", "The model was released in March 2026.")
        self.assertEqual((r.finding, missing(r, c)), ("number-absent", (1, "April")))

    def test_a_negation_in_the_source_the_claim_drops_differs(self):
        src = "The update does not reduce latency by 40%."
        r = run("The update reduces latency by 40%.", "reduce latency by 40%", src)
        self.assertEqual(r.finding, "negation-differs")
        self.assertEqual(methods.finding_class(MID, "negation-differs"), "negative")
        self.assertEqual((r.detail["negation_claim"], r.detail["negation_source"]), (False, True))

    def test_a_negation_the_claim_adds_differs(self):
        src = "The update reduced latency by 40%."
        r = run("The update didn't reduce latency by 40%.", "reduced latency by 40%", src)
        self.assertEqual((r.finding, r.detail["negation_claim"], r.detail["negation_source"]), ("negation-differs", True, False))

    def test_a_negation_far_before_the_quote_is_not_counted(self):
        src = "It is not open source, but the model reduced latency by 40%."
        self.assertEqual(run("The model reduced latency by 40%.", "the model reduced latency by 40%", src).finding,
                         "claim-matches")

    def test_a_dropped_bound_and_condition_are_condition_dropped(self):
        src = "Pro users get up to 50 GB of storage if they enable sync."
        r = run("Pro users get 50 GB of storage.", "Pro users get up to 50 GB of storage", src)
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(methods.finding_class(MID, "condition-dropped"), "negative")
        self.assertEqual(dropped(r), (2, "up to"))

    def test_a_bound_of_the_same_class_keeps_it(self):
        src = "Pro users get up to 50 GB of storage if they enable sync."
        self.assertEqual(run("Pro users get as much as 50 GB of storage if they enable sync.", "up to 50 GB of storage",
                             src).finding, "claim-matches")
        self.assertEqual(run("Calls cost at most 2 credits.", "no more than 2 credits",
                             "Calls cost no more than 2 credits.").finding, "claim-matches")

    def test_a_bound_of_another_class_does_not_keep_it(self):
        r = run("Calls cost at least 2 credits.", "no more than 2 credits", "Calls cost no more than 2 credits.")
        self.assertEqual((r.finding, dropped(r)), ("condition-dropped", (1, "no more than")))

    def test_a_dropped_stage_and_hedge(self):
        r = run("The feature is available for users in Europe.", "for users in Europe",
                "The feature is in beta for users in Europe.")
        self.assertEqual((r.finding, dropped(r)), ("condition-dropped", (1, "beta")))
        r = run("The change cuts costs by 30%.", "cuts costs by 30%", "The change could cut costs by 30%. It cuts costs by 30%.")
        self.assertEqual(r.finding, "claim-matches")  # the quote's own sentence has no hedge
        r = run("The change cuts costs by 30%.", "cut costs by 30%", "The change could cut costs by 30%.")
        self.assertEqual((r.finding, dropped(r)), ("condition-dropped", (1, "could")))
        self.assertEqual(run("The change may cut costs by 30%.", "cut costs by 30%", "The change could cut costs by 30%.").finding,
                         "claim-matches")

    def test_a_name_the_context_does_not_hold_is_subject_missing(self):
        src = "Gemini 3 Pro launched today.\nOn the hardest test, it scores 52.0% with no tools."
        c = "Gemini 3 Pro scores 52% on the hardest test."
        r = run(c, "it scores 52.0%", src)
        self.assertEqual(r.finding, "subject-missing")
        self.assertEqual(methods.finding_class(MID, "subject-missing"), "neutral")
        self.assertEqual(missing(r, c, "name"), (1, "Gemini 3 Pro"))
        self.assertEqual(run("Gemini 3 Pro launched today.", "Gemini 3 Pro launched", src).finding, "claim-matches")

    def test_names_are_compared_case_ignored_and_common_openers_are_not_names(self):
        src = "GPT-5 leads the table with 74.9%, and revenue rose."
        self.assertEqual(run("gpt-5 leads with 74.9%.", "GPT-5 leads the table with 74.9%", src).finding, "claim-matches")
        self.assertEqual(run("The table puts GPT-5 first with 74.9%.", "GPT-5 leads the table with 74.9%", src).finding,
                         "claim-matches")
        self.assertEqual(run("Revenue rose.", "revenue rose", src).finding, "claim-matches")

    def test_quote_absent_comes_first(self):
        r = run("Revenue grew 20%.", "Revenue grew 25%", "Revenue grew 20%.")
        self.assertEqual(r.finding, "quote-absent")
        self.assertEqual(methods.finding_class(MID, "quote-absent"), "negative")

    def test_a_missing_number_outranks_a_dropped_condition_and_both_are_listed(self):
        c = "Plans cost 12 dollars."
        r = run(c, "start at about 10 dollars", "Plans start at about 10 dollars if billed yearly.")
        self.assertEqual(r.finding, "number-absent")
        self.assertEqual((missing(r, c), dropped(r)), ((1, "12"), (2, "about")))

    def test_a_dropped_condition_outranks_a_missing_name(self):
        """A known problem (negative) outranks an unknown one (neutral): mutant M6 swapped the two and no test saw it."""
        c = "Gemini 3 Pro users get 50 GB of storage."
        r = run(c, "get up to 50 GB of storage", "Users get up to 50 GB of storage if they enable sync.")
        self.assertEqual(r.finding, "condition-dropped")
        self.assertEqual(missing(r, c, "name"), (1, "Gemini 3 Pro"))
        self.assertEqual(dropped(r), (2, "up to"))

    def test_detail_is_scalars_only_as_the_signer_requires(self):
        from claim_witness import schemas
        r = run("Gemini 3 Pro costs 12 dollars.", "start at about 10 dollars", "Plans start at about 10 dollars if billed yearly.")
        schemas._detail(r.detail)  # raises SchemaError on a list or a long string
        self.assertEqual(r.detail["name_missing_at"], 0)
        r = run("Revenue grew 20%.", "Revenue grew 20%", "Revenue grew 20%.")
        schemas._detail(r.detail)
        self.assertEqual((r.detail["number_missing_at"], r.detail["name_missing_at"], r.detail["condition_dropped"]),
                         (None, None, None))

    def test_a_quote_across_a_line_break_takes_both_sentences_as_context(self):
        src = "Gemini 3 Pro is the new model, and on the hardest test\nit scores 52.0%."
        self.assertEqual(run("Gemini 3 Pro scores 52%.", "hardest test it scores 52.0%", src).finding, "claim-matches")

    def test_common_words_are_not_compared_a_stated_limit(self):
        r = run("It scores 80% on molecular biology questions.", "scores 80% on biology questions",
                "It scores 80% on biology questions.")
        self.assertEqual(r.finding, "claim-matches")
        self.assertIn("Common words", methods.get(MID).limits)

    def test_html_uses_visible_text_and_binary_is_unreadable(self):
        html = "<p>Revenue grew 20%.</p><p hidden>Revenue grew 90%.</p>"
        self.assertEqual(run("Revenue grew 90%.", "Revenue grew 90%", html, "text/html").finding, "quote-absent")
        r = methods.run(MID, {"claim": "x", "quote": "x"}, {"source": obj(b"\x89PNG\r\n\x1a\n\xff\xfe", "image/png")})
        self.assertEqual((r.finding, r.reason), (None, "unreadable"))

    def test_statement_names_the_claim_and_the_quote(self):
        src = "Revenue grew 20% in 2025."
        r = run("Revenue grew 20%.", "Revenue grew 20%", src)
        s = h.sha(src.encode())
        self.assertEqual(methods.render_statement(MID, True, r.vars),
                         f"{s} contains the passage “Revenue grew 20%”, and the claim “Revenue grew 20%.” keeps its numbers, "
                         "dates, names, negation and listed conditions.")
        self.assertEqual(methods.render_statement(MID, False, r.vars),
                         f"It is not so that {s} contains the passage “Revenue grew 20%” and the claim “Revenue grew 20%.” "
                         "keeps its numbers, dates, names, negation and listed conditions.")


class ThroughTheApi(k.Base, unittest.TestCase):
    SRC = b"The model has 422.1B parameters in total.\n"

    def body(self, claim_text="The model has 422B parameters."):
        return request(claim(MID, {"claim": claim_text, "quote": "The model has 422.1B parameters"}),
                       [obj_item("source", self.SRC, "text/plain", "card.txt")], "public")

    def test_supported_and_not_supported_records_cost_one_check(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        p = h.payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("claim-rounded", "SUPPORTED"))
        self.assertEqual(out["price"]["lines"], [{"item": "check", "credits": 1}])
        code, out, _ = self.s.witness_call(self.body("The model has 11B parameters."))
        p = h.payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"], p["detail"]["numbers_missing"]), ("number-absent", "NOT_SUPPORTED", 1))

    def test_witness_verify_reruns_it_offline(self):
        code, out, _ = self.s.witness_call(self.body())
        self.assertEqual(code, 200, out)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-w1-"))
        (d / "a.json").write_text(json.dumps(out))
        code, wk, _ = self.s.call("GET", "/.well-known/witness.json", key=None)
        (d / "keys.json").write_text(json.dumps(wk["key_list"]))
        (d / "m.tar.gz").write_bytes(tarball.build_methods_tarball())
        (d / "card.txt").write_bytes(self.SRC)
        buf = io.StringIO()
        rc = verify.main(["--envelope", str(d / "a.json"), "--keys", str(d / "keys.json"), "--methods", str(d / "m.tar.gz"),
                          "--evidence", str(d / "card.txt")], out=buf)
        text = buf.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn("PASS method-rerun: claim.matches-quote 1.1.0", text)
        self.assertNotIn("FAIL", text)


if __name__ == "__main__":
    unittest.main()
