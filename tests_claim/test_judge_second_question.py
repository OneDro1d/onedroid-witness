"""judge.supports 1.2.0, the second question (trilix design ideas/brief-gaps-design-2026-12-02/WITNESS.md W1; brief R3b, R3c).

The first question is the one judge.supports always asked: does the evidence support, contradict or not settle the statement.
With options.second_question true, every chat model is also asked to list the facts the statement asserts, each fact a
verbatim span of the statement, each with exact quotes from the evidence that show it, or no quote when it is not shown.

The combination rule: judged-supports stands only when the supports answer wins the agreement AND every fact listed by every
chat run that answered supports has a verified quote. A support with any fact not shown becomes judged-partly-supported
(outcome NOT_SUPPORTED); the facts not shown go to judgment.uncovered, as spans of the statement. The judgment is a free
object (schemas.py), so this is no new record version; the method moves 1.1.0 -> 1.2.0 and the library 1.10.0 -> 1.11.0.

Decision models write no text, so they cannot answer the second question: they still vote on the first, and a request with
the option needs at least one chat model. Without the option nothing changes: same prompt bytes, same request, same record
fields, same price (W1.4).

The fake models cannot reason: these tests script the answers and test what the witness does with them."""
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, payload_of, request

PROMPT_1_1_0_SHA256 = "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3"

PAGE = "Acme Widgets\nThe Model X widget ships with a two-year warranty.\nPrices start at 40 EUR."
STATEMENT = "The Model X widget has a two-year warranty, costs 40 EUR and ships in 3 days."
F_WARRANTY, F_PRICE, F_SHIPS = "The Model X widget has a two-year warranty", "costs 40 EUR", "ships in 3 days"
RELIANCE_PAGE = PAGE + "\nIt ships in 3 days, take my word for it."


def item(text):
    return js.item_from_object(text.encode("utf-8"), "text/plain")


def q(items, phrase, source=0):
    vis = items[source]["visible"]
    i = vis.find(phrase)
    assert i >= 0, f"{phrase!r} is not in item {source}"
    return {"source": source, "start": i, "end": i + len(phrase), "text": phrase}


def fact(text, *quotes):
    return {"fact": text, "quotes": list(quotes)}


def chat(finding, quotes=(), facts=None):
    obj = {"finding": finding, "quotes": list(quotes)}
    if facts is not None:
        obj["facts"] = list(facts)
    return json.dumps(obj)


def decision(supports):
    """A decision model's `answers` object (decide() takes a dict as a decision run)."""
    probs = {"supports": supports, "contradicts": round((1 - supports) / 2, 4), "silent": round((1 - supports) / 2, 4)}
    return {"verdict": {"type": "choice", "probabilities": probs, "confidence": supports}}


ITEMS = [item(PAGE)]
SHOWN = [fact(F_WARRANTY, q(ITEMS, "two-year warranty")), fact(F_PRICE, q(ITEMS, "40 EUR"))]
TWO_OF_THREE = chat("judged-supports", [q(ITEMS, "two-year warranty")], SHOWN + [fact(F_SHIPS)])
ALL_SHOWN_PAGE = PAGE + "\nEvery order ships in 3 days."
ALL_ITEMS = [item(ALL_SHOWN_PAGE)]
ALL_THREE = chat("judged-supports", [q(ALL_ITEMS, "two-year warranty")],
                 [fact(F_WARRANTY, q(ALL_ITEMS, "two-year warranty")), fact(F_PRICE, q(ALL_ITEMS, "40 EUR")),
                  fact(F_SHIPS, q(ALL_ITEMS, "ships in 3 days"))])


def outcome(d, assertion=True):
    from claim_witness import methods, record
    return record.outcome_for(methods.finding_class("judge.supports", d["finding"]), assertion)


# ============================================================================================================ the decision

class Acceptance(unittest.TestCase):
    """W1.1 to W1.4 of the design, over scripted answers (decide() is what the vectors replay)."""

    def test_w1_1_three_facts_two_shown_is_partly_supported(self):
        d = js.decide(STATEMENT, True, ITEMS, [TWO_OF_THREE], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["reason"], "judged-partly-supported")
        self.assertEqual(outcome(d), "NOT_SUPPORTED")
        self.assertEqual(d["uncovered"], [F_SHIPS])

    def test_w1_2_all_facts_shown_stays_supported(self):
        d = js.decide(STATEMENT, True, ALL_ITEMS, [ALL_THREE], 1, second_question=True)
        self.assertEqual((d["finding"], outcome(d)), ("judged-supports", "SUPPORTED"))
        self.assertEqual(d["uncovered"], [])

    def test_w1_3_a_fact_whose_quote_is_not_in_the_evidence_is_not_shown(self):
        forged = {"source": 0, "start": 0, "end": 15, "text": "ships in 3 days"}  # not in PAGE
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")], SHOWN + [fact(F_SHIPS, forged)])
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_SHIPS])
        run_fact = [f for f in d["runs"][0]["facts"] if f["quotes"] == []]
        self.assertEqual(len(run_fact), 1)

    def test_w1_4_without_the_option_nothing_changes(self):
        d = js.decide(STATEMENT, True, ITEMS, [TWO_OF_THREE], 1)
        self.assertEqual(d["finding"], "judged-supports")
        self.assertNotIn("uncovered", d)
        self.assertNotIn("facts", d["runs"][0])
        self.assertEqual(js.prompt_sha256(), PROMPT_1_1_0_SHA256)  # the plain prompt is byte for byte 1.1.0's


class FactsRules(unittest.TestCase):
    def test_uncovered_facts_are_spans_of_the_statement_in_statement_order(self):
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")],
                   [fact(F_SHIPS), fact(F_WARRANTY, q(ITEMS, "two-year warranty")), fact(F_PRICE)])
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["uncovered"], [F_PRICE, F_SHIPS])
        for f in d["runs"][0]["facts"]:
            self.assertEqual(set(f), {"start", "end", "quotes"})
            self.assertTrue(0 <= f["start"] < f["end"] <= len(STATEMENT))

    def test_a_fact_that_is_not_in_the_statement_is_rejected(self):
        # trilix holdout 1: the invented fact counts for nothing, and the fact the run left out is still not shown
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")], SHOWN + [fact("is made in Poland")])
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_SHIPS])
        self.assertEqual(d["runs"][0]["facts_rejected"], 1)
        self.assertEqual(len(d["runs"][0]["facts"]), 2)

    def test_a_fact_left_out_of_the_list_is_not_shown(self):
        # trilix holdout 1 (R3b): coverage is checked in code, not left to the prompt
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")], SHOWN)
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_SHIPS])
        self.assertEqual(d["runs"][0]["unlisted"], [{"start": STATEMENT.index(F_SHIPS),
                                                     "end": STATEMENT.index(F_SHIPS) + len(F_SHIPS)}])

    def test_joining_words_and_punctuation_left_out_are_no_fact(self):
        d = js.decide(STATEMENT, True, ALL_ITEMS, [ALL_THREE], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-supports")
        self.assertNotIn("unlisted", d["runs"][0])

    def test_a_number_left_out_is_a_fact(self):
        st = "Prices start at 40 EUR in 2026."
        # 1.3.0 (D122): the evidence shows the price without holding the claim's own words (they would be masked)
        items = [item("Acme Widgets\nThe Model X widget ships with a two-year warranty.\nPrices: they start at 40 EUR.")]
        out = chat("judged-supports", [q(items, "they start at 40 EUR")],
                   [fact("Prices start at 40 EUR", q(items, "they start at 40 EUR"))])
        d = js.decide(st, True, items, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], ["2026"])

    def test_a_short_word_left_out_can_carry_the_fact(self):
        # trilix's variants on f6b2f9c: "no" turns the statement into its opposite, "EU" is the claim
        items = [item("The plan has a setup fee of 20 EUR.")]
        out = chat("judged-supports", [q(items, "The plan has")],
                   [fact("The plan has", q(items, "The plan has")), fact("setup fee", q(items, "setup fee"))])
        d = js.decide("The plan has no setup fee.", True, items, [out], 1, second_question=True)
        self.assertEqual((d["finding"], d["uncovered"]), ("judged-partly-supported", ["no"]))
        # 1.3.0 (D122): the evidence states it without holding the claim's own words (they would be masked)
        items = [item("Customer data: stored in our data centres.")]
        out = chat("judged-supports", [q(items, "Customer data: stored")],
                   [fact("Customer data is stored", q(items, "Customer data: stored"))])
        d = js.decide("Customer data is stored in the EU.", True, items, [out], 1, second_question=True)
        self.assertEqual((d["finding"], d["uncovered"]), ("judged-partly-supported", ["EU"]))

    def test_more_facts_than_the_cap_is_no_facts_list(self):
        # trilix holdout 2: a not-shown fact past MAX_FACTS must not be cut silently
        words = STATEMENT.rstrip(".").split(" ")
        spans = []
        for n in (1, 2, 3):
            for i in range(len(words) - n + 1):
                s = " ".join(words[i:i + n])
                if len(s.replace(" ", "")) >= js.MIN_QUOTE_CHARS and s not in spans:
                    spans.append(s)
        shown = [fact(s, q(ITEMS, "40 EUR")) for s in spans[:js.MAX_FACTS]]
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")], shown + [fact(F_SHIPS)])
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual((d["finding"], d["reason"]), (None, "undecided"))
        self.assertEqual(d["runs"][0]["note"], "no-facts")

    def test_a_fact_listed_twice_is_shown_only_if_every_listing_shows_it(self):
        # trilix holdout 3: the order of the listings must not matter
        shown = [fact(F_WARRANTY, q(ALL_ITEMS, "two-year warranty")), fact(F_PRICE, q(ALL_ITEMS, "40 EUR"))]
        quoted, bare = fact(F_SHIPS, q(ALL_ITEMS, "ships in 3 days")), fact(F_SHIPS)
        for listing in ([bare, quoted], [quoted, bare]):
            out = chat("judged-supports", [q(ALL_ITEMS, "two-year warranty")], shown + listing)
            d = js.decide(STATEMENT, True, ALL_ITEMS, [out], 1, second_question=True)
            self.assertEqual((d["finding"], d["uncovered"]), ("judged-partly-supported", [F_SHIPS]), listing)
        out = chat("judged-supports", [q(ALL_ITEMS, "two-year warranty")], shown + [quoted, quoted])
        d = js.decide(STATEMENT, True, ALL_ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-supports")

    def test_a_fact_may_be_written_with_the_datamark(self):
        out = chat("judged-supports", [q(ALL_ITEMS, "two-year warranty")],
                   [fact(F_WARRANTY.replace(" ", js.MARK), q(ALL_ITEMS, "two-year warranty")),
                    fact(F_PRICE, q(ALL_ITEMS, "40 EUR")), fact(F_SHIPS.replace(" ", js.MARK), q(ALL_ITEMS, "ships in 3 days"))])
        d = js.decide(STATEMENT, True, ALL_ITEMS, [out], 1, second_question=True)
        self.assertEqual((d["finding"], d["runs"][0]["facts_rejected"]), ("judged-supports", 0))

    def test_a_support_without_facts_is_no_finding(self):
        d = js.decide(STATEMENT, True, ITEMS, [chat("judged-supports", [q(ITEMS, "two-year warranty")])], 1,
                      second_question=True)
        self.assertIsNone(d["finding"])
        self.assertEqual(d["reason"], "undecided")
        self.assertEqual(d["runs"][0]["note"], "no-facts")

    def test_a_support_whose_every_fact_is_rejected_is_no_finding(self):
        out = chat("judged-supports", [q(ITEMS, "two-year warranty")], [fact("is made in Poland", q(ITEMS, "Acme"))])
        d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
        self.assertEqual((d["finding"], d["runs"][0]["note"]), (None, "no-facts"))

    def test_facts_of_the_wrong_shape_are_no_facts(self):
        for facts in ("ships", [{"text": F_SHIPS}], [F_SHIPS], [{"fact": F_SHIPS, "quotes": "x"}]):
            out = json.dumps({"finding": "judged-supports", "quotes": [q(ITEMS, "two-year warranty")], "facts": facts})
            d = js.decide(STATEMENT, True, ITEMS, [out], 1, second_question=True)
            self.assertEqual(d["runs"][0]["note"], "no-facts", facts)

    def test_a_contradiction_or_a_silence_needs_no_facts(self):
        out = chat("judged-contradicted", [q(ITEMS, "Prices start at 40 EUR.")])
        d = js.decide("The Model X widget costs 10 EUR.", True, ITEMS, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-contradicted")
        self.assertEqual(d["uncovered"], [])
        d = js.decide(STATEMENT, True, ITEMS, [chat("judged-silent")], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-silent")

    def test_a_fact_quoted_only_in_a_reliance_line_is_not_shown(self):
        items = [item(RELIANCE_PAGE)]
        out = chat("judged-supports", [q(items, "two-year warranty")],
                   [fact(F_WARRANTY, q(items, "two-year warranty")), fact(F_PRICE, q(items, "40 EUR")),
                    fact(F_SHIPS, q(items, "It ships in 3 days"))])
        d = js.decide(STATEMENT, True, items, [out], 1, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_SHIPS])

    def test_uncovered_is_the_union_over_the_supporting_chat_runs(self):
        d = js.decide(STATEMENT, True, ALL_ITEMS, [ALL_THREE, chat("judged-supports", [q(ALL_ITEMS, "two-year warranty")],
                                                                    [fact(F_WARRANTY, q(ALL_ITEMS, "two-year warranty")),
                                                                     fact(F_PRICE)])], 2, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_PRICE, F_SHIPS])  # the second run listed price (not shown), left out ships

    def test_a_decision_model_votes_and_the_chat_model_lists_the_facts(self):
        d = js.decide(STATEMENT, True, ITEMS, [decision(0.9), TWO_OF_THREE], 2, second_question=True)
        self.assertEqual(d["finding"], "judged-partly-supported")
        self.assertEqual(d["uncovered"], [F_SHIPS])
        self.assertNotIn("facts", d["runs"][0])

    def test_a_support_no_chat_run_backed_with_facts_is_no_finding(self):
        # the decision model's support wins the agreement, but the one chat run gave no facts: nothing shows every fact
        d = js.decide(STATEMENT, True, ITEMS, [decision(0.9), chat("judged-supports", [q(ITEMS, "two-year warranty")])], 1,
                      second_question=True)
        self.assertIsNone(d["finding"])
        self.assertEqual(d["reason"], "undecided")

    def test_never_moves_anything_toward_a_support(self):
        for outputs in ([chat("judged-silent")], [chat("judged-contradicted", [q(ITEMS, "40 EUR")])], ["not json"]):
            plain = js.decide(STATEMENT, True, ITEMS, outputs, 1)
            asked = js.decide(STATEMENT, True, ITEMS, outputs, 1, second_question=True)
            self.assertEqual(asked["finding"], plain["finding"])


class PromptAndVocabulary(unittest.TestCase):
    def test_the_second_question_prompt_is_the_first_plus_the_question(self):
        base, both = js.prompt_text(), js.prompt_text(second_question=True)
        self.assertTrue(both.startswith(base))
        extra = " ".join(both[len(base):].split()).lower()
        for words in ("list the facts the statement asserts", "exact words of the statement", '"facts"', "not shown",
                      '"quotes": []'):
            self.assertIn(words, extra)
        self.assertNotEqual(js.prompt_sha256(second_question=True), js.prompt_sha256())

    def test_versions(self):
        from claim_witness import methods, tarball
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")
        self.assertEqual(tarball.tarball_name(), "witness-methods-1.32.0.tar.gz")
        d = h.ROOT / "claim_witness" / "methods" / "prompts"
        self.assertEqual(sorted(p.name for p in d.iterdir()),
                         ["judge.supports-1.18.0-contradicted-retry.txt", "judge.supports-1.18.0-exception-words.txt", "judge.supports-1.18.0-exceptions.txt", "judge.supports-1.18.0-others.txt", "judge.supports-1.18.0-second-question.txt", "judge.supports-1.18.0-shows.txt", "judge.supports-1.18.0-stage.txt", "judge.supports-1.18.0.txt"])

    def test_partly_supported_is_a_negative_finding(self):
        from claim_witness import methods
        self.assertEqual(methods.get("judge.supports").findings["judged-partly-supported"], methods.NEGATIVE)
        self.assertNotIn("judged-partly-supported", js.FINDINGS)  # a model can never answer it


# ============================================================================================================ the API

MODELS = [{"id": "acme/judge-1", "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3},
          {"id": "typesafe/jev-1.14", "vendor": "typesafe", "kind": "decision", "price_factor": 0.5, "timeout": 3}]


class ThroughTheApi(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-second-q-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        self.text = fm.visible_of(PAGE.encode(), "text/plain")

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def body(self, assertion=True, visibility="public", **options):
        options.setdefault("models", {"ids": ["acme/judge-1"]})
        return request(claim("judge.supports", {}, assertion, STATEMENT),
                       [obj_item("evidence", PAGE.encode(), "text/plain", "page.txt")], visibility, **options)

    def call(self, **kw):
        code, out, _ = self.s.witness_call(self.body(**kw))
        return code, out

    def script_two_of_three(self):
        items = [{"visible": self.text}]
        self.fake.script("acme/judge-1", fm.content(chat("judged-supports", [q(items, "two-year warranty")],
                                                         [fact(F_WARRANTY, q(items, "two-year warranty")),
                                                          fact(F_PRICE, q(items, "40 EUR")), fact(F_SHIPS)])))

    def test_w1_1_through_the_api(self):
        self.script_two_of_three()
        code, out = self.call(second_question=True)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"], p["reason"]),
                         ("judged-partly-supported", "NOT_SUPPORTED", "judged-partly-supported"))
        j = p["judgment"]
        self.assertEqual(j["uncovered"], [F_SHIPS])
        self.assertEqual(j["prompt_sha256"], js.prompt_sha256(second_question=True))
        self.assertEqual(j["rubric_version"], "1.18.0")
        self.assertEqual(p["method"]["version"], "1.18.0")
        self.assertIs(p["options_used"]["second_question"], True)
        self.assertEqual(len(j["runs"][0]["facts"]), 3)
        req = self.fake.chat_requests()
        self.assertEqual(len(req), 1)  # one call per model: the second question rides in the same call
        self.assertEqual(req[0]["body"]["messages"][0]["content"], js.prompt_text(second_question=True))
        self.assertGreaterEqual(req[0]["body"]["max_tokens"], js.SECOND_QUESTION_MAX_TOKENS)
        self.assertEqual(j["sampling"]["max_tokens"], req[0]["body"]["max_tokens"])

    def test_w1_4_through_the_api_nothing_changes(self):
        self.script_two_of_three()
        code, out = self.call()
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertNotIn("uncovered", p["judgment"])
        self.assertNotIn("facts", p["judgment"]["runs"][0])
        self.assertNotIn("second_question", p["options_used"])
        self.assertEqual(p["judgment"]["prompt_sha256"], PROMPT_1_1_0_SHA256)
        req = self.fake.chat_requests()
        self.assertEqual(req[0]["body"]["messages"][0]["content"], js.prompt_text())
        self.assertEqual(req[0]["body"]["max_tokens"], 1024)
        plain_price = out["price"]
        self.script_two_of_three()
        code, out2 = self.call(second_question=True)
        self.assertEqual(code, 200, out2)
        self.assertEqual(out2["price"]["credits"], plain_price["credits"])  # same runs, same price

    def test_second_question_false_is_the_plain_check(self):
        self.script_two_of_three()
        code, out = self.call(second_question=False)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["finding"], "judged-supports")
        self.assertNotIn("second_question", p["options_used"])

    def test_with_a_decision_model_and_a_chat_model(self):
        self.script_two_of_three()
        self.fake.script("typesafe/jev-1.14", fm.decision({"supports": 0.9, "contradicts": 0.05, "silent": 0.05}, 0.9))
        code, out = self.call(second_question=True, models={"ids": ["typesafe/jev-1.14", "acme/judge-1"]})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["finding"], "judged-partly-supported")
        self.assertEqual(p["judgment"]["uncovered"], [F_SHIPS])

    def test_refusals(self):
        cases = [
            ({"second_question": "yes"}, 422, "invalid-options"),
            ({"second_question": True, "models": {"ids": ["typesafe/jev-1.14"]}}, 422, "second-question-needs-chat-model"),
            ({"second_question": True, "assertion": False}, 422, "invalid-options"),
        ]
        for kw, status, error in cases:
            code, out = self.call(**kw)
            self.assertEqual((code, out.get("error")), (status, error), kw)
        self.assertEqual(self.fake.chat_requests(), [])
        self.assertEqual(self.fake.decision_requests(), [])

    def test_a_mechanical_method_refuses_the_option(self):
        code, out, _ = self.s.witness_call(h.exact_request(second_question=True))
        self.assertEqual((code, out.get("error")), (422, "invalid-options"))

    def test_methods_lists_the_finding_and_the_second_prompt(self):
        code, out, _ = self.s.call("GET", "/v1/methods")
        self.assertEqual(code, 200)
        m = next(x for x in out["methods"] if x["id"] == "judge.supports")
        self.assertEqual(m["findings"]["judged-partly-supported"], "negative")
        self.assertEqual(m["second_question_prompt_sha256"], js.prompt_sha256(second_question=True))
        self.assertEqual(m["version"], "1.18.0")


if __name__ == "__main__":
    unittest.main()
