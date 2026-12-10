"""D122 PR 1 (design: claims-verification notepad designs/2026-12-02-d122-judge-a-default-cascade-option.md, accepted by trilix
with answers Q1-Q7): judge.supports 1.3.0, library 1.16.0.

1. Self-reference (Michal: "the claim and the evidence can't be the same text. Or part of the same text"): before any model is
   asked, every occurrence of the claim in an evidence text is masked with spaces (same length, offsets hold). An occurrence is a
   contiguous run of the statement's words of at least min(len(S), max(5, ceil(0.6 x len(S)))) words, after quote-style
   normalisation. Nothing left anywhere: stop `self-reference`, no model called, the run fee only.
2. Same document (his price-list case): an evidence item that held the claim and still has other text, or the one
   options.claim_source names, gets the note "the claim and its evidence are inside the same document". No effect on the finding.
3. Option A, the default: after an agreed judged-supports on an assertion-true claim, ONE exception-check call
   (WITNESS_JUDGE_CHECK_MODEL). A verified exception passage -> judged-partly-supported (NOT_SUPPORTED). A failed or unparseable
   check -> no finding, reason exception-check-failed (Q3: a broken guard never lets a green through). Offsets only; the model's
   prose is never stored, returned, or kept in the 24 h judge-output store (Q4).
4. Price per claim (Q1, Q2): max(10, ceil(sum usage.cost x 1.055 x 2 / 0.001)) + run fee 2, no check line; a stop before any
   model call costs the run fee only.

The fake models cannot reason: the tests script their answers."""
import json
import pathlib
import re
import tempfile
import unittest

from claim_witness import judge, methods, service
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, payload_of, request

CLAIM = "Sums and tables are recomputed by code, never judged by a model."
SELF_PAGE = "Pricing and method\n" + CLAIM + "\nEvery check costs ten credits."
CHECK = "google/gemma-4-31b-it"
AGREE = "openai/gpt-5.6-terra"  # 1.16.0 (D135): the agree model of these tests
JUDGE = "acme/judge-1"
DECIDER = "typesafe/jev-1.14"
PROSE = "PROSE-MARKER limits it to tables only"


def item(text):
    return js.item_from_object(text.encode("utf-8"), "text/plain")


def q(items, phrase, source=0):
    vis = items[source]["visible"]
    i = vis.find(phrase)
    assert i >= 0, f"{phrase!r} is not in item {source}"
    return {"source": source, "start": i, "end": i + len(phrase), "text": phrase}


def chat(finding, quotes=()):
    return json.dumps({"finding": finding, "quotes": list(quotes)})


def exceptions(*passages):  # 1.16.0 (D135): claim words, the whole statement
    return json.dumps({"exceptions": [{"source": s, "text": t, "claim_words": CLAIM, "what_it_limits": PROSE}
                                      for s, t in passages]})


def outcome(d, assertion=True):
    from claim_witness import record
    return record.outcome_for(methods.finding_class("judge.supports", d["finding"]), assertion)


# ======================================================================================================== 1. self-reference

class SelfReferenceRule(unittest.TestCase):
    def test_1_the_evidence_is_exactly_the_claim(self):
        spans = js.self_reference_spans(CLAIM, item(CLAIM)["visible"])
        self.assertEqual(len(spans), 1)
        masked, found = js.mask_self_reference(CLAIM, [item(CLAIM)])
        self.assertEqual(masked[0]["visible"].strip(), "")
        self.assertEqual([f["source"] for f in found], [0])

    def test_1b_nothing_left_stops_before_any_model(self):
        d = js.decide(CLAIM, True, [item(CLAIM)], [chat("judged-supports", [])], 1)
        self.assertIsNone(d["finding"])
        self.assertEqual(d["reason"], "self-reference")
        self.assertEqual(d["runs"], [])
        self.assertEqual(outcome(d), "CANNOT_WITNESS")

    def test_2_the_claim_inside_a_longer_sentence_is_masked_and_the_rest_judged(self):
        page = "We promise that " + CLAIM[0].lower() + CLAIM[1:-1] + ", every single day."
        masked, found = js.mask_self_reference(CLAIM, [item(page)])
        vis = masked[0]["visible"]
        self.assertIn("We promise that", vis)
        self.assertIn("every single day", vis)
        self.assertNotIn("recomputed", vis)
        self.assertEqual(len(found), 1)

    def test_3_threshold_on_a_ten_word_claim(self):
        claim10 = "alpha beta gamma delta epsilon zeta eta theta iota kappa"  # 10 words: threshold 6
        six = item("noise before alpha beta gamma delta epsilon zeta noise after")
        five = item("noise before alpha beta gamma delta epsilon noise after")
        self.assertEqual(len(js.self_reference_spans(claim10, six["visible"])), 1)
        self.assertEqual(js.self_reference_spans(claim10, five["visible"]), [])

    def test_3b_a_short_echo_in_a_price_table_is_kept(self):
        statement = "Pro costs $20 a month"
        table = item("Plan | Price\nFree | $0\nPro | $20 a month\nTeam | $90 a month")
        self.assertEqual(js.self_reference_spans(statement, table["visible"]), [])

    def test_3c_a_short_claim_needs_all_its_words(self):
        self.assertEqual(len(js.self_reference_spans("we don't rule", item("Both sides, and we don't rule.")["visible"])), 1)
        self.assertEqual(js.self_reference_spans("we don't rule", item("we rule on nothing")["visible"]), [])

    def test_4_normalisation(self):
        variants = ["SUMS AND TABLES ARE RECOMPUTED BY CODE, NEVER JUDGED BY A MODEL.",
                    "Sums  and tables are\nrecomputed by code — never judged by a model",
                    "Sums and tables are recomputed by code; never judged by a model!"]
        for v in variants:
            with self.subTest(v=v):
                self.assertEqual(len(js.self_reference_spans(CLAIM, item(v)["visible"])), 1)
        curly = "We don’t rule on disputes"
        self.assertEqual(len(js.self_reference_spans(curly, item("we don't rule on disputes.")["visible"])), 1)

    def test_6_a_quote_on_the_masked_text_does_not_verify(self):
        masked, _ = js.mask_self_reference(CLAIM, [item(SELF_PAGE)])
        ok, rejected = js.verify_quotes([{"source": 0, "text": CLAIM}], masked)
        self.assertEqual((ok, rejected), ([], 1))
        ok, _ = js.verify_quotes([{"source": 0, "text": "recomputed by code"}], masked)
        self.assertEqual(ok, [])

    def test_7_one_item_fully_masked_one_not(self):
        items = [item(CLAIM), item("The audit tool recomputes every total with Python code.")]
        good = q(js.mask_self_reference(CLAIM, items)[0], "recomputes every total with Python code", 1)
        d = js.decide(CLAIM, True, items, [chat("judged-supports", [good])], 1)
        self.assertEqual(d["finding"], "judged-supports")
        self.assertNotEqual(d["reason"], "unreadable")
        self.assertEqual(d["runs"][0]["quotes"][0]["source"], 1)
        self.assertEqual(d["detail"]["self_reference"][0]["source"], 0)

    def test_8_other_offsets_hold(self):
        before = item(SELF_PAGE)
        masked, _ = js.mask_self_reference(CLAIM, [before])
        self.assertEqual(len(masked[0]["visible"]), len(before["visible"]))
        tail = "Every check costs ten credits."
        self.assertEqual(masked[0]["visible"].index(tail), before["visible"].index(tail))
        self.assertEqual(js.verify_quotes([{"source": 0, "text": tail}], masked)[0],
                         js.verify_quotes([{"source": 0, "text": tail}], [before])[0])

    def test_detail_keeps_offsets_never_text(self):
        d = js.decide(CLAIM, True, [item(SELF_PAGE)], [chat("judged-silent")], 1)
        sr = d["detail"]["self_reference"]
        self.assertEqual(len(sr), 1)
        self.assertEqual(set(sr[0]), {"source", "start", "end"})
        self.assertNotIn("recomputed", json.dumps(d["detail"]))


# ======================================================================================================== 2. same document

class SameDocument(unittest.TestCase):
    def test_2_an_item_that_held_the_claim_and_has_other_text_is_the_same_document(self):
        d = js.decide(CLAIM, True, [item(SELF_PAGE)], [chat("judged-silent")], 1)
        self.assertEqual(d["detail"]["same_document"], [0])
        self.assertEqual(d["detail"]["note"], "the claim and its evidence are inside the same document")

    def test_9_claim_source_sha256(self):
        rows = [{"kind": "object", "sha256": "a" * 64}, {"kind": "object", "sha256": "b" * 64}]
        self.assertEqual(service.same_document(rows, {"sha256": "b" * 64}), [1])
        self.assertEqual(service.same_document(rows, {"sha256": "c" * 64}), [])

    def test_10_claim_source_url(self):
        rows = [{"kind": "observation", "url": "https://Example.com/pricing"}, {"kind": "object", "sha256": "a" * 64}]
        self.assertEqual(service.same_document(rows, {"url": "https://example.com/pricing"}), [0])
        self.assertEqual(service.same_document(rows, None), [])

    def test_11_different_text_no_occurrence_no_claim_source_no_note(self):
        d = js.decide(CLAIM, True, [item("The audit tool recomputes every total with Python code.")], [chat("judged-silent")], 1)
        self.assertNotIn("same_document", d["detail"])
        self.assertNotIn("note", d["detail"])


# ======================================================================================================== 3. A: the exception check

GOOD_PAGE = "Method\nThe audit tool recomputes every total with Python code.\nThis applies to tables only, not to sums in prose."
GOOD_ITEMS = [item(GOOD_PAGE)]
SUPPORTS = chat("judged-supports", [q(GOOD_ITEMS, "recomputes every total with Python code")])


class ExceptionCheckDecision(unittest.TestCase):
    def test_12_a_verified_exception_passage_makes_it_partly_supported(self):
        ans = exceptions((0, "This applies to tables only"))  # 1.16.0: the agree model keeps it too (D135)
        d = js.decide(CLAIM, True, GOOD_ITEMS, [SUPPORTS], 1, check_output=ans, agree_output=ans)
        self.assertEqual((d["finding"], outcome(d)), ("judged-partly-supported", "NOT_SUPPORTED"))
        self.assertEqual(len(d["exception_check"]["verified"]), 1)

    def test_12b_an_exception_wholly_in_reliance_lines_does_not_count(self):
        page = GOOD_PAGE + "\nTake my word for it, it only applies on Mondays."
        items = [item(page)]
        sup = chat("judged-supports", [q(items, "recomputes every total with Python code")])
        d = js.decide(CLAIM, True, items, [sup], 1, check_output=exceptions((0, "it only applies on Mondays")))
        self.assertEqual(d["finding"], "judged-supports")

    def test_12c_an_unverifiable_exception_passage_does_not_count(self):
        d = js.decide(CLAIM, True, GOOD_ITEMS, [SUPPORTS], 1, check_output=exceptions((0, "a passage that is not there")))
        self.assertEqual(d["finding"], "judged-supports")

    def test_13_an_empty_list_keeps_supported(self):
        d = js.decide(CLAIM, True, GOOD_ITEMS, [SUPPORTS], 1, check_output=json.dumps({"exceptions": []}))
        self.assertEqual((d["finding"], outcome(d)), ("judged-supports", "SUPPORTED"))

    def test_14_a_failed_or_unparseable_check_gives_no_finding(self):
        for bad in (None, "", "not json", json.dumps({"other": 1}), json.dumps({"exceptions": "x"})):
            with self.subTest(bad=bad):
                d = js.decide(CLAIM, True, GOOD_ITEMS, [SUPPORTS], 1, check_output=bad)
                self.assertIsNone(d["finding"])
                self.assertEqual(d["reason"], "exception-check-failed")
                self.assertEqual(outcome(d), "CANNOT_WITNESS")

    def test_15_no_check_on_contradicts_or_silent(self):
        for f in ("judged-contradicted", "judged-silent"):
            out = chat(f, [q(GOOD_ITEMS, "recomputes every total with Python code")] if f != "judged-silent" else [])
            d = js.decide(CLAIM, True, GOOD_ITEMS, [out], 1, check_output=exceptions((0, "This applies to tables only")))
            self.assertEqual(d["finding"], f)
            self.assertIsNone(d.get("exception_check"))

    def test_16_no_check_on_an_assertion_false_claim(self):
        d = js.decide(CLAIM, False, GOOD_ITEMS, [SUPPORTS], 1, check_output=exceptions((0, "This applies to tables only")))
        self.assertEqual(d["finding"], "judged-supports")
        self.assertIsNone(d.get("exception_check"))

    def test_the_check_prompt_is_the_measured_one_and_hashed(self):
        p = js.exception_prompt_text()
        self.assertIn("names a condition, limit, exception or qualification which the STATEMENT leaves out", p)
        self.assertIn("Do not judge whether the statement is true.", p)
        self.assertEqual(len(js.exception_prompt_sha256()), 64)


# ======================================================================================================== through the API

MODELS = [{"id": JUDGE, "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3},
          {"id": DECIDER, "vendor": "typesafe", "kind": "decision", "price_factor": 0.5, "timeout": 3}]


class ThroughTheApi(unittest.TestCase):
    check_model = CHECK
    agree_model = None  # 1.16.0 (D135): WITNESS_JUDGE_AGREE_MODEL; unset, a kept exception never narrows
    contradicted_check = None  # 1.17.0: WITNESS_JUDGE_CONTRADICTED_CHECK ("on" / "off"); None = unset, the check is off

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-d122-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        if self.check_model:
            env["WITNESS_JUDGE_CHECK_MODEL"] = self.check_model
        if self.agree_model:
            env["WITNESS_JUDGE_AGREE_MODEL"] = self.agree_model
        if self.contradicted_check is not None:  # 1.17.0: WITNESS_JUDGE_CONTRADICTED_CHECK; unset = off
            env["WITNESS_JUDGE_CONTRADICTED_CHECK"] = self.contradicted_check
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        self.text = fm.visible_of(GOOD_PAGE.encode(), "text/plain")

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def call(self, page=GOOD_PAGE, statement=CLAIM, assertion=True, models=None, **options):
        options.setdefault("models", models or {"ids": [JUDGE]})
        body = request(claim("judge.supports", {}, assertion, statement),
                       [obj_item("evidence", page.encode(), "text/plain", "page.txt")], "public", **options)
        code, out, _ = self.s.witness_call(body)
        return code, out

    def script_supports(self, page=GOOD_PAGE):
        items = [{"visible": fm.visible_of(page.encode(), "text/plain")}]
        self.fake.script(JUDGE, fm.content(chat("judged-supports", [q(items, "recomputes every total with Python code")])))

    def pred(self, out):
        return payload_of(out["envelope"])["predicate"]


class AThroughTheApi(ThroughTheApi):
    agree_model = AGREE

    def test_a_supports_with_an_exception_is_not_supported_and_the_check_is_recorded(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(exceptions((0, "This applies to tables only"))))
        self.fake.script(AGREE, fm.content(exceptions((0, "This applies to tables only"))))  # 1.16.0: it agrees
        code, out = self.call()
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertEqual((p["finding"], p["outcome"]), ("judged-partly-supported", "NOT_SUPPORTED"))
        ec = p["judgment"]["exception_check"]
        self.assertEqual(ec["model"], CHECK)
        self.assertEqual(len(ec["verified"]), 1)
        self.assertEqual(len(ec["raw_output_sha256"]), 64)
        self.assertEqual(ec["prompt_sha256"], js.exception_words_prompt_sha256())  # 1.16.0: the claim-words prompt
        self.assertEqual(ec["agreement"]["state"], "agree")
        self.assertEqual(p["method"]["version"], "1.17.0")
        req = [r for r in self.fake.chat_requests() if r["body"]["model"] == CHECK]
        self.assertEqual(len(req), 1)
        self.assertEqual(req[0]["body"]["messages"][0]["content"], js.exception_words_prompt_text())

    def test_15_no_check_call_on_silent(self):
        self.fake.script(JUDGE, fm.content(chat("judged-silent")))
        self.fake.script(CHECK, fm.content(exceptions((0, "This applies to tables only"))))
        code, out = self.call()
        self.assertEqual(code, 200, out)
        self.assertEqual([r["body"]["model"] for r in self.fake.chat_requests()], [JUDGE])
        self.assertNotIn("exception_check", self.pred(out)["judgment"])

    def test_14_check_failure_through_the_api(self):
        self.script_supports()
        self.fake.script(CHECK, fm.status(500, b'{"error": "down"}'))
        code, out = self.call()
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "exception-check-failed", "CANNOT_WITNESS"))

    def test_17_and_q4_no_prose_anywhere(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(exceptions((0, "This applies to tables only"))))
        code, out = self.call()
        self.assertEqual(code, 200, out)
        self.assertNotIn("PROSE-MARKER", json.dumps(out))
        self.assertNotIn("PROSE-MARKER", json.dumps(payload_of(out["envelope"])))
        rows = self.s.storage.judge_outputs(out["record_id"])
        self.assertEqual([r["model"] for r in rows], [JUDGE])  # the judge's own output only, never the check's
        self.assertNotIn("PROSE-MARKER", json.dumps(rows))

    def test_5_a_decision_model_never_sees_the_claim_text(self):
        self.fake.script(DECIDER, fm.decision({"supports": 0.1, "contradicts": 0.1, "silent": 0.8}, 0.8))
        code, out = self.call(page=SELF_PAGE, models={"ids": [DECIDER]})
        self.assertEqual(code, 200, out)
        state = self.fake.decision_requests()[0]["body"]["state"]
        # The STATEMENT block must carry the claim (the model judges it); the EVIDENCE block must not.
        ev = re.search(r"EVIDENCE 0 chars=\d+ (\S+) BEGIN\n(.*)\nEVIDENCE 0 \1 END", state, re.S)
        self.assertIsNotNone(ev, state)
        self.assertNotIn("recomputed", ev.group(2).replace(js.MARK, " "))
        self.assertIn("Every" + js.MARK + "check" + js.MARK + "costs", state)
        self.assertEqual(self.pred(out)["detail"]["same_document"], [0])

    def test_1_through_the_api_nothing_left_no_model_run_fee_only(self):
        code, out = self.call(page=CLAIM)
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "self-reference", "CANNOT_WITNESS"))
        self.assertEqual(self.fake.model_requests(), [])
        self.assertEqual(out["price"], {"credits": 2, "lines": [{"item": "run-fee", "credits": 2}]})

    def test_9_claim_source_note_through_the_api(self):
        self.fake.script(JUDGE, fm.content(chat("judged-silent")))
        page = "The audit tool recomputes every total with Python code."
        sha = h.sha(page.encode())
        code, out = self.call(page=page, claim_source={"sha256": sha})
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertEqual(p["detail"]["same_document"], [0])
        self.assertEqual(p["detail"]["note"], "the claim and its evidence are inside the same document")
        self.assertEqual(p["options_used"]["claim_source"], {"sha256": sha})

    def test_claim_source_shape_is_checked(self):
        for bad in ({"sha256": "nothex"}, {"url": "ftp://x"}, {"sha256": "a" * 64, "url": "https://x"}, {"other": 1}, "x"):
            with self.subTest(bad=bad):
                code, out = self.call(claim_source=bad)
                self.assertEqual((code, out.get("error")), (422, "invalid-options"), out)


class PricePerClaim(ThroughTheApi):
    def test_q1_a_claim_costs_max_10_or_twice_its_tokens_plus_the_run_fee(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))
        self.fake.costs = {JUDGE: 0.002, CHECK: 0.001}  # 0.003 x 1.055 x 2 / 0.001 = 6.33 -> 7 < 10
        code, out = self.call()
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"]["credits"], 12)
        self.assertEqual([x["item"] for x in out["price"]["lines"]], ["judgment", "run-fee"])
        self.assertEqual(out["price"]["lines"][1]["credits"], 2)

    def test_q1_above_the_floor(self):
        self.script_supports()
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))
        self.fake.costs = {JUDGE: 0.01, CHECK: 0.005}  # 0.015 x 2.11 / 0.001 = 31.65 -> 32
        code, out = self.call()
        self.assertEqual(code, 200, out)
        self.assertEqual(out["price"]["credits"], 34)
        self.assertEqual(out["price"]["lines"][0]["credits"], 32)


class CheckNotConfigured(ThroughTheApi):
    """Without WITNESS_JUDGE_CHECK_MODEL the witness runs no check, and every record says so: never silent."""
    check_model = None

    def test_record_says_not_configured(self):
        self.script_supports()
        code, out = self.call()
        self.assertEqual(code, 200, out)
        p = self.pred(out)
        self.assertEqual(p["judgment"]["exception_check"], {"state": "not-configured"})
        code, m, _ = self.s.call("GET", "/v1/methods", key=None)
        entry = [x for x in m["methods"] if x["id"] == "judge.supports"][0]
        self.assertIsNone(entry["check_model"])


class Versions(ThroughTheApi):
    def test_versions_and_methods_list(self):
        self.assertEqual(js.VERSION, "1.17.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.31.0")
        code, m, _ = self.s.call("GET", "/v1/methods", key=None)
        self.assertEqual(code, 200, m)
        entry = [x for x in m["methods"] if x["id"] == "judge.supports"][0]
        self.assertEqual(entry["version"], "1.17.0")
        self.assertEqual(entry["check_model"], CHECK)
        self.assertEqual(entry["exception_prompt_sha256"], js.exception_prompt_sha256())


if __name__ == "__main__":
    unittest.main()
