"""fix (a): a public negative needs a verified contradicting passage (judge.supports 1.15.0, library 1.29.0). Design decided by
trilix-onedroid-business (msg b35e0194, option B); brief BRIEF-builder.md of 9 Dec 2026.
judge.supports 1.17.0: the check is off by default (WITNESS_JUDGE_CONTRADICTED_CHECK); every test here turns it on
(Judge(contradicted_check_on=True), js.decide(..., contradicted_check_on=True), the setting "on") and pins 1.16.0's
behaviour; the default is pinned in test_contradicted_check_off.

Why: on a plain call (no options.cascade) a judged-contradicted could be concluded from decision-model votes alone. A decision
model writes no text and gives no quotes, so nothing in the record showed the passage that carries the negative.

Rule pinned here:
1. Applies when: a plain call, the concluded finding is judged-contradicted, and NO run that voted for it carries a verified
   quote (no chat run backing the contradicted with >= 1 verified quote). A contradicted backed by a chat run with verified
   quotes asks no check (the call count is pinned). Supports and the cascade are untouched.
2. The check: ONE chat call to the configured check model (Judge.check_model, the exception check's), system = the stage prompt
   (js.stage_prompt_text(), STAGE_PROMPT_FILE), user = the same masked, datamarked input, answer parsed by js.stage_judge as the
   cascade's Stage 2 parses it.
3. It stands only when the check's verdict is "contradicts" with >= 1 verified quote and 0 rejected: the finding stays
   judged-contradicted.
4. supports, partly, silent, no verdict, contradicts without a verified quote or with any rejected quote: finding null, reason
   judges-disagree (the cascade's own reason; NOT judged-silent).
5. No answer: finding null, one named reason per state, recorded under judgment.contradicted_check:
   failed (no answer, no JSON object, model unavailable) -> contradicted-check-failed;
   skipped (the check model's maker is the writer's, the exception check's writer-skip rule) -> contradicted-check-skipped,
   no call, nothing charged; not run before the deadline -> judge-deadline (state not-run-deadline); no check model configured
   -> contradicted-check-not-configured (state not-configured).
6. Record: judgment.contradicted_check {model, state, verdict, verified (offsets {source, start, end} only), rejected,
   prompt_sha256 (js.stage_prompt_sha256()), raw_output_sha256}; the raw text is hashed and never kept (not in `raw`).
7. Replay: js.decide(..., contra_output=<raw text | None | js.NO_CHECK | js.CHECK_SKIPPED | js.CHECK_DEADLINE>); left out, no
   check model is configured (as check_output).
8. Price: charged as the exception check is (its spec appended to model_runs, summed into the judgment line); own key 0.
9. Versions: judge.supports 1.15.0, library 1.29.0; the six prompts are 1.14.0's byte for byte, renamed.

Choices made here where the brief is silent (the RED's own):
- the check's max_tokens is the cascade Stage 2's, max(the configured max_tokens, js.CASCADE_MAX_TOKENS);
- a check that answered with a JSON object but no valid verdict is state "ok", verdict null -> judges-disagree (the brief's
  "no verdict"); "failed" is no answer at all or no JSON object in it;
- a not-asked state is recorded in the exception check's shape: {"state": "skipped" | "not-run-deadline", "model": <id>} live,
  {"state": ...} on replay, {"state": "not-configured"} without a check model;
- the rule does not look at the assertion: an assertion-false claim's contradicted is checked the same way.

Every test asks for something only 1.15.0 has, so each fails at RED for that reason (an assertion, or self.fail when decide()
does not take contra_output). The fake models cannot reason: every answer is scripted. No network but 127.0.0.1."""
import hashlib
import json
import pathlib
import unittest
from unittest import mock

from claim_witness import judge, methods, schemas
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import test_d122_judge_a as pr1  # module import only: its TestCases are not collected here
from tests_claim.helpers import payload_of

WT = pathlib.Path(__file__).resolve().parent.parent
PROMPTS = WT / "claim_witness" / "methods" / "prompts"
VECTORS = WT / "claim_witness" / "vectors" / "vectors.json"

STATEMENT = "The Model X widget has a two-year warranty."
PAGE = "Acme Widgets\nThe Model X widget ships with a one-year warranty only.\nPrices start at 40 EUR."
NEG = "ships with a one-year warranty only"
OTHER = "Prices start at 40 EUR."
ITEMS = [js.item_from_object(PAGE.encode("utf-8"), "text/plain")]
VIS = ITEMS[0]["visible"]
CHECK, DECIDER, JUDGE = pr1.CHECK, pr1.DECIDER, pr1.JUDGE
OWN = "own-test-key-contradicted-check-0123456789"
NEW_REASONS = ("contradicted-check-failed", "contradicted-check-skipped", "contradicted-check-not-configured")

# prose the fake reader writes and the witness must never keep
P_HOLDS, P_LIMITS, P_MISSING, P_NOTE = "PROSE-HOLDS-c0a1", "PROSE-LIMITS-c0a1", "PROSE-MISSING-c0a1", "PROSE-NOTE-c0a1"
PROSE = (P_HOLDS, P_LIMITS, P_MISSING, P_NOTE)

# sha256 of the 1.14.0 prompt files at 808620a: 1.15.0 renames them byte for byte
SHA_1_14_0 = {"": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
              "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
              "-exceptions": "565458d4e2a03fe359005cb2d4206f6a0f7cf56fb214984481b69aa07ed776af",
              "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
              "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
              "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae"}


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def off(phrase, source=0, visible=VIS):
    i = visible.find(phrase)
    assert i >= 0, phrase
    return {"source": source, "start": i, "end": i + len(phrase)}


def dec(choice, conf=0.9):
    """A Decisions API `answers` object choosing `choice`."""
    probs = {k: (0.9 if k == choice else 0.05) for k in ("supports", "contradicts", "silent")}
    return {"verdict": {"type": "choice", "choice": choice, "probabilities": probs, "confidence": conf}}


def fake_dec(choice, conf=0.9):
    probs = {k: (0.9 if k == choice else 0.05) for k in ("supports", "contradicts", "silent")}
    return fm.decision(probs, conf)


def reader(verdict, quotes=(), exceptions=(), raw_quotes=()):
    """A stage-prompt answer with prose in every free-text field."""
    qs = [{"source": 0, "text": t} for t in quotes] + list(raw_quotes)
    return json.dumps({"verdict": verdict, "holds_for": P_HOLDS, "quotes": qs,
                       "exceptions": [{"source": 0, "text": t, "what_it_limits": P_LIMITS} for t in exceptions],
                       "missing": [P_MISSING], "note": P_NOTE})


def chat(finding, quotes=()):
    return json.dumps({"finding": finding, "quotes": list(quotes)})


def q(phrase):
    return dict(off(phrase), text=phrase)


_ABSENT = object()


def replay(test, outputs, contra=_ABSENT, assertion=True, require=1, **kw):
    """js.decide over fixed outputs; at RED decide() has no contra_output, which fails the test for that reason."""
    if contra is not _ABSENT:
        kw["contra_output"] = contra
    kw.setdefault("contradicted_check_on", True)  # 1.17.0: the check is off by default; these tests pin it turned on
    try:
        return js.decide(STATEMENT, assertion, ITEMS, outputs, require, **kw)
    except TypeError as e:
        test.fail(f"judge_supports.decide does not take contra_output (judge.supports 1.15.0): {e}")


def outcome(d, assertion=True):
    return pr1.outcome(d, assertion)


# ================================================================================================== versions, reasons, prompts

class Versions(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")
        self.assertEqual(methods.get("judge.supports").version, "1.18.0")

    def test_the_prompts_are_1_14_0_byte_for_byte_renamed(self):
        self.assertEqual(sorted(p.name for p in PROMPTS.iterdir()), sorted([f"judge.supports-1.18.0{s}.txt" for s in SHA_1_14_0] + ["judge.supports-1.18.0-exception-words.txt"] + ["judge.supports-1.18.0-contradicted-retry.txt"]))  # 1.16.0 adds one (D135), 1.18.0 one
        for suffix, want in SHA_1_14_0.items():
            p = PROMPTS / f"judge.supports-1.18.0{suffix}.txt"
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, p.name)
        self.assertEqual(js.STAGE_PROMPT_FILE.name, "judge.supports-1.18.0-stage.txt")

    def test_the_new_null_reasons_are_known(self):
        for r in NEW_REASONS + ("judge-deadline", "judges-disagree"):
            self.assertIn(r, schemas.NULL_REASONS)

    def test_the_docstring_names_each_state_and_reason_as_item_24(self):
        doc = js.__doc__
        self.assertIn("\n 24. ", doc)
        item = doc[doc.index("\n 24. "):]
        for word in NEW_REASONS + ("judge-deadline", "judges-disagree", "not-run-deadline", "contra_output"):
            self.assertIn(word, item, word)

    def test_the_limits_stay_true_for_both_kinds(self):
        lim = methods.get("judge.supports").limits
        self.assertIn(f"{round(js.DECISION_THRESHOLD * 100)}% confidence", lim)  # a supports still counts only at 80%
        # 1.17.0: the check is off by default, so the limits no longer say a contradiction needs a quoting reader
        self.assertNotIn("contradict", lim)
        self.assertLessEqual(len(lim), 400)


# ================================================================================================== the rule, replayed

class Replay(unittest.TestCase):
    def test_a_the_reader_contradicts_with_a_verified_quote_the_finding_stands(self):
        text = reader("contradicts", [NEG])
        d = replay(self, [dec("contradicts")], text)
        self.assertEqual((d["finding"], d["reason"], outcome(d)), ("judged-contradicted", "judged-contradicted", "NOT_SUPPORTED"))
        self.assertEqual(d["contradicted_check"], {"state": "ok", "verdict": "contradicts", "verified": [off(NEG)], "rejected": 0,
                                                   "prompt_sha256": js.stage_prompt_sha256(), "raw_output_sha256": sha(text)})

    def test_b_contradicts_without_a_verified_quote_is_judges_disagree(self):
        for text in (reader("contradicts", ["a three-year warranty"]), reader("contradicts")):
            with self.subTest(text=text):
                d = replay(self, [dec("contradicts")], text)
                self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))
                self.assertEqual(outcome(d), "CANNOT_WITNESS")
                self.assertEqual((d["contradicted_check"]["state"], d["contradicted_check"]["verified"]), ("ok", []))

    def test_c_contradicts_with_a_verified_and_a_rejected_quote_is_judges_disagree(self):
        d = replay(self, [dec("contradicts")], reader("contradicts", [NEG, "a three-year warranty"]))
        self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))
        cc = d["contradicted_check"]
        self.assertEqual((cc["verified"], cc["rejected"]), ([off(NEG)], 1))

    def test_d_the_reader_says_supports(self):
        d = replay(self, [dec("contradicts")], reader("supports", [NEG]))
        self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))
        self.assertEqual(d["contradicted_check"]["verdict"], "supports")

    def test_e_the_reader_says_silent_partly_or_gives_no_verdict(self):
        for text in (reader("silent", [OTHER]), reader("partly", [NEG]),  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
                     json.dumps({"quotes": [{"source": 0, "text": NEG}]}),
                     reader("contradicted", [NEG])):  # a word outside the vocabulary is no verdict
            with self.subTest(text=text):
                d = replay(self, [dec("contradicts")], text)
                self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))
                self.assertNotEqual(d["finding"], "judged-silent")

    def test_f_failed_no_answer_or_no_json_object(self):
        for text in (None, "", "   ", "no json here", "[1, 2]"):
            with self.subTest(text=text):
                d = replay(self, [dec("contradicts")], text)
                self.assertEqual((d["finding"], d["reason"]), (None, "contradicted-check-failed"))
                self.assertEqual(d["contradicted_check"]["state"], "failed")
                self.assertEqual(d["contradicted_check"]["verified"], [])

    def test_f_skipped(self):
        d = replay(self, [dec("contradicts")], js.CHECK_SKIPPED)
        self.assertEqual((d["finding"], d["reason"]), (None, "contradicted-check-skipped"))
        self.assertEqual(d["contradicted_check"], {"state": "skipped"})

    def test_f_not_run_before_the_deadline(self):
        d = replay(self, [dec("contradicts")], js.CHECK_DEADLINE)
        self.assertEqual((d["finding"], d["reason"]), (None, "judge-deadline"))
        self.assertEqual(d["contradicted_check"], {"state": "not-run-deadline"})

    def test_f_not_configured_is_the_default(self):  # 1.17.0: with the check turned on (replay's default here)
        for contra in (_ABSENT, js.NO_CHECK):
            d = replay(self, [dec("contradicts")], contra)
            self.assertEqual((d["finding"], d["reason"]), (None, "contradicted-check-not-configured"))
            self.assertEqual(d["contradicted_check"], {"state": "not-configured"})

    def test_two_decision_votes_still_need_the_passage(self):
        d = replay(self, [dec("contradicts"), dec("contradicts")], reader("silent", [OTHER]), require=2)  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
        self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))

    def test_an_assertion_false_claim_is_checked_the_same_way(self):
        d = replay(self, [dec("contradicts")], reader("contradicts", [NEG]), assertion=False)
        self.assertEqual((d["finding"], outcome(d, False)), ("judged-contradicted", "SUPPORTED"))
        d = replay(self, [dec("contradicts")], reader("silent", [OTHER]), assertion=False)  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
        self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))

    def test_h_a_chat_run_with_a_verified_quote_needs_no_check(self):
        d = replay(self, [chat("judged-contradicted", [q(NEG)])], reader("supports"))
        self.assertEqual(d["finding"], "judged-contradicted")
        self.assertNotIn("contradicted_check", d)
        # a mixed panel: one decision vote and one chat run with the passage
        d = replay(self, [dec("contradicts"), chat("judged-contradicted", [q(NEG)])], reader("supports"), require=2)
        self.assertEqual(d["finding"], "judged-contradicted")
        self.assertNotIn("contradicted_check", d)

    def test_i_supports_and_silent_are_untouched(self):
        d = replay(self, [dec("supports")], reader("contradicts", [NEG]), check_output=json.dumps({"exceptions": []}))
        self.assertEqual(d["finding"], "judged-supports")
        self.assertEqual(d["exception_check"]["state"], "ok")
        self.assertNotIn("contradicted_check", d)
        d = replay(self, [dec("silent")], reader("contradicts", [NEG]))
        self.assertEqual(d["finding"], "judged-silent")
        self.assertNotIn("contradicted_check", d)

    def test_i_an_existing_supports_vector_replays_identically(self):
        doc = json.loads(VECTORS.read_text(encoding="utf-8"))
        cases = [c for c in doc["judge"]["decide"]
                 if (c.get("exception_check") or {}).get("state") == "ok" and c["finding"] == "judged-supports"]
        self.assertTrue(cases)
        c = cases[0]
        try:
            d = js.decide(c["statement"], c["assertion"], c["items"], c["outputs"], c["require"],
                          check_output=c["check_output"], contra_output=reader("contradicts", [NEG]),
                          contradicted_check_on=True)
        except TypeError as e:
            self.fail(f"judge_supports.decide does not take contra_output (judge.supports 1.15.0): {e}")
        for k in ("finding", "reason", "detail", "runs", "injection_flags", "input_sha256", "exception_check"):
            self.assertEqual(d[k], c[k], k)
        self.assertNotIn("contradicted_check", d)

    def test_the_cascade_is_untouched(self):
        co = {"stage1": [dec("contradicts")] * 3, "check": json.dumps({"shows": []})}
        try:
            d = js.decide(STATEMENT, True, ITEMS, [], 1, cascade_outputs=co, contra_output=js.CHECK_SKIPPED,
                          contradicted_check_on=True)
        except TypeError as e:
            self.fail(f"judge_supports.decide does not take contra_output (judge.supports 1.15.0): {e}")
        self.assertEqual((d["finding"], d["cascade"]["closed_at"]), ("judged-contradicted", "stage1"))
        self.assertNotIn("contradicted_check", d)


# ================================================================================================== the live path

class _Live:
    max_tokens = 512

    def setUp(self):
        self.fake = fm.FakeModels()
        self.addCleanup(self.fake.close)
        self.fake.accepted_keys.add(OWN)
        self.backend = judge.Backend(self.fake.base_url, self.fake.api_key, max_tokens=self.max_tokens)
        self.chat_spec = judge.ModelSpec(JUDGE, "acme", 1, 3)
        self.dec_spec = judge.ModelSpec(DECIDER, "typesafe", 0.5, 3, kind="decision")
        self.check_spec = judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": CHECK})
        self.fake.script(DECIDER, fake_dec("contradicts"))

    def judge(self, check=True, deadline_s=judge.DEADLINE_DEFAULT_S):
        return judge.Judge(self.backend, [self.chat_spec, self.dec_spec], check_model=self.check_spec if check else None,
                           deadline_s=deadline_s, contradicted_check_on=True)  # 1.17.0: off by default, pinned on here

    def jrun(self, j=None, selection=None, require=None, **kw):
        sel = selection or [self.dec_spec]
        return (j or self.judge()).run(STATEMENT, True, [(PAGE.encode("utf-8"), "text/plain")], len(sel),
                                       require or len(sel), selection=sel, **kw)

    def check_requests(self):
        return [r for r in self.fake.chat_requests() if r["body"]["model"] == CHECK]

    def cc(self, r):
        j = r["judgment"]
        self.assertIn("contradicted_check", j)
        return j["contradicted_check"]


class Live(_Live, unittest.TestCase):
    def test_a_live_one_reader_call_and_the_record(self):
        text = reader("contradicts", [NEG])
        self.fake.script(CHECK, fm.content(text))
        r = self.jrun()
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        cc = self.cc(r)
        self.assertEqual((cc["model"], cc["state"], cc["verdict"], cc["verified"], cc["rejected"]),
                         (CHECK, "ok", "contradicts", [off(NEG)], 0))
        self.assertEqual((cc["prompt_sha256"], cc["raw_output_sha256"]), (js.stage_prompt_sha256(), sha(text)))
        for v in cc["verified"]:
            self.assertEqual(set(v), {"source", "start", "end"})
        reqs = self.check_requests()
        self.assertEqual(len(reqs), 1)
        body = reqs[0]["body"]
        self.assertEqual(body["messages"][0]["content"], js.stage_prompt_text())
        self.assertEqual(body["messages"][1]["content"], self.fake.decision_requests()[0]["body"]["state"])
        self.assertEqual(body["max_tokens"], max(self.max_tokens, js.CASCADE_MAX_TOKENS))
        self.assertEqual(len(self.fake.model_requests()), 2)  # the decision run and the one reader call
        dumped = json.dumps(r["judgment"])
        for p in PROSE:
            self.assertNotIn(p, dumped)
        self.assertEqual([spec.id for spec, *_ in r["raw"]], [DECIDER])  # the reader's text is hashed, never kept

    def test_b_live_no_verified_quote(self):
        self.fake.script(CHECK, fm.content(reader("contradicts", ["a three-year warranty"])))
        r = self.jrun()
        self.assertEqual((r["finding"], r["reason"]), (None, "judges-disagree"))
        cc = self.cc(r)
        self.assertEqual((cc["state"], cc["verified"], cc["rejected"]), ("ok", [], 1))

    def test_d_live_the_reader_says_supports(self):
        self.fake.script(CHECK, fm.content(reader("supports", [NEG])))
        r = self.jrun()
        self.assertEqual((r["finding"], r["reason"]), (None, "judges-disagree"))

    def test_f_live_failed(self):
        for beh in (fm.status(500, b'{"error": "down"}'), fm.content("no json here")):
            with self.subTest(beh=beh):
                self.fake.script(CHECK, beh)
                r = self.jrun()
                self.assertEqual((r["finding"], r["reason"]), (None, "contradicted-check-failed"))
                cc = self.cc(r)
                self.assertEqual((cc["state"], cc["model"]), ("failed", CHECK))

    def test_f_live_not_configured(self):
        r = self.jrun(self.judge(check=False))
        self.assertEqual((r["finding"], r["reason"]), (None, "contradicted-check-not-configured"))
        self.assertEqual(self.cc(r), {"state": "not-configured"})
        self.assertEqual(self.fake.chat_requests(), [])

    def test_f_and_g_live_skipped_writer(self):
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))  # would keep the negative if it were asked
        r = self.jrun(skip_check=True)
        self.assertEqual((r["finding"], r["reason"]), (None, "contradicted-check-skipped"))
        self.assertEqual(self.cc(r), {"state": "skipped", "model": CHECK})
        self.assertEqual(len(self.fake.model_requests()), 1)  # the decision run only: no check call
        self.assertEqual(self.check_requests(), [])
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER])  # nothing charged for it

    def test_f_live_not_run_before_the_deadline(self):
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))
        with mock.patch.object(judge, "DEADLINE_MIN_START_S", 100):  # 5 s deadline < 100 s start floor: the check never starts
            r = self.jrun(self.judge(deadline_s=5))
        self.assertEqual((r["finding"], r["reason"]), (None, "judge-deadline"))
        self.assertEqual(self.cc(r), {"state": "not-run-deadline", "model": CHECK})
        self.assertEqual(self.check_requests(), [])
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER])

    def test_h_live_a_chat_run_with_the_passage_asks_no_check(self):
        self.fake.script(JUDGE, fm.answer("judged-contradicted", [fm.quote(0, VIS, NEG)]))
        self.fake.script(CHECK, fm.content(reader("supports")))
        r = self.jrun(selection=[self.chat_spec])
        self.assertEqual(r["finding"], "judged-contradicted")
        self.assertEqual([x["body"]["model"] for x in self.fake.model_requests()], [JUDGE])  # pinned: the panel only
        self.assertNotIn("contradicted_check", r["judgment"])
        self.assertEqual(r["judgment"]["rubric_version"], "1.18.0")
        r = self.jrun(selection=[self.chat_spec, self.dec_spec])  # both vote contradicted, the chat run quotes
        self.assertEqual(r["finding"], "judged-contradicted")
        self.assertEqual(len(self.fake.model_requests()), 1 + 2)
        self.assertEqual(self.check_requests(), [])
        self.assertNotIn("contradicted_check", r["judgment"])

    def test_i_live_supports_keeps_the_exception_check_only(self):
        self.fake.script(DECIDER, fake_dec("supports"))
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))
        r = self.jrun()
        self.assertEqual(r["finding"], "judged-supports")
        reqs = self.check_requests()
        self.assertEqual(len(reqs), 1)
        # 1.16.0 (D135): the plain check asks the claim-words prompt
        self.assertEqual(reqs[0]["body"]["messages"][0]["content"], js.exception_words_prompt_text())
        self.assertEqual(r["judgment"]["exception_check"]["state"], "ok")
        self.assertNotIn("contradicted_check", r["judgment"])
        self.assertEqual(r["judgment"]["rubric_version"], "1.18.0")


class LiveEqualsReplay(_Live, unittest.TestCase):
    """j: the live path (Judge.run, fake backend) and the replay (js.decide) give the same finding, reason and record."""

    def same(self, text, behaviour):
        self.fake.script(CHECK, behaviour)
        r = self.jrun()
        d = replay(self, [dec("contradicts")], text)
        self.assertEqual((r["finding"], r["reason"]), (d["finding"], d["reason"]))
        live = {k: v for k, v in self.cc(r).items() if k not in ("model", "version")}
        self.assertEqual(live, d["contradicted_check"])
        return d

    def test_j_a(self):
        t = reader("contradicts", [NEG])
        self.assertEqual(self.same(t, fm.content(t))["finding"], "judged-contradicted")

    def test_j_b(self):
        t = reader("contradicts")
        self.assertEqual(self.same(t, fm.content(t))["reason"], "judges-disagree")

    def test_j_f_failed(self):
        self.assertEqual(self.same(None, fm.status(502))["reason"], "contradicted-check-failed")


class Price(_Live, unittest.TestCase):
    """k: the check is charged as the exception check is: its spec in model_runs, its usage.cost in the judgment line."""

    def test_k_the_check_is_in_model_runs_and_in_the_judgment_line(self):
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        r = self.jrun()
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER, CHECK])
        self.assertEqual(r["model_runs"][-1].cost_usd, 0.005)
        # 0.006 x 1.055 x 2 / 0.001 = 12.66 -> 13 (without the check: 0.001 -> 2.11, the floor 10)
        self.assertEqual(judge.claim_lines(r["model_runs"], judge.price_list()),
                         [{"item": "judgment", "credits": 13, "cost_usd": 0.006}, {"item": "run-fee", "credits": 2}])

    def test_k_own_key_costs_nothing(self):
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        r = self.jrun(api_key=OWN)
        self.assertEqual(r["finding"], "judged-contradicted")
        self.assertEqual([x["authorization"] for x in self.check_requests()], [f"Bearer {OWN}"])
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER, CHECK])
        self.assertEqual(judge.claim_lines(r["model_runs"], judge.price_list(), own_key=True),
                         [{"item": "judgment", "credits": 0, "paid_by": "own-key"}])


# ================================================================================================== through the API

class Api(pr1.ThroughTheApi):
    contradicted_check = "on"  # 1.17.0: WITNESS_JUDGE_CONTRADICTED_CHECK, off by default

    def call_neg(self, **options):
        return self.call(page=PAGE, statement=STATEMENT, models={"ids": [DECIDER]}, **options)

    def test_a_api_the_record_and_the_price(self):
        self.fake.script(DECIDER, fake_dec("contradicts"))
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        code, out = self.call_neg()
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("judged-contradicted", "NOT_SUPPORTED"))
        self.assertIn("contradicted_check", p["judgment"])
        cc = p["judgment"]["contradicted_check"]
        self.assertEqual((cc["model"], cc["verified"]), (CHECK, [off(NEG)]))
        self.assertEqual(p["method"]["version"], "1.18.0")
        self.assertEqual(out["price"]["credits"], 13 + 2)
        self.assertEqual([(x["item"], x["credits"]) for x in out["price"]["lines"]], [("judgment", 13), ("run-fee", 2)])
        for prose in PROSE:
            self.assertNotIn(prose, json.dumps(out))
        rows = self.s.storage.judge_outputs(out["record_id"])
        self.assertNotIn(CHECK, [r["model"] for r in rows])

    def test_g_api_a_writer_of_the_check_models_maker_skips_it(self):
        self.assertTrue(CHECK.startswith("google/"))  # guard on the fixture
        self.fake.script(DECIDER, fake_dec("contradicts"))
        self.fake.script(CHECK, fm.content(reader("contradicts", [NEG])))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        code, out = self.call_neg(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        self.assertEqual(self.fake.chat_requests(), [])
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "contradicted-check-skipped", "CANNOT_WITNESS"))
        self.assertEqual(p["judgment"]["contradicted_check"], {"state": "skipped", "model": CHECK})
        self.assertEqual([(x["item"], x["credits"]) for x in out["price"]["lines"]], [("judgment", 10), ("run-fee", 2)])


class ApiNotConfigured(pr1.ThroughTheApi):
    check_model = None
    contradicted_check = "on"  # 1.17.0: WITNESS_JUDGE_CONTRADICTED_CHECK, off by default

    def test_f_api_not_configured(self):
        self.fake.script(DECIDER, fake_dec("contradicts"))
        code, out = self.call(page=PAGE, statement=STATEMENT, models={"ids": [DECIDER]})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["reason"]), (None, "contradicted-check-not-configured"))
        self.assertEqual(p["judgment"]["contradicted_check"], {"state": "not-configured"})


if __name__ == "__main__":
    unittest.main()
