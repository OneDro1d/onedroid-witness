"""#66's contradicted check out of service: a setting that turns it on, OFF by default (judge.supports 1.17.0, library 1.31.0).

The owner took PR #66's behaviour (judge.supports 1.15.0, "a public negative needs a verified contradicting passage") out of
service. Later work stays exactly as it is: #67, and #68 (judge.supports 1.16.0: the D135 exception check with claim words,
the agree model and the claim-words floor).

Rule pinned here:
1. The setting: WITNESS_JUDGE_CONTRADICTED_CHECK (judge.contradicted_check_from_env: on/1/true/yes -> True; unset, empty,
   off/0/false/no -> False; anything else stops the process), read by judge.from_env into Judge(contradicted_check_on=...).
   The code default is False everywhere: Judge(...) and js.decide(...) without it are OFF.
2. OFF: a judged-contradicted that no run backs with a verified quote (decision votes only) is NOT sent to a second model:
   exactly one model call (the panel's), no `contradicted_check` in the judgment, nothing more in model_runs or the price,
   and the first model's finding and reason stand (judged-contradicted, NOT_SUPPORTED), as before #66 (judge.supports
   1.14.0). js.decide replays the same (contra_output is not read).
3. ON (Judge(contradicted_check_on=True), js.decide(..., contradicted_check_on=True), the env setting "on"): 1.16.0's
   behaviour exactly: one stage-prompt call to the check model, judgment.contradicted_check, apply_contradicted_check.
4. Unchanged with the default: the exception check on a SUPPORTED finding (the check model asked the claim-words prompt, the
   agree model asked when the check keeps a passage, judged-partly-supported when both agree), and supports/silent.
5. The published limits no longer say a contradiction needs a quoting reader (with the default that is not true).
6. Versions: judge.supports 1.17.0, library 1.31.0.

Every test asks for something only 1.17.0 has, so each fails at RED (63b8db7) for that reason. The fake models cannot reason:
every answer is scripted. No network but 127.0.0.1."""
import json
import unittest

from claim_witness import judge, methods
from claim_witness.methods import judge_supports as js
from claim_witness.vectors import JUDGE_EXC_PAGE, JUDGE_STATEMENT, _EXC_PASSAGE
from tests_claim import fake_models as fm
from tests_claim import test_contradicted_check as cc1  # module import only: its TestCases are not collected here
from tests_claim import test_d122_judge_a as pr1  # module import only
from tests_claim.helpers import payload_of

STATEMENT, PAGE, NEG = cc1.STATEMENT, cc1.PAGE, cc1.NEG
CHECK, AGREE, DECIDER, JUDGE = pr1.CHECK, pr1.AGREE, pr1.DECIDER, pr1.JUDGE
SETTING = "WITNESS_JUDGE_CONTRADICTED_CHECK"


def words_ans(*entries):
    return json.dumps({"exceptions": [{"source": 0, "text": t, "claim_words": w} for t, w in entries]})


class Versions(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")
        self.assertEqual(methods.get("judge.supports").version, "1.18.0")

    def test_the_limits_no_longer_promise_a_quoting_reader(self):
        lim = methods.get("judge.supports").limits
        self.assertNotIn("a contradiction stands only when a reader model quotes the passage", lim)
        self.assertIn(f"{round(js.DECISION_THRESHOLD * 100)}% confidence", lim)  # a decision model's choice: still 80%


class Setting(unittest.TestCase):
    def read(self, env):
        f = getattr(judge, "contradicted_check_from_env", None)
        if f is None:
            self.fail("judge.contradicted_check_from_env does not exist (judge.supports 1.17.0)")
        return f(env)

    def test_unset_or_empty_is_off(self):
        for env in ({}, {SETTING: ""}, {SETTING: "  "}):
            with self.subTest(env=env):
                self.assertIs(self.read(env), False)

    def test_off_words(self):
        for v in ("off", "OFF", "0", "false", "no"):
            with self.subTest(v=v):
                self.assertIs(self.read({SETTING: v}), False)

    def test_on_words(self):
        for v in ("on", "On", "1", "true", "yes"):
            with self.subTest(v=v):
                self.assertIs(self.read({SETTING: v}), True)

    def test_anything_else_stops_the_process(self):
        for v in ("maybe", "2", "enabled"):
            with self.subTest(v=v):
                with self.assertRaises(SystemExit) as cm:
                    self.read({SETTING: v})
                self.assertIn(SETTING, str(cm.exception))

    def test_the_judge_default_is_off(self):
        j = judge.Judge(None, [])
        self.assertIs(getattr(j, "contradicted_check_on", None), False)

    def test_the_start_up_line_says_which(self):
        f = getattr(judge, "contradicted_check_line", None)
        if f is None:
            self.fail("judge.contradicted_check_line does not exist (judge.supports 1.17.0)")
        self.assertIn("off", f(False))
        self.assertIn("on", f(True))


class ReplayOff(unittest.TestCase):
    def test_default_off_the_finding_stands_and_no_contradicted_check(self):
        for kw in ({}, {"contra_output": cc1.reader("silent")}, {"contra_output": js.NO_CHECK}):
            with self.subTest(kw=kw):
                d = js.decide(STATEMENT, True, cc1.ITEMS, [cc1.dec("contradicts")], 1, **kw)
                self.assertEqual((d["finding"], d["reason"], cc1.outcome(d)),
                                 ("judged-contradicted", "judged-contradicted", "NOT_SUPPORTED"))
                self.assertNotIn("contradicted_check", d)

    def test_on_reproduces_the_check(self):
        try:
            d = js.decide(STATEMENT, True, cc1.ITEMS, [cc1.dec("contradicts")], 1,  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
                          contra_output=cc1.reader("silent", [cc1.OTHER]), contradicted_check_on=True)
        except TypeError as e:
            self.fail(f"judge_supports.decide does not take contradicted_check_on (judge.supports 1.17.0): {e}")
        self.assertEqual((d["finding"], d["reason"]), (None, "judges-disagree"))
        self.assertEqual(d["contradicted_check"]["verdict"], "silent")
        d = js.decide(STATEMENT, True, cc1.ITEMS, [cc1.dec("contradicts")], 1, contradicted_check_on=True)
        self.assertEqual((d["finding"], d["reason"]), (None, "contradicted-check-not-configured"))
        self.assertEqual(d["contradicted_check"], {"state": "not-configured"})


class _Live(cc1._Live):
    def judge(self, check=True, deadline_s=judge.DEADLINE_DEFAULT_S, **kw):
        try:
            return judge.Judge(self.backend, [self.chat_spec, self.dec_spec],
                               check_model=self.check_spec if check else None, deadline_s=deadline_s, **kw)
        except TypeError as e:
            self.fail(f"judge.Judge does not take {sorted(kw)} (judge.supports 1.17.0): {e}")


class LiveOff(_Live, unittest.TestCase):
    def test_an_unquoted_not_supported_makes_exactly_one_model_call(self):
        self.fake.script(CHECK, fm.content(cc1.reader("silent")))  # would turn it into judges-disagree if it were asked
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        r = self.jrun(judge.Judge(self.backend, [self.chat_spec, self.dec_spec], check_model=self.check_spec))
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        self.assertEqual([x["body"]["model"] for x in self.fake.model_requests()], [DECIDER])  # no second model
        self.assertEqual(self.check_requests(), [])
        self.assertNotIn("contradicted_check", r["judgment"])
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER])  # nothing else priced
        self.assertEqual(judge.claim_lines(r["model_runs"], judge.price_list()),
                         [{"item": "judgment", "credits": 10, "cost_usd": 0.001}, {"item": "run-fee", "credits": 2}])
        self.assertEqual(r["judgment"]["rubric_version"], "1.18.0")

    def test_explicit_off_is_the_same(self):
        self.fake.script(CHECK, fm.content(cc1.reader("silent")))
        r = self.jrun(self.judge(contradicted_check_on=False))
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        self.assertEqual(len(self.fake.model_requests()), 1)
        self.assertNotIn("contradicted_check", r["judgment"])

    def test_off_without_a_check_model_the_finding_stands(self):
        r = self.jrun(self.judge(check=False, contradicted_check_on=False))
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        self.assertNotIn("contradicted_check", r["judgment"])

    def test_off_with_skip_check_the_finding_stands(self):
        r = self.jrun(self.judge(contradicted_check_on=False), skip_check=True)
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        self.assertNotIn("contradicted_check", r["judgment"])

    def test_on_reproduces_the_check(self):
        text = cc1.reader("contradicts", [NEG])
        self.fake.script(CHECK, fm.content(text))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        r = self.jrun(self.judge(contradicted_check_on=True))
        self.assertEqual((r["finding"], r["reason"]), ("judged-contradicted", "judged-contradicted"))
        c = r["judgment"]["contradicted_check"]
        self.assertEqual((c["model"], c["state"], c["verdict"], c["verified"]), (CHECK, "ok", "contradicts", [cc1.off(NEG)]))
        reqs = self.check_requests()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["body"]["messages"][0]["content"], js.stage_prompt_text())
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER, CHECK])
        self.assertEqual(judge.claim_lines(r["model_runs"], judge.price_list()),
                         [{"item": "judgment", "credits": 13, "cost_usd": 0.006}, {"item": "run-fee", "credits": 2}])

    def test_on_a_disagreeing_reader_still_withholds(self):
        self.fake.script(CHECK, fm.content(cc1.reader("silent", [cc1.OTHER])))  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
        r = self.jrun(self.judge(contradicted_check_on=True))
        self.assertEqual((r["finding"], r["reason"]), (None, "judges-disagree"))


class ExceptionCheckWithTheDefault(unittest.TestCase):
    """The D135 exception check (#68) on a SUPPORTED finding runs as before with the default (setting off)."""

    def setUp(self):
        self.fake = fm.FakeModels()
        self.addCleanup(self.fake.close)
        self.backend = judge.Backend(self.fake.base_url, self.fake.api_key, max_tokens=512)
        self.dec_spec = judge.ModelSpec(DECIDER, "typesafe", 0.5, 3, kind="decision")
        self.check_spec = judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": CHECK})
        self.agree_spec = judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": AGREE}, self.check_spec)
        self.fake.script(DECIDER, cc1.fake_dec("supports"))

    def run_supports(self):
        j = judge.Judge(self.backend, [self.dec_spec], check_model=self.check_spec, agree_model=self.agree_spec)
        return j.run(JUDGE_STATEMENT, True, [(JUDGE_EXC_PAGE.encode("utf-8"), "text/plain")], 1, 1, selection=[self.dec_spec])

    def models_asked(self):
        return [x["body"]["model"] for x in self.fake.model_requests()]

    def test_both_models_agree_the_claim_narrows(self):
        self.fake.script(CHECK, fm.content(words_ans((_EXC_PASSAGE, "two-year warranty"))))
        self.fake.script(AGREE, fm.content(words_ans(("parts only, not labour", "warranty"))))
        r = self.run_supports()
        self.assertEqual(r["finding"], "judged-partly-supported")
        self.assertEqual(self.models_asked(), [DECIDER, CHECK, AGREE])
        for x in self.fake.chat_requests():
            self.assertEqual(x["body"]["messages"][0]["content"], js.exception_words_prompt_text())
        ec = r["judgment"]["exception_check"]
        self.assertEqual((ec["state"], ec["agreement"]["state"]), ("ok", "agree"))
        self.assertNotIn("contradicted_check", r["judgment"])
        self.assertEqual([m.id for m in r["model_runs"]], [DECIDER, CHECK, AGREE])

    def test_claim_words_too_short_the_support_stands(self):
        self.fake.script(CHECK, fm.content(words_ans((_EXC_PASSAGE, "has a"))))
        r = self.run_supports()
        self.assertEqual(r["finding"], "judged-supports")
        ec = r["judgment"]["exception_check"]
        self.assertEqual([d["why"] for d in ec["dropped"]], [js.CLAIM_WORDS_TOO_SHORT])
        self.assertEqual(ec["agreement"], {"state": "not-asked"})
        self.assertEqual(self.models_asked(), [DECIDER, CHECK])

    def test_no_exception_the_support_stands(self):
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))
        r = self.run_supports()
        self.assertEqual(r["finding"], "judged-supports")
        self.assertEqual(self.models_asked(), [DECIDER, CHECK])
        self.assertEqual(r["judgment"]["exception_check"]["state"], "ok")


class ApiDefaultOff(pr1.ThroughTheApi):
    """Through the API with the check model configured and the setting unset (the dev manifest's case)."""

    def test_a_decision_models_contradiction_is_not_supported_on_its_own(self):
        self.fake.script(DECIDER, cc1.fake_dec("contradicts"))
        self.fake.script(CHECK, fm.content(cc1.reader("silent")))
        self.fake.costs = {DECIDER: 0.001, CHECK: 0.005}
        code, out = self.call(page=PAGE, statement=STATEMENT, models={"ids": [DECIDER]})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["reason"], p["outcome"]),
                         ("judged-contradicted", "judged-contradicted", "NOT_SUPPORTED"))
        self.assertNotIn("contradicted_check", p["judgment"])
        self.assertEqual(self.fake.chat_requests(), [])
        self.assertEqual(p["method"]["version"], "1.18.0")
        self.assertEqual([(x["item"], x["credits"]) for x in out["price"]["lines"]], [("judgment", 10), ("run-fee", 2)])


class ApiOn(pr1.ThroughTheApi):
    """WITNESS_JUDGE_CONTRADICTED_CHECK=on through judge.from_env: 1.16.0's check."""

    def setUp(self):
        orig = judge.from_env

        def from_env(env, log=None):
            return orig(dict(env, **{SETTING: "on"}), log=log)
        judge.from_env = from_env
        try:
            super().setUp()
        finally:
            judge.from_env = orig

    def test_the_check_runs(self):
        self.fake.script(DECIDER, cc1.fake_dec("contradicts"))
        self.fake.script(CHECK, fm.content(cc1.reader("silent", [cc1.OTHER])))  # 1.18.0: a disagreement withholds only with a verified, unflagged quote
        code, out = self.call(page=PAGE, statement=STATEMENT, models={"ids": [DECIDER]})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["reason"]), (None, "judges-disagree"))
        self.assertEqual(p["judgment"]["contradicted_check"]["verdict"], "silent")
        self.assertEqual(len(self.fake.chat_requests()), 1)


if __name__ == "__main__":
    unittest.main()
