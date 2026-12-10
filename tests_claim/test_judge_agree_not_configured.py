"""D135 follow-up (trilix 857a5281, Q2): a passage the check model keeps while NO agree model is configured fails open (the
judge's finding stands), and the record says so in a state of its own: exception_check.agreement {"state":
"agree-not-configured"}. Until this commit it said {"state": "not-configured"}, the same word exception_check itself uses
when no CHECK model is configured, so a reader could not tell "the check never ran" from "the check kept a passage that
nobody could confirm". It is never the state a real disagreement gives ("disagree": the agree model answered and confirmed
none).

The witness also says it at start-up: a check model with no agree model logs a WARNING line (judge.agree_warning_line,
logged by judge.from_env, which __main__ calls with print), because without an agree model exceptions never narrow.

The fake models cannot reason: the tests script their answers (C_3CEF0751's, from test_judge_exception_agree)."""
import unittest

from claim_witness import judge
from claim_witness.methods import judge_supports as js
from tests_claim import test_judge_exception_agree as base

C = base.C_3CEF0751


def decide(agree_output):
    return js.decide(C.statement, True, [base.item(C.page)], [C.judge], 1, check_output=C.first, agree_output=agree_output)


class Decide(unittest.TestCase):
    def test_a_kept_passage_without_an_agree_model_says_agree_not_configured(self):
        d = decide(js.NO_CHECK)
        self.assertEqual(d["finding"], "judged-supports")  # fail open: the support stands
        self.assertEqual(d["reason"], "judged-supports")
        self.assertEqual(d["exception_check"]["state"], "ok")
        self.assertTrue(d["exception_check"]["verified"])  # the check model did keep a passage
        self.assertEqual(d["exception_check"]["agreement"], {"state": "agree-not-configured"})

    def test_it_is_not_the_state_of_a_real_disagreement(self):
        not_configured = decide(js.NO_CHECK)["exception_check"]["agreement"]["state"]
        disagree = decide(base.NONE)["exception_check"]["agreement"]["state"]
        self.assertEqual(disagree, "disagree")
        self.assertNotEqual(not_configured, disagree)

    def test_it_is_not_the_no_check_model_state(self):
        # exception_check {"state": "not-configured"} is "no check model"; the agreement's own state must not reuse it
        self.assertNotEqual(decide(js.NO_CHECK)["exception_check"]["agreement"]["state"], "not-configured")

    def test_it_is_a_named_agreement_state(self):
        self.assertIn("agree-not-configured", js.AGREE_STATES)
        self.assertNotIn("not-configured", js.AGREE_STATES)
        self.assertEqual(js.AGREE_NOT_CONFIGURED, "agree-not-configured")

    def test_apply_with_no_agreement_given_is_agree_not_configured_and_fails_open(self):
        chk = js.exception_check(C.first, [base.item(C.page)], C.statement)
        self.assertTrue(chk["verified"])
        self.assertEqual(js.apply_exception_check("judged-supports", "judged-supports", chk), ("judged-supports",
                                                                                                "judged-supports"))
        self.assertEqual(js.apply_exception_check("judged-supports", "judged-supports", chk,
                                                  js.agreement_record(js.AGREE_NOT_CONFIGURED)),
                         ("judged-supports", "judged-supports"))


class ThroughTheApi(base.ThroughTheApi):
    agree_model = None

    def test_the_signed_record_says_agree_not_configured_and_the_support_stands(self):
        self.fake.script(base.CHECK, base.fm.content(C.first))
        out, p = self.call()
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        ec = p["judgment"]["exception_check"]
        self.assertEqual(ec["state"], "ok")
        self.assertTrue(ec["verified"])
        self.assertEqual(ec["agreement"], {"state": "agree-not-configured"})
        self.assertEqual(self.models_asked(), [base.JUDGE, base.CHECK])  # no agree call was made


WARNING = ("claim-witness: judge.supports: WARNING: WITNESS_JUDGE_CHECK_MODEL is set (google/gemma-4-31b-it) but "
           "WITNESS_JUDGE_AGREE_MODEL is not: without an agree model, exceptions never narrow (a passage the check model "
           "keeps leaves the judge's finding; exception_check.agreement says agree-not-configured)")


class StartUpWarning(unittest.TestCase):
    def spec(self, var, mid):
        if var == "check":
            return judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": mid})
        return judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": mid})

    def test_a_check_model_without_an_agree_model_warns(self):
        self.assertEqual(judge.agree_warning_line(self.spec("check", base.CHECK), None), WARNING)

    def test_no_warning_with_both_or_without_a_check_model(self):
        self.assertIsNone(judge.agree_warning_line(self.spec("check", base.CHECK), self.spec("agree", base.AGREE)))
        self.assertIsNone(judge.agree_warning_line(None, None))

    def env(self, d, agree):
        import json
        import pathlib
        p = pathlib.Path(d)
        (p / "key").write_text("not-a-real-key")
        (p / "models.json").write_text(json.dumps(base.MODELS))
        e = {"WITNESS_JUDGE_BASE_URL": "http://127.0.0.1:9", "WITNESS_JUDGE_API_KEY_FILE": str(p / "key"),
             "WITNESS_JUDGE_MODELS_FILE": str(p / "models.json"), "WITNESS_JUDGE_CHECK_MODEL": base.CHECK}
        if agree:
            e["WITNESS_JUDGE_AGREE_MODEL"] = base.AGREE
        return e

    def test_from_env_logs_the_warning_at_start_up(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            lines = []
            j = judge.from_env(self.env(d, agree=False), log=lines.append)
            self.assertIsNotNone(j)
            self.assertIsNone(j.agree_model)
            self.assertEqual(lines, [WARNING])

    def test_from_env_logs_nothing_with_an_agree_model(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            lines = []
            j = judge.from_env(self.env(d, agree=True), log=lines.append)
            self.assertEqual(j.agree_model.id, base.AGREE)
            self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main()
