"""D122 PR 2, trilix's condition on PR #14 (corr d122-judge-2026-12-02, message 928bc15c): in a cascade, a check model of the
writer's maker is skipped, as a stage model of that maker is (Q5 / W1b). The record notes the skip; a skipped check is a
missing check, so Stage 1 cannot close (as a broken check, RED 144a4cc) and the cascade goes up to Stage 2/3.

trilix's observation run: writer = google (the check model google/gemma-4-31b-it's maker), the check was asked and Stage 1
closed at stage1, i.e. a checker of the writer's maker decided whether a green closed.

The plain (non-cascade) option A path with the same writer is NOT changed here (a design note goes to trilix first)."""
import unittest

from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import test_d122_cascade as c

CHECK, S1, S2, SHOWN = c.CHECK, c.S1, c.S2, c.SHOWN


class Rule(unittest.TestCase):
    """js.run_cascade, pure: ("check", 0) in `skipped` means the check is never asked."""

    def run_it(self, skipped):
        asked = []
        outputs = {"stage1": [c.dec("supports")] * 3, "check": c.exc_check(), "stage2": c.stage_ans("supports", [SHOWN])}

        def ask(stage, i, system):
            asked.append(stage)
            v = outputs[stage][i] if stage == "stage1" else outputs[stage]
            return v, None

        prep = js.prepare(c.CLAIM, True, c.ITEMS)
        return js.run_cascade(prep, ask, skipped=skipped), asked

    def test_a_skipped_check_is_never_asked_and_stage1_cannot_close(self):
        out, asked = self.run_it({("check", 0)})
        self.assertNotIn("check", asked)
        chk = out["cascade"]["check"]
        self.assertIs(chk.get("skipped"), True)
        self.assertEqual(chk["state"], "skipped")
        self.assertEqual(chk["verified"], [])
        self.assertIsNone(chk["raw_output_sha256"])
        self.assertEqual(out["cascade"]["closed_at"], "stage2")  # unanimous supports, but no check: it went up
        self.assertEqual(out["finding"], "judged-supports")

    def test_without_the_skip_the_same_outputs_close_at_stage1(self):
        # guard: the outputs above do close at Stage 1 when the check is asked, so the skip is what sends them up
        out, asked = self.run_it(set())
        self.assertIn("check", asked)
        self.assertEqual(out["cascade"]["closed_at"], "stage1")
        self.assertNotIn("skipped", out["cascade"]["check"])


class ThroughTheApi(c.CascadeBase):
    def test_writer_of_the_check_models_maker_no_check_call_and_not_closed_at_stage1(self):
        self.assertTrue(CHECK.startswith("google/"))  # guard: the writer below is the check model's maker
        self.stage1("supports", "supports", "supports")
        self.fake.script(CHECK, c.fm.content(c.exc_check()))  # would find nothing, so Stage 1 would close if it were asked
        self.fake.script(S2, fm.content(c.stage_ans("supports", [SHOWN])))
        code, out = self.cascade_call(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        self.assertNotIn(CHECK, self.chat_models())
        self.assertEqual(sorted(self.decision_models()), sorted(S1))  # no Stage 1 model is google's: all three asked
        p = self.pred(out)
        cas = p["judgment"]["cascade"]
        self.assertNotEqual(cas["closed_at"], "stage1")
        self.assertEqual(cas["closed_at"], "stage2")
        self.assertIs(cas["check"].get("skipped"), True)
        self.assertEqual((cas["check"]["model"], cas["check"]["state"]), (CHECK, "skipped"))
        self.assertIsNone(cas["check"].get("version"))
        self.assertNotIn(CHECK, [m["id"] for m in p["judgment"]["models"]])  # a call never made is not listed
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))

    def test_only_the_stage1_models_and_stage2_are_called(self):
        self.stage1("supports", "supports", "supports")
        self.fake.script(S2, fm.content(c.stage_ans("supports", [SHOWN])))
        code, out = self.cascade_call(writer={"vendor": "google"})
        self.assertEqual(code, 200, out)
        self.assertEqual(len(self.fake.model_requests()), 4)  # three Stage 1 decisions + Stage 2; no check call

    def test_a_writer_of_another_maker_still_gets_the_check(self):
        self.stage1("supports", "supports", "supports")
        self.fake.script(CHECK, fm.content(c.exc_check()))
        code, out = self.cascade_call(writer={"vendor": "morph"})
        self.assertEqual(code, 200, out)
        self.assertEqual(self.chat_models().count(CHECK), 1)
        self.assertNotIn("skipped", self.pred(out)["judgment"]["cascade"]["check"])


if __name__ == "__main__":
    unittest.main()
