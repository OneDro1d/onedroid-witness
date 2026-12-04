"""D122 follow-up: one time limit for a whole judge.supports call (trilix chose option A, corr d122-judge-2026-12-02, its
message 928bc15c; design note claims-verification notepad designs/2026-12-02-d122-total-deadline-note.md, commit d0b1053).

Why: each model call has its own timeout, nothing bounds the whole call. Since PR 1b a run that ends model-unavailable or
timeout is followed by the next ranked model, batch after batch; with the check and the cascade's stages a call could hold one
of the 8 job slots for minutes.

Rule pinned here:
1. WITNESS_JUDGE_DEADLINE_S: the seconds a judge.supports call may take from its first model call to its last answer. Default
   120. A number above 0 and at most 3600; anything else stops the process (SystemExit), as an invalid models file does.
   Judge.deadline_s holds it; GET /v1/methods shows it as judge.supports `deadline_s`.
2. Each call gets min(its own timeout, the time left). No new call or batch starts with less than judge.DEADLINE_MIN_START_S
   seconds left (10 in production; these tests set it to 0.5).
3. Fall-through stops at the deadline: a model not asked is not in judgment.runs; judgment.fallthrough gains
   `stopped: "deadline"`. The finding is what the runs that answered give.
4. The exception check (plain call) that cannot start: judgment.exception_check {"state": "not-run-deadline", "model": <id>};
   finding null, reason exception-check-failed (trilix: "a check not run because of the deadline gives CANNOT_WITNESS
   exception-check-failed"); the check is not charged.
5. The cascade: the Stage 1 check that cannot start is state not-run-deadline (Stage 1 cannot close); a stage that cannot start
   gives no finding, reason judge-deadline (a new null reason), closed_at = the last stage that ran, and a stage entry with note
   "deadline". Replay: js.decide(check_output=js.CHECK_DEADLINE) and cascade_outputs {<stage>: js.DEADLINE}.
6. Price: no new charge (a call never made costs nothing; decision 242 already makes a call that never answered free).
7. Version (it changes what a record can say): judge.supports 1.6.0, library 1.19.0.

Real time, small numbers: each API test takes a few seconds. Every model call goes to the local fake."""
import json
import pathlib
import tempfile
import time
import unittest
from unittest import mock

from claim_witness import judge, methods, schemas
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim import test_d122_cascade as c
from tests_claim.helpers import claim, obj_item, payload_of, request

PAGE = "Acme Widgets\nThe Model X widget ships with a two-year warranty.\nPrices start at 40 EUR."
STATEMENT = "The Model X widget has a two-year warranty."
R1, R2 = "nace-ai/drex-max", "anthropic/claude-judge-1"
CHECK = "google/gemma-4-31b-it"
RANK = [{"id": R1, "vendor": "nace-ai", "kind": "chat", "price_factor": 1, "timeout": 3},
        {"id": R2, "vendor": "anthropic", "kind": "chat", "price_factor": 1, "timeout": 3}]
BUSY = fm.status(429, b'{"error": {"message": "Model busy, retry later"}}')


def env_for(fake, d, deadline=None, cascade=None, check=CHECK):
    (d / "key").write_text(fake.api_key)
    (d / "models.json").write_text(json.dumps(RANK))
    env = {"WITNESS_JUDGE_BASE_URL": fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(d / "key"),
           "WITNESS_JUDGE_MODELS_FILE": str(d / "models.json")}
    if check:
        env["WITNESS_JUDGE_CHECK_MODEL"] = check
    if deadline is not None:
        env["WITNESS_JUDGE_DEADLINE_S"] = str(deadline)
    if cascade is not None:
        (d / "cascade.json").write_text(json.dumps(cascade))
        env["WITNESS_JUDGE_CASCADE_FILE"] = str(d / "cascade.json")
    return env


# ================================================================================================== the rule, replayed

class Versions(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(js.VERSION, "1.12.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.26.0")

    def test_the_new_null_reason_is_known(self):
        self.assertIn("judge-deadline", schemas.NULL_REASONS)


class PlainCheckReplay(unittest.TestCase):
    def test_a_check_that_could_not_start_is_exception_check_failed(self):
        d = js.decide(c.CLAIM, True, c.ITEMS, [c.pr1.chat("judged-supports", [c.pr1.q(c.ITEMS, c.SHOWN)])], 1,
                      check_output=js.CHECK_DEADLINE)
        self.assertIsNone(d["finding"])
        self.assertEqual(d["reason"], "exception-check-failed")
        self.assertEqual(d["exception_check"]["state"], "not-run-deadline")

    def test_where_the_check_would_not_apply_nothing_changes(self):
        d = js.decide(c.CLAIM, True, c.ITEMS, [c.pr1.chat("judged-silent")], 1, check_output=js.CHECK_DEADLINE)
        self.assertEqual(d["finding"], "judged-silent")
        self.assertIsNone(d.get("exception_check"))


class CascadeReplay(unittest.TestCase):
    SPLIT = [c.dec("supports"), c.dec("supports"), c.dec("contradicts")]

    def test_stage2_could_not_start(self):
        d = c.decide(c.cascade(self.SPLIT, c.exc_check(), stage2=js.DEADLINE))
        self.assertEqual((d["finding"], d["reason"]), (None, "judge-deadline"))
        cas = d["cascade"]
        self.assertEqual(cas["closed_at"], "stage1")  # the last stage that ran
        self.assertEqual((cas["stages"][-1]["stage"], cas["stages"][-1]["note"]), ("stage2", "deadline"))
        self.assertIsNone(cas["stages"][-1]["finding"])

    def test_stage3_could_not_start(self):
        d = c.decide(c.cascade(self.SPLIT, c.exc_check(), stage2=c.stage_ans("contradicts", [c.LIMIT]), stage3=js.DEADLINE))
        self.assertEqual((d["finding"], d["reason"]), (None, "judge-deadline"))
        self.assertEqual(d["cascade"]["closed_at"], "stage2")
        self.assertEqual((d["cascade"]["stages"][-1]["stage"], d["cascade"]["stages"][-1]["note"]), ("stage3", "deadline"))

    def test_the_stage1_check_could_not_start_so_stage1_cannot_close(self):
        d = c.decide(c.cascade([c.dec("supports")] * 3, js.DEADLINE, stage2=c.stage_ans("supports", [c.SHOWN])))
        self.assertEqual(d["cascade"]["check"]["state"], "not-run-deadline")
        self.assertEqual(d["cascade"]["closed_at"], "stage2")
        self.assertEqual(d["finding"], "judged-supports")


# ================================================================================================== the setting

class Setting(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-deadline-set-"))

    def tearDown(self):
        self.fake.close()

    def test_default_is_120(self):
        self.assertEqual(judge.from_env(env_for(self.fake, self.dir)).deadline_s, 120)

    def test_set(self):
        self.assertEqual(judge.from_env(env_for(self.fake, self.dir, deadline=45)).deadline_s, 45)

    def test_invalid_stops_the_process(self):
        for bad in ("0", "-5", "abc", "3601", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    judge.from_env(env_for(self.fake, self.dir, deadline=bad))

    def test_production_floor_is_10(self):
        self.assertEqual(judge.DEADLINE_MIN_START_S, 10)


# ================================================================================================== through the API

class _Stack:
    deadline = None
    cascade = None

    def setUp(self):
        p = mock.patch.object(judge, "DEADLINE_MIN_START_S", 0.5)
        p.start()
        self.addCleanup(p.stop)
        self.fake = fm.FakeModels()
        self.fake.catalogue = [fm.catalogue_entry(m, decisions=True) for m in c.S1] + \
                              [fm.catalogue_entry(m) for m in (c.S2, c.S3, CHECK)]
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-deadline-"))
        self.s = h.Stack(config_overrides={"judge": judge.from_env(
            env_for(self.fake, self.dir, deadline=self.deadline, cascade=self.cascade))})
        self.addCleanup(self.s.close)
        self.addCleanup(self.fake.close)
        text = fm.visible_of(PAGE.encode(), "text/plain")
        self.supports = fm.answer("judged-supports", [fm.quote(0, text, "two-year warranty")])
        for m in (R1, R2):
            self.fake.script(m, self.supports)
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": []})))

    def call(self, **options):
        body = request(claim("judge.supports", {}, True, STATEMENT),
                       [obj_item("evidence", PAGE.encode(), "text/plain", "page.txt")], "public", **options)
        t0 = time.monotonic()
        code, out, _ = self.s.witness_call(body)
        self.elapsed = time.monotonic() - t0
        self.assertEqual(code, 200, out)
        return payload_of(out["envelope"])["predicate"], out

    def chat_asked(self):
        return [r["body"]["model"] for r in self.fake.chat_requests()]


class FallThroughStops(_Stack, unittest.TestCase):
    deadline = 1.2

    def test_a_call_is_cut_at_the_deadline_and_the_ranking_stops(self):
        self.fake.script(R1, fm.sleep_then(5, json.dumps({"finding": "judged-supports", "quotes": []})))  # its own timeout is 3
        p, out = self.call()  # the default: {count: 1}, falls through on a timeout
        self.assertLess(self.elapsed, 2.5)  # cut at min(3, 1.2): an uncut call would take 3 s or more
        self.assertEqual(self.chat_asked(), [R1])  # R2 never asked: no time left to start it
        j = p["judgment"]
        self.assertEqual([(r["model"], r["note"]) for r in j["runs"]], [(R1, "timeout")])
        self.assertEqual(j["fallthrough"], {"answered": [], "failed": [{"model": R1, "note": "timeout"}], "stopped": "deadline"})
        self.assertIsNone(p["finding"])
        # trilix's review of #19 (a): one shape for "no model answered", decision 242's judgment 0 line plus the run fee
        self.assertEqual(out["price"], {"credits": 2, "lines": [{"item": "judgment", "credits": 0},
                                                                {"item": "run-fee", "credits": 2}]})


class FallThroughWithinTheDeadline(_Stack, unittest.TestCase):
    deadline = 20

    def test_a_busy_rank1_still_falls_through_and_nothing_says_stopped(self):
        self.fake.script(R1, BUSY)
        p, _ = self.call()
        self.assertEqual(self.chat_asked()[:2], [R1, R2])
        self.assertEqual(p["finding"], "judged-supports")
        self.assertNotIn("stopped", p["judgment"]["fallthrough"])
        self.assertEqual(p["judgment"]["exception_check"]["state"], "ok")  # the check had time and ran


class CheckCannotStart(_Stack, unittest.TestCase):
    deadline = 1.3

    def test_no_check_call_and_exception_check_failed(self):
        text = fm.visible_of(PAGE.encode(), "text/plain")
        ans = json.dumps({"finding": "judged-supports", "quotes": [fm.quote(0, text, "two-year warranty")]})
        self.fake.script(R1, fm.sleep_then(1.0, ans))  # answers at ~1.0 s: ~0.3 s left, below the 0.5 s floor
        self.fake.costs = {R1: 0.00005, CHECK: 0.02}  # the check would raise the price to 45 if it were made
        p, out = self.call()
        self.assertNotIn(CHECK, self.chat_asked())
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "exception-check-failed", "CANNOT_WITNESS"))
        self.assertEqual(p["judgment"]["exception_check"], {"state": "not-run-deadline", "model": CHECK})
        self.assertEqual(out["price"]["credits"], 12)
        self.assertLess(self.elapsed, 1.3 + 2)


class CascadeStageCannotStart(_Stack, unittest.TestCase):
    deadline = 1.5
    cascade = c.CASCADE

    def test_stage2_is_cut_and_stage3_never_starts(self):
        for mid, ch in zip(c.S1, ("supports", "supports", "contradicts")):
            self.fake.script(mid, c.fake_dec(ch))
        self.fake.script(c.S2, fm.sleep_then(5, c.stage_ans("supports", [c.SHOWN])))
        self.fake.script(c.S3, fm.content(c.stage_ans("supports", [c.SHOWN])))
        p, out = self.call(cascade=True)
        self.assertNotIn(c.S3, self.chat_asked())
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "judge-deadline", "CANNOT_WITNESS"))
        cas = p["judgment"]["cascade"]
        self.assertEqual(cas["closed_at"], "stage2")
        self.assertEqual([(s["stage"], s["note"]) for s in cas["stages"][3:]], [("stage2", "timeout"), ("stage3", "deadline")])
        self.assertLess(self.elapsed, 1.5 + 2)


class MethodsShowsIt(_Stack, unittest.TestCase):
    deadline = 45

    def test_methods_lists_deadline_s(self):
        code, m, _ = self.s.call("GET", "/v1/methods", key=None)
        self.assertEqual(code, 200, m)
        entry = next(x for x in m["methods"] if x["id"] == "judge.supports")
        self.assertEqual(entry["deadline_s"], 45)
        self.assertEqual(entry["version"], "1.12.0")


if __name__ == "__main__":
    unittest.main()
