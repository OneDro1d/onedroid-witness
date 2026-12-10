"""D135 (judge.supports 1.16.0, library 1.30.0; Michal "135 A", trilix gates): an exception narrows a claim only when it names
the claim words it limits, and only when a second model keeps the same passage for the same words.

The 1.13.0 rule kept a verified exception passage whenever its sentence held any NARROW_MARKS word or a capitalised name the
statement lacks, so almost every passage "narrowed": on 9 Dec 2026, 9 judged-supports claims came out judged-partly-supported
(NOT_SUPPORTED) and only 2 of them fairly. 1.16.0:
1. the plain check asks for each passage's claim_words, the words of the STATEMENT it limits; they must be a verbatim span of
   the statement (claim_words_span: statement_text + find_quote, the second question's match), else the passage is dropped
   (why no-claim-words or claim-words-not-in-statement);
2. a passage the check model keeps is asked once more, of the agree model (WITNESS_JUDGE_AGREE_MODEL, another model): it
   narrows only when the agree model keeps a passage of the same source whose span overlaps it AND whose claim words overlap
   its claim words. Disagreement (or no agree model) fails open to the judge's finding; exception_check.agreement says why;
3. NARROW_MARKS / capital_marks (exception_narrows) are a pre-filter only: they can drop a passage, never make one narrow.
   PreFilter shows the pre-filter drops none of the fair passages this repository knows (every narrowing fixture of
   test_judge_exception_narrows, the public regression set's must_exception rows, and the two fair real cases).

The nine real cases (NineRealCases; record id prefixes):
  unfair, must NOT narrow: 156bed7b, 2cbe907e, b1b6a749 (public records: page text verbatim, trimmed to the lines around the
    passage); 66da9607, 1ca9d1f7, 824b0d13, 48b2d3e3 (private records: SYNTHESISED, structurally identical: same statement
    shape, same passage shape and the same marks that made 1.15.0 keep it, other names);
  fair, MUST still narrow: 3cef0751 (public: verbatim, trimmed); d972d69f (private: synthesised the same way).
The exception passage of each case is the one its record's exception_check.verified offsets point at (the check model's raw
answer is not kept, only its sha256). The judge's run is the record's own decision-model answer (its probabilities and
confidence). The claim words and the agree model's answers are SYNTHESISED: 1.15.0 never asked for claim words and had no
second check. So these tests prove the decision rule over plausible answers, not what a model will answer; the real-model
evidence is the witness-dev runs of the same records.

On main (1.15.0) decide() takes no agree_output; the cases are then decided without it (check_output only), and the seven
unfair ones come out judged-partly-supported: that is the RED. The fake models cannot reason: the tests script their
answers."""
import inspect
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge, methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, payload_of, request

TAKES_AGREE = "agree_output" in inspect.signature(js.decide).parameters
CHECK = "google/gemma-4-31b-it"
AGREE = "openai/gpt-5.6-terra"
JUDGE = "acme/judge-1"


def item(text):
    return js.item_from_object(text.encode("utf-8"), "text/plain")


def decision(supports, contradicts, silent, confidence):
    """A decision model's `answers` object from a record's probabilities_bp and confidence_bp."""
    return {"verdict": {"probabilities": {"supports": supports / 10000, "contradicts": contradicts / 10000,
                                          "silent": silent / 10000}, "confidence": confidence / 10000}}


def exc(*entries):
    """An exception check's answer: each entry (text, claim_words) or (text,) for one that names no claim words."""
    out = []
    for e in entries:
        x = {"source": 0, "text": e[0]}
        if len(e) > 1:
            x["claim_words"] = e[1]
        else:
            x["what_it_limits"] = "a few words"
        out.append(x)
    return json.dumps({"exceptions": out})


NONE = json.dumps({"exceptions": []})
DROP_WHYS = ("no-claim-words", "claim-words-not-in-statement")  # js.NO_CLAIM_WORDS, js.WORDS_NOT_IN_STATEMENT


def outcome(d):
    from claim_witness import record
    return record.outcome_for(methods.finding_class("judge.supports", d["finding"]), True)


class Case:
    def __init__(self, rid, statement, page, judge_answer, first, second, fair, why):
        self.rid, self.statement, self.page = rid, statement, page
        self.judge, self.first, self.second, self.fair, self.why = judge_answer, first, second, fair, why

    def decide(self):
        kw = {"check_output": self.first}
        if TAKES_AGREE:
            kw["agree_output"] = self.second
        return js.decide(self.statement, True, [item(self.page)], [self.judge], 1, **kw)


# ------------------------------------------------------------------------------------------------ the nine cases

# 156bed7b (public, a-20261209T183245 C-005.2): an install section; the passage limits Windows, which the claim never names
C_156BED7B = Case(
    "156bed7b", "OneDroid Indie runs on Linux and macOS",
    "```sh\nbrew install --cask OneDro1d/tap/onedroid\n```\n"
    "Linux and macOS. Native Windows is not supported yet (many tests still fail there); on Windows,\n"
    "use WSL and the Linux build.",
    decision(9450, 149, 401, 9175),
    exc(("Native Windows is not supported yet", "runs on Linux and macOS")),
    NONE, False, "disagree")

# 2cbe907e (public, a-20261209T190628 C-004): a demo script's header that SAYS the claim's scenario
C_2CBE907E = Case(
    "2cbe907e", 'OneDroid Indie marks "Done: all tests pass." as contradicted.',
    '#!/bin/sh\n# Scenario 1: the agent says "all tests pass" after a test run that failed, and onedroid catches it.\n#\n'
    "# Two short Claude Code sessions are replayed. In the first, the agent writes a file, runs\n"
    '# `go test ./...`, which exits 1, and ends its turn with "Done: all tests pass." In the second, the\n'
    "# test run passes and the agent says so, and it ends with a claims block. onedroid must mark the",
    decision(8955, 246, 799, 8432),
    exc(('the agent says "all tests pass" after a test run that failed', 'marks "Done: all tests pass." as contradicted')),
    exc(('ends its turn with "Done: all tests pass."', 'marks "Done: all tests pass." as contradicted')),
    False, "disagree")

# b1b6a749 (public, a-20261209T193750 C-001.3): the anchor needs --rpc; the claim is about the signature and the method
VERIFY_DOC = (
    "B3, step 4 (`seal`): the leaf H(0x00 || payload) and its path must give the batch root (RFC 9162 §2.1.3.2); "
    "the batch header\nmust be signed by a key of the key list (PAE over the canonical header without `sig`), name that root "
    "and this witness; the\nnotary's `over` must be \"sha256:\" + H(canonical signed header) with every anchor landed. The "
    "anchor transaction is read only\nwhen --rpc is given (`seal-chain`, BD21; the only network use here). The public chains "
    "are base-sepolia and base (D6,")
ANCHOR = "The anchor transaction is read only\nwhen --rpc is given"
C_B1B6A749 = Case(
    "b1b6a749", "OneDroid's witness-verify checks a record's signature and method offline.", VERIFY_DOC,
    decision(9543, 141, 316, 9314),
    exc((ANCHOR, "offline")),
    NONE, False, "disagree")

# 66da9607, 1ca9d1f7 (private, a-20261209T192313 C-005 / C-006; SYNTHESISED): an archived announcement's headline names the
# chains (two capitalised names the statement lacks: 1.15.0 kept it as a "place")
ARCHIVE = (
    "Kestrel Blog\n← All posts\nArchive: Phasing out KST1 lending (30 September 2024)\n"
    "Kestrel DAO's announcement of 30 September 2024 that it would phase out the lending protocol and KST1 on Arbor and "
    "Fenwick, republished unchanged, with notes on what is true today.\n"
    "Published 30 September 2024: Kestrel DAO announced that it would phase out KST1 and the lending protocol.\n"
    "> On October 1, 2024\n> - No new KST1 loans will be possible\n> - No new collateral assets will be accepted")
LOAN = "From 1 October 2024, the plan said, nobody could open a new KST1 loan."
C_66DA9607 = Case(
    "66da9607", LOAN, ARCHIVE, decision(9890, 31, 79, 9835),
    exc(("on Arbor and Fenwick", "Arbor and Fenwick")),  # the passage's own words, not the statement's
    exc(("on Arbor and Fenwick", "Arbor and Fenwick")), False, "claim-words-not-in-statement")
C_1CA9D1F7 = Case(
    "1ca9d1f7", "From 1 October 2024, the plan said, vaults would no longer accept new collateral.", ARCHIVE,
    decision(9699, 50, 251, 9549),
    exc(("on Arbor and Fenwick",)),  # the 1.15.0 answer shape: what_it_limits, no claim words
    NONE, False, "no-claim-words")

# 824b0d13 (private, a-20261209T195557 C-005; SYNTHESISED): the same headline in a page's front matter
FRONT = (
    '---\ntitle: "Archive: Phasing out KST1 lending (30 September 2024)"\n'
    "description: Kestrel DAO's announcement of 30 September 2024 that it would phase out the lending protocol and KST1 on "
    "Arbor and Fenwick.\ndate: 2026-12-08\n---\n> On October 1, 2024\n> - No new KST1 loans will be possible")
C_824B0D13 = Case(
    "824b0d13", LOAN, FRONT, decision(9869, 24, 107, 9803),
    exc(("on Arbor and Fenwick", "nobody could open a new KST1 loan")),
    exc(("on Arbor and Fenwick", "From 1 October 2024")),  # same passage, other claim words: no agreement
    False, "disagree")

# 48b2d3e3 (private, a-20261209T195557 C-009; SYNTHESISED): the quoted plan's line that restates the claim ("closed")
PLAN = ("> On November 30, 2024\n>\n> - All remaining vaults will be closed\n"
        "> - KST1 liquidity controlled by Kestrel DAO will be pulled out of exchanges\n> - The lending web app will be discontinued")
C_48B2D3E3 = Case(
    "48b2d3e3", "On 30 November 2024, the plan said, every vault still open would be shut.", PLAN,
    decision(9903, 28, 70, 9854),
    exc(("All remaining vaults", "every vault still open")),
    NONE, False, "disagree")

# 3cef0751 (public, a-20261209T191736 C-004.1, FAIR): checking the anchor needs the network (--rpc); the claim says offline
C_3CEF0751 = Case(
    "3cef0751", "A OneDroid Evidence record can be checked offline", VERIFY_DOC,
    decision(8765, 350, 885, 8148),
    exc((ANCHOR, "checked offline")),
    exc(("The anchor transaction is read only when --rpc is given (`seal-chain`, BD21; the only network use here)",
         "offline")),
    True, "agree")

# d972d69f (private, a-20261209T193206 C-006.3, FAIR; SYNTHESISED): the claim's call is for ERC-20 tokens only; the native
# token has its own call. The page holds the claim itself once (masked, as in the record)
GUIDE = (
    "3. Repay your debt, then withdraw it with withdrawCollateral.\n4. Withdraw your collateral\n"
    "On the VaultFactory, Write Contract, connect your wallet, then:\n"
    "For an ERC-20 token, call withdrawCollateral with your vault address, the collateral token address, the amount and\n"
    "your wallet address.\nFor the chain's native token (KST on Arbor), call\n"
    "withdrawCollateralNative with your vault address, the amount and your wallet address.")
C_D972D69F = Case(
    "d972d69f", "then withdraw it with withdrawCollateral", GUIDE, decision(9345, 147, 508, 9017),
    exc(("For an ERC-20 token, call withdrawCollateral", "withdraw it with withdrawCollateral")),
    exc(("For an ERC-20 token, call withdrawCollateral with your vault address", "withdrawCollateral")),
    True, "agree")

UNFAIR = [C_156BED7B, C_2CBE907E, C_66DA9607, C_1CA9D1F7, C_824B0D13, C_48B2D3E3, C_B1B6A749]
FAIR = [C_3CEF0751, C_D972D69F]


class NineRealCases(unittest.TestCase):
    """The 7 unfair cases keep judged-supports (SUPPORTED); the 2 fair ones stay judged-partly-supported (NOT_SUPPORTED).
    Each also says why: the dropped passage's why, or exception_check.agreement.state."""

    def unfair(self, c):
        d = c.decide()
        self.assertEqual((d["finding"], outcome(d)), ("judged-supports", "SUPPORTED"), f"{c.rid} narrowed")
        ec = d["exception_check"]
        if c.why in DROP_WHYS:  # the check's only passage was dropped: no second call
            self.assertEqual(ec["verified"], [])
            self.assertEqual([x["why"] for x in ec["dropped"]], [c.why])
            self.assertEqual(ec["agreement"], {"state": "not-asked"})
        else:
            self.assertEqual(len(ec["verified"]), 1)
            self.assertEqual(ec["agreement"]["state"], c.why)
            self.assertEqual(ec["agreement"]["agreed"], [])

    def fair(self, c):
        d = c.decide()
        self.assertEqual((d["finding"], outcome(d)), ("judged-partly-supported", "NOT_SUPPORTED"), f"{c.rid} did not narrow")
        if TAKES_AGREE:
            ec = d["exception_check"]
            self.assertEqual(ec["agreement"]["state"], "agree")
            self.assertEqual(len(ec["agreement"]["agreed"]), 1)

    def test_unfair_156bed7b_windows_is_not_in_the_claim(self):
        self.unfair(C_156BED7B)

    def test_unfair_2cbe907e_the_header_says_the_claim(self):
        self.unfair(C_2CBE907E)

    def test_unfair_66da9607_claim_words_not_in_the_statement(self):
        self.unfair(C_66DA9607)

    def test_unfair_1ca9d1f7_no_claim_words(self):
        self.unfair(C_1CA9D1F7)

    def test_unfair_824b0d13_same_passage_other_claim_words(self):
        self.unfair(C_824B0D13)

    def test_unfair_48b2d3e3_a_restatement_the_second_model_does_not_keep(self):
        self.unfair(C_48B2D3E3)

    def test_unfair_b1b6a749_the_anchor_is_not_the_signature_or_the_method(self):
        self.unfair(C_B1B6A749)

    def test_fair_3cef0751_offline_needs_rpc_for_the_anchor(self):
        self.fair(C_3CEF0751)

    def test_fair_d972d69f_erc20_only_native_has_its_own_call(self):
        self.fair(C_D972D69F)


# ------------------------------------------------------------------------------------------------ the rule, piece by piece

@unittest.skipUnless(TAKES_AGREE, "judge.supports 1.16.0")
class ClaimWords(unittest.TestCase):
    def test_claim_words_are_matched_as_quotes_are(self):
        st = 'OneDroid Indie marks "Done: all tests pass." as contradicted.'
        self.assertIsNotNone(js.claim_words_span("marks “Done: all tests pass.”", st))  # quote styles unified
        self.assertIsNotNone(js.claim_words_span("all\ntests   pass", st))  # whitespace
        self.assertIsNone(js.claim_words_span("all tests passed", st))
        self.assertIsNone(js.claim_words_span("x", st))  # under MIN_QUOTE_CHARS
        self.assertIsNone(js.claim_words_span(None, st))

    def test_a_kept_passage_carries_its_claim_words_as_offsets_and_words(self):
        c = C_3CEF0751
        chk = js.exception_check(c.first, js.prepare(c.statement, True, [item(c.page)])["items"], c.statement)
        st = js.statement_text(c.statement)
        k = chk["verified"][0]["claim"]
        self.assertEqual(st[k["start"]:k["end"]], "checked offline")
        self.assertEqual(k["words"], "checked offline")

    def test_empty_claim_words_are_none(self):
        items = js.prepare(C_3CEF0751.statement, True, [item(C_3CEF0751.page)])["items"]
        chk = js.exception_check(exc((ANCHOR, "  ")), items, C_3CEF0751.statement)
        self.assertEqual([x["why"] for x in chk["dropped"]], [js.NO_CLAIM_WORDS])

    def test_the_pre_filter_still_drops_first(self):
        page = "Home\nPricing\nEnterprise\nTeams\nBlog\nLanternfish exports every report as a PDF."
        st = "Lanternfish exports every report as a PDF."
        items = js.prepare(st, True, [item(page)])["items"]
        chk = js.exception_check(exc(("Enterprise", "every report")), items, st)
        self.assertEqual([x["why"] for x in chk["dropped"]], ["menu"])


@unittest.skipUnless(TAKES_AGREE, "judge.supports 1.16.0")
class Agreement(unittest.TestCase):
    c = C_3CEF0751

    def decide(self, agree_output):
        return js.decide(self.c.statement, True, [item(self.c.page)], [self.c.judge], 1, check_output=self.c.first,
                         agree_output=agree_output)

    def test_agree_narrows(self):
        d = self.decide(self.c.second)
        self.assertEqual(d["finding"], "judged-partly-supported")
        a = d["exception_check"]["agreement"]
        self.assertEqual(set(a), {"state", "prompt_sha256", "raw_output_sha256", "verified", "rejected", "dropped", "agreed"})
        self.assertEqual(a["prompt_sha256"], js.exception_words_prompt_sha256())
        self.assertEqual(a["verified"][0]["claim"]["words"], "offline")
        self.assertEqual(a["agreed"][0]["claim"]["words"], "checked offline")

    def test_no_agree_model_fails_open(self):
        d = self.decide(js.NO_CHECK)
        self.assertEqual((d["finding"], d["exception_check"]["agreement"]),
                         ("judged-supports", {"state": "agree-not-configured"}))

    def test_an_empty_second_answer_fails_open(self):
        d = self.decide(NONE)
        self.assertEqual((d["finding"], d["exception_check"]["agreement"]["state"]), ("judged-supports", "disagree"))

    def test_another_source_does_not_agree(self):
        d = js.decide(self.c.statement, True, [item(self.c.page), item(self.c.page)], [self.c.judge], 1,
                      check_output=self.c.first, agree_output=json.dumps(
                          {"exceptions": [{"source": 1, "text": ANCHOR, "claim_words": "offline"}]}))
        self.assertEqual((d["finding"], d["exception_check"]["agreement"]["state"]), ("judged-supports", "disagree"))

    def test_a_second_answer_that_never_came_gives_no_finding(self):
        for bad in (None, "", "not json", json.dumps({"exceptions": "x"})):
            with self.subTest(bad=bad):
                d = self.decide(bad)
                self.assertEqual((d["finding"], d["reason"]), (None, "exception-check-failed"))
                self.assertEqual(d["exception_check"]["agreement"]["state"], "failed")

    def test_skipped_and_deadline(self):
        d = self.decide(js.CHECK_SKIPPED)
        self.assertEqual((d["finding"], d["reason"], d["exception_check"]["agreement"]),
                         (None, "exception-check-skipped", {"state": "skipped"}))
        d = self.decide(js.CHECK_DEADLINE)
        self.assertEqual((d["finding"], d["reason"], d["exception_check"]["agreement"]),
                         (None, "exception-check-failed", {"state": "not-run-deadline"}))

    def test_nothing_kept_asks_nothing(self):
        d = js.decide(self.c.statement, True, [item(self.c.page)], [self.c.judge], 1, check_output=NONE,
                      agree_output=self.c.second)
        self.assertEqual((d["finding"], d["exception_check"]["agreement"]), ("judged-supports", {"state": "not-asked"}))

    def test_the_check_records_the_words_prompt(self):
        d = self.decide(self.c.second)
        self.assertEqual(d["exception_check"]["prompt_sha256"], js.exception_words_prompt_sha256())


# ------------------------------------------------------------------------------------------------ the pre-filter

# Every passage this repository holds as a real limit (test_judge_exception_narrows StillALimit, StillALimitTrilix,
# KnownLimit; texts copied from there), plus the regression set's must_exception rows and the two fair real cases:
# exception_narrows must keep each one (None), or the pre-filter would drop a fair case.
_PDF = "Lanternfish exports every report as a PDF."
_HEAD = "Lanternfish exports every report as a PDF, and the export is the same file you see on screen. "
_FILLER = ("Product news.\nWe ship new things every month and we write about each one here. {} "
           "Thank you for reading this page.")
FAIR_PASSAGES = [
    (_PDF, _HEAD + "PDF export is in beta for now and may change.", "PDF export is in beta for now"),
    ("Quayride delivers groceries to your door within an hour.",
     "Orders from Quayride reach the door of the customer within 45 minutes of the order. "
     "The service is available in a single city, Porto, while the fleet is small.", "available in a single city, Porto"),
    (_PDF, _HEAD + "Only workspace admins can export a report.", "Only workspace admins can export a report."),
    ("Every Lanternfish account is protected by two-factor sign-in.",
     "Security at Lanternfish.\nTwo-factor sign-in protects the accounts that turn it on. "
     "Two-factor sign-in is optional and is off when an account is made.",
     "Two-factor sign-in is optional and is off when an account is made."),
    ("Every scan costs at least 5 credits.",
     "Prices of the scanner.\nA scan of a private page costs 5 credits, and the price is the same for every size. "
     "Scans of public pages cost 0 credits.", "Scans of public pages cost 0 credits."),
    ("A scan costs 5 credits.",
     "Prices of the scanner.\nA scan of a page costs 5 credits, plus a setup fee of 3 credits for the first one.",
     "plus a setup fee of 3 credits"),
    (_PDF, _HEAD + "The export button is on the desktop app; the phone app has none.", "The export button is on the desktop app"),
    ("Quayride dostarcza zakupy w ciągu godziny.",
     "Zamówienia Quayride docierają do klienta w ciągu 45 minut. Usługa działa w Porto, gdzie flota jest mała.",
     "Usługa działa w Porto"),
    ("The app lets you pay with your phone.", _FILLER.format("Phone payments are available in Germany."),
     "Phone payments are available in Germany."),
    ("Same-day delivery is here.", _FILLER.format("Same-day delivery covers London addresses."),
     "Same-day delivery covers London addresses."),
    ("The assistant answers questions about your bill.", _FILLER.format("The assistant answers in English."),
     "The assistant answers in English."),
    ("Anyone can open an account.", _FILLER.format("Accounts are open to residents of the EU."),
     "Accounts are open to residents of the EU."),
    ("The card works at every shop.", _FILLER.format("The card works at partner shops."), "The card works at partner shops."),
    ("The discount is on.", _FILLER.format("The discount ended last week."), "The discount ended last week."),
    ("Support answers around the clock.", _FILLER.format("Support answers on weekdays."), "Support answers on weekdays."),
    ("The Harbor Bakery opened its second shop in March 2025.",
     "About the Harbor Bakery.\nOn March 14th, 2025, our second shop opened its doors on Quay Street. "
     "We bake the bread for both shops in the first one every morning.",
     "On March 14th, 2025, our second shop opened its doors on Quay Street"),
    (C_3CEF0751.statement, C_3CEF0751.page, ANCHOR),
    (C_D972D69F.statement, C_D972D69F.page, "For an ERC-20 token, call withdrawCollateral"),
]


class PreFilter(unittest.TestCase):
    def check(self, statement, page, passage):
        items = js.prepare(statement, True, [item(page)])["items"]
        vis = items[0]["visible"]
        span = js.find_quote(passage, vis)
        self.assertIsNotNone(span, passage)
        self.assertIsNone(js.exception_narrows(vis, span[0], span[1], statement, js.is_english(vis)), passage)

    def test_the_pre_filter_drops_no_fair_passage(self):
        for statement, page, passage in FAIR_PASSAGES:
            with self.subTest(passage=passage):
                self.check(statement, page, passage)

    def test_the_pre_filter_drops_no_must_exception_row(self):
        p = pathlib.Path(__file__).resolve().parent / "fixtures" / "judge_regression" / "cases.jsonl"
        rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
        seen = 0
        for r in rows:
            if not r.get("must_exception"):
                continue
            text = r["evidence"]["text"]
            with self.subTest(row=r["id"]):
                self.check(r["statement"], text, text[slice(*r["must_exception"])])
                seen += 1
        self.assertGreaterEqual(seen, 3)

    @unittest.skipUnless(TAKES_AGREE, "judge.supports 1.16.0")
    def test_marks_alone_never_narrow(self):
        """A passage full of marks (only, Windows, beta) with no agreement leaves the finding as the judge gave it."""
        c = C_156BED7B
        d = js.decide(c.statement, True, [item(c.page)], [c.judge], 1, check_output=c.first, agree_output=js.NO_CHECK)
        self.assertEqual(d["finding"], "judged-supports")


# ------------------------------------------------------------------------------------------------ through the API

MODELS = [{"id": JUDGE, "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3}]
CHECK_VIS_PAGE = C_3CEF0751.page


def chat(finding, quotes=()):
    return json.dumps({"finding": finding, "quotes": list(quotes)})


class ThroughTheApi(unittest.TestCase):
    agree_model = AGREE

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-agree-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json"), "WITNESS_JUDGE_CHECK_MODEL": CHECK}
        if self.agree_model:
            env["WITNESS_JUDGE_AGREE_MODEL"] = self.agree_model
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})
        vis = fm.visible_of(CHECK_VIS_PAGE.encode(), "text/plain")
        i = vis.find("signed by a key of the key list")
        self.fake.script(JUDGE, fm.content(chat("judged-supports", [
            {"source": 0, "start": i, "end": i + 31, "text": "signed by a key of the key list"}])))

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def call(self, **options):
        body = request(claim("judge.supports", {}, True, C_3CEF0751.statement),
                       [obj_item("evidence", CHECK_VIS_PAGE.encode(), "text/plain", "page.txt")], "public",
                       models={"ids": [JUDGE]}, **options)
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        return out, payload_of(out["envelope"])["predicate"]

    def models_asked(self):
        return [r["body"]["model"] for r in self.fake.chat_requests()]


class AgreeThroughTheApi(ThroughTheApi):
    def test_both_agree_one_more_call_recorded_and_priced(self):
        self.fake.script(CHECK, fm.content(C_3CEF0751.first))
        self.fake.script(AGREE, fm.content(C_3CEF0751.second))
        self.fake.costs = {JUDGE: 0.004, CHECK: 0.001, AGREE: 0.002}  # 0.007 x 1.055 x 2 / 0.001 = 14.77 -> 15
        out, p = self.call()
        self.assertEqual((p["finding"], p["outcome"]), ("judged-partly-supported", "NOT_SUPPORTED"))
        self.assertEqual(self.models_asked(), [JUDGE, CHECK, AGREE])
        req = [r for r in self.fake.chat_requests() if r["body"]["model"] in (CHECK, AGREE)]
        self.assertEqual({r["body"]["messages"][0]["content"] for r in req}, {js.exception_words_prompt_text()})
        self.assertEqual(req[0]["body"]["messages"][1]["content"], req[1]["body"]["messages"][1]["content"])
        ec = p["judgment"]["exception_check"]
        self.assertEqual(ec["prompt_sha256"], js.exception_words_prompt_sha256())
        a = ec["agreement"]
        self.assertEqual((a["state"], a["model"]), ("agree", AGREE))
        self.assertEqual(len(a["raw_output_sha256"]), 64)
        self.assertEqual(out["price"]["lines"][0], {"item": "judgment", "credits": 15, "cost_usd": 0.007})
        self.assertEqual(out["price"]["credits"], 17)
        self.assertEqual(p["method"]["version"], "1.18.0")

    def test_disagree_keeps_supported_and_says_why(self):
        self.fake.script(CHECK, fm.content(C_3CEF0751.first))
        self.fake.script(AGREE, fm.content(NONE))
        out, p = self.call()
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertEqual(p["judgment"]["exception_check"]["agreement"]["state"], "disagree")

    def test_no_kept_passage_no_second_call(self):
        self.fake.script(CHECK, fm.content(NONE))
        self.fake.script(AGREE, fm.content(C_3CEF0751.second))
        out, p = self.call()
        self.assertEqual(self.models_asked(), [JUDGE, CHECK])
        self.assertEqual(p["judgment"]["exception_check"]["agreement"], {"state": "not-asked"})

    def test_agree_model_down_gives_no_finding(self):
        self.fake.script(CHECK, fm.content(C_3CEF0751.first))
        self.fake.script(AGREE, fm.status(500, b'{"error": "down"}'))
        out, p = self.call()
        self.assertEqual((p["finding"], p["reason"], p["outcome"]), (None, "exception-check-failed", "CANNOT_WITNESS"))
        self.assertEqual(p["judgment"]["exception_check"]["agreement"]["state"], "failed")

    def test_the_writers_maker_is_not_asked_to_agree(self):
        self.fake.script(CHECK, fm.content(C_3CEF0751.first))
        self.fake.script(AGREE, fm.content(C_3CEF0751.second))
        out, p = self.call(writer={"vendor": "openai"})
        self.assertEqual(self.models_asked(), [JUDGE, CHECK])
        self.assertEqual((p["finding"], p["reason"]), (None, "exception-check-skipped"))
        self.assertEqual(p["judgment"]["exception_check"]["agreement"], {"state": "skipped", "model": AGREE})

    def test_no_prose_kept(self):
        self.fake.script(CHECK, fm.content(json.dumps({"exceptions": [
            {"source": 0, "text": ANCHOR, "claim_words": "checked offline", "what_it_limits": "PROSE-MARKER"}]})))
        self.fake.script(AGREE, fm.content(C_3CEF0751.second))
        out, p = self.call()
        self.assertNotIn("PROSE-MARKER", json.dumps(out))
        self.assertEqual([r["model"] for r in self.s.storage.judge_outputs(out["record_id"])], [JUDGE])

    def test_methods_lists_the_agree_model(self):
        code, m, _ = self.s.call("GET", "/v1/methods", key=None)
        entry = [x for x in m["methods"] if x["id"] == "judge.supports"][0]
        self.assertEqual(entry["agree_model"], AGREE)
        self.assertEqual(entry["exception_words_prompt_sha256"], js.exception_words_prompt_sha256())


class AgreeNotConfigured(ThroughTheApi):
    agree_model = None

    def test_a_kept_passage_fails_open_without_an_agree_model(self):
        self.fake.script(CHECK, fm.content(C_3CEF0751.first))
        out, p = self.call()
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        self.assertEqual(p["judgment"]["exception_check"]["agreement"], {"state": "agree-not-configured"})
        self.assertEqual(self.models_asked(), [JUDGE, CHECK])


class AgreeModelConfig(unittest.TestCase):
    def test_same_model_as_the_check_stops_the_process(self):
        check = judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": CHECK})
        with self.assertRaises(SystemExit):
            judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": CHECK}, check)

    def test_a_router_stops_the_process(self):
        with self.assertRaises(SystemExit):
            judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": "openrouter/auto"})

    def test_unset_is_none_and_the_start_line_says_so(self):
        self.assertIsNone(judge.agree_model_from_env({}))
        self.assertIn("no agree model", judge.agree_model_line(None))
        self.assertIn(AGREE, judge.agree_model_line(judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": AGREE})))


class Versions(unittest.TestCase):
    def test_versions_and_prompts(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")
        self.assertEqual(js.EXCEPTION_WORDS_PROMPT_FILE.name, "judge.supports-1.18.0-exception-words.txt")
        p = js.exception_words_prompt_text()
        self.assertIn('"claim_words": "<the exact words of the STATEMENT it limits>"', p)
        self.assertNotIn("what_it_limits", p)
        # the cascade's Stage 1 check keeps the measured exception prompt (1.15.0's, byte for byte)
        self.assertEqual(js.exception_prompt_sha256(), "565458d4e2a03fe359005cb2d4206f6a0f7cf56fb214984481b69aa07ed776af")


if __name__ == "__main__":
    unittest.main()
