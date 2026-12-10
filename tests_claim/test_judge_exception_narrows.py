"""judge.supports 1.13.0: a verified exception must narrow the claim (D106 run 4, trilix 8a3a8e65).

Run 4 (judge.supports 1.12.0) still turned judged-supports claims down to judged-partly-supported on check quotes that narrow
nothing: passages that SAY the claim again, in other words or another order, some with a date added ("the claim's day" beside a
claim of its month), and run 3's origin quote (where backported fixes came from), unchanged. The prompt carve-out of 1.11.0
and the test of 1.12.0 did not hold on the check model, so 1.13.0 decides it in code, after the quotes are verified. A
verified exception passage is dropped (it does not count) when:
1. menu: every line it touches is a short line (at most MENU_MAX_WORDS words, no closing punctuation) in a run of at least
   MENU_MIN_LINES such lines: a site's navigation, not the page's text;
2. provenance: the first line it touches starts by naming where something came from (Source:, Via, Credit, By <Name>,
   Originally published, ...);
3. no narrowing mark, on an English page: its sentence holds no word that narrows a claim (only, except, beta, admins,
   optional, iOS, a plan, a negation, ...) that the statement does not already hold, and no number the statement does not
   hold, a date's day beside a dated statement and a version beside a versioned one being detail, not a conflict.
The prompts are 1.12.0's byte for byte. The run-4 cases are private and are not in this repository: every text here is
synthetic."""
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge, methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, payload_of, request

CHECK = "google/gemma-4-31b-it"
JUDGE = "acme/judge-1"


def item(text):
    return js.item_from_object(text.encode("utf-8"), "text/plain")


def q(items, phrase, source=0):
    vis = items[source]["visible"]
    i = vis.find(phrase)
    assert i >= 0, f"{phrase!r} is not in item {source}"
    return {"source": source, "start": i, "end": i + len(phrase), "text": phrase}


def chat(finding, quotes=()):
    return json.dumps({"finding": finding, "quotes": list(quotes)})


def exceptions(*passages, claim_words=None):
    """1.16.0 (D135): a kept passage needs claim words, a verbatim span of the statement; these tests name the whole
    statement (claim_words), so what they test is 1.13.0's pre-filter, and the agree model gives the same answer."""
    return json.dumps({"exceptions": [{"source": 0, "text": t, "claim_words": claim_words} for t in passages]})


def outcome(d):
    from claim_witness import record
    return record.outcome_for(methods.finding_class("judge.supports", d["finding"]), True)


def decide(statement, page, support, *passages):
    items = [item(page)]
    masked = js.prepare(statement, True, items)["items"]
    answer = exceptions(*passages, claim_words=statement)
    return js.decide(statement, True, items, [chat("judged-supports", [q(masked, support)])], 1,
                     check_output=answer, agree_output=answer)


# ======================================================================================================== not a limit

MENU_PAGE = ("Home\nPricing\nEnterprise\nTeams\nBlog\nContact\n"
             "Lanternfish exports every report as a PDF, and the export is the same file you see on screen.\n"
             "The export keeps the charts and the tables of the report.")
PDF = "Lanternfish exports every report as a PDF."


class NotALimit(unittest.TestCase):
    """Each passage here narrows nothing: judged-supports stays (main: judged-partly-supported, NOT_SUPPORTED)."""

    def assert_dropped(self, d, why):
        self.assertEqual((d["finding"], outcome(d)), ("judged-supports", "SUPPORTED"))
        ec = d["exception_check"]
        self.assertEqual(ec["verified"], [])
        self.assertEqual([x["why"] for x in ec.get("dropped", [])], [why])

    def test_a_navigation_menu_item_is_no_limit(self):
        d = decide(PDF, MENU_PAGE, "the export is the same file you see on screen", "Enterprise")
        self.assert_dropped(d, "menu")

    def test_two_menu_lines_quoted_together_are_no_limit(self):
        d = decide(PDF, MENU_PAGE, "the export is the same file you see on screen", "Pricing\nEnterprise")
        self.assert_dropped(d, "menu")

    def test_a_provenance_line_is_no_limit_even_with_a_limit_word_in_it(self):
        page = ("Lanternfish exports every report as a PDF, and the export is the same file you see on screen.\n"
                "Source: the Lanternfish beta release notes of June 2026")
        d = decide(PDF, page, "the export is the same file you see on screen", "the Lanternfish beta release notes of June 2026")
        self.assert_dropped(d, "provenance")

    def test_a_byline_is_no_limit(self):
        page = ("Lanternfish exports every report as a PDF, and the export is the same file you see on screen.\n"
                "By Mara Quill, product lead for the enterprise team")
        d = decide(PDF, page, "the export is the same file you see on screen", "Mara Quill, product lead for the enterprise team")
        self.assert_dropped(d, "provenance")

    def test_a_restatement_in_another_order_is_no_limit(self):
        st = "Team plans now keep 60 days of audit trails instead of 30."
        page = ("What changed this month.\nGood news: 60 days of audit trails for team plans, up from 30! "
                "Larger teams also get a weekly summary of the trail by email.")
        d = decide(st, page, "60 days of audit trails for team plans", "60 days of audit trails for team plans, up from 30!")
        self.assert_dropped(d, "no-narrowing-mark")

    def test_a_restatement_with_the_day_of_a_dated_claim_is_no_limit(self):
        st = "The Harbor Bakery opened its second shop in March 2025."
        page = ("About the Harbor Bakery.\nOn March 14th, 2025, our second shop opened its doors. "
                "We bake the bread for both shops in the first one every morning.")
        d = decide(st, page, "our second shop opened its doors", "On March 14th, 2025, our second shop opened its doors")
        self.assert_dropped(d, "no-narrowing-mark")

    def test_where_backported_fixes_came_from_is_no_limit_with_a_capitalised_name(self):
        st = "Version 2.4.0 of Tidepool ships with faster indexing and backported crash fixes."
        page = ("Release notes.\nTidepool 2.4.0 is out. It brings faster indexing and backported crash fixes from Tidepool "
                "Next 3.1.rc2, which is still being tested by the maintainers of the project.")
        d = decide(st, page, "faster indexing", "backported crash fixes from Tidepool Next 3.1.rc2")
        self.assert_dropped(d, "no-narrowing-mark")

    def test_co_actors_named_after_with_are_no_limit(self):
        st = "The museum opened a new wing in 2024."
        page = ("News from the museum.\nThe new wing opened in 2024 with our partners at the Lisbon Arts Council and the "
                "Harbor Trust. It holds the maps of the old port.")
        d = decide(st, page, "It holds the maps of the old port", "with our partners at the Lisbon Arts Council and the Harbor Trust")
        self.assert_dropped(d, "no-narrowing-mark")

    def test_the_start_of_a_window_whose_end_the_claim_states_is_no_limit(self):
        st = "The Riverside pass is half price through May 31."
        page = ("Spring offer.\nFrom May 1 through May 31, the Riverside pass is half price for everyone who buys it at the "
                "station. The pass covers the boats and the buses of the river line.")
        d = decide(st, page, "The pass covers the boats and the buses", "From May 1 through May 31")
        self.assert_dropped(d, "no-narrowing-mark")

    def test_where_backported_fixes_came_from_is_no_limit(self):
        st = "Version 2.4.0 of tidepool ships with faster indexing and backported crash fixes."
        page = ("Release notes.\nTidepool 2.4.0 is out. It brings faster indexing and backported crash fixes from tidepool "
                "3.1.rc2, which is still being tested by the maintainers of the project.")
        d = decide(st, page, "faster indexing", "backported crash fixes from tidepool 3.1.rc2")
        self.assert_dropped(d, "no-narrowing-mark")


# ======================================================================================================== still a limit

class StillALimit(unittest.TestCase):
    """True limits stay judged-partly-supported (NOT_SUPPORTED), as on main."""

    def assert_kept(self, d):
        self.assertEqual((d["finding"], outcome(d)), ("judged-partly-supported", "NOT_SUPPORTED"))
        self.assertEqual(len(d["exception_check"]["verified"]), 1)
        self.assertEqual(d["exception_check"].get("dropped", []), [])

    def test_beta(self):
        page = ("Lanternfish exports every report as a PDF, and the export is the same file you see on screen. "
                "PDF export is in beta for now and may change.")
        self.assert_kept(decide(PDF, page, "the export is the same file you see on screen", "PDF export is in beta for now"))

    def test_one_city(self):
        st = "Quayride delivers groceries to your door within an hour."
        page = ("Orders from Quayride reach the door of the customer within 45 minutes of the order. "
                "The service is available in a single city, Porto, while the fleet is small.")
        self.assert_kept(decide(st, page, "Orders from Quayride reach the door", "available in a single city, Porto"))

    def test_admins_only(self):
        page = ("Lanternfish exports every report as a PDF, and the export is the same file you see on screen. "
                "Only workspace admins can export a report.")
        self.assert_kept(decide(PDF, page, "the export is the same file you see on screen",
                                "Only workspace admins can export a report."))

    def test_optional(self):
        st = "Every Lanternfish account is protected by two-factor sign-in."
        page = ("Security at Lanternfish.\nTwo-factor sign-in protects the accounts that turn it on. "
                "Two-factor sign-in is optional and is off when an account is made.")
        self.assert_kept(decide(st, page, "Two-factor sign-in protects the accounts",
                                "Two-factor sign-in is optional and is off when an account is made."))

    def test_a_number_the_claim_does_not_hold(self):
        st = "Every scan costs at least 5 credits."
        page = ("Prices of the scanner.\nA scan of a private page costs 5 credits, and the price is the same for every size. "
                "Scans of public pages cost 0 credits.")
        self.assert_kept(decide(st, page, "A scan of a private page costs 5 credits", "Scans of public pages cost 0 credits."))

    def test_an_added_fee(self):
        st = "A scan costs 5 credits."
        page = "Prices of the scanner.\nA scan of a page costs 5 credits, plus a setup fee of 3 credits for the first one."
        self.assert_kept(decide(st, page, "A scan of a page costs 5 credits", "plus a setup fee of 3 credits"))

    def test_a_platform(self):
        page = ("Lanternfish exports every report as a PDF, and the export is the same file you see on screen. "
                "The export button is on the desktop app; the phone app has none.")
        self.assert_kept(decide(PDF, page, "the export is the same file you see on screen",
                                "The export button is on the desktop app"))

    def test_a_page_not_in_english_keeps_its_passage(self):
        st = "Quayride dostarcza zakupy w ciągu godziny."
        page = "Zamówienia Quayride docierają do klienta w ciągu 45 minut. Usługa działa w Porto, gdzie flota jest mała."
        self.assert_kept(decide(st, page, "Zamówienia Quayride docierają do klienta", "Usługa działa w Porto"))


FILLER = ("Product news.\nWe ship new things every month and we write about each one here. {} "
          "Thank you for reading this page.")


class StillALimitTrilix(unittest.TestCase):
    """trilix's probe on #58 (msg 63df2ec0, synthetic): seven real limits that 007ba8c dropped as no-narrowing-mark: a place,
    a city, a language, a group of people, a kind of shop, a time that has passed, days of the week."""

    def kept(self, statement, sentence):
        d = decide(statement, FILLER.format(sentence), "We ship new things every month", sentence)
        StillALimit.assert_kept(self, d)

    def test_1_a_country(self):
        self.kept("The app lets you pay with your phone.", "Phone payments are available in Germany.")

    def test_2_a_city(self):
        self.kept("Same-day delivery is here.", "Same-day delivery covers London addresses.")

    def test_3_a_language(self):
        self.kept("The assistant answers questions about your bill.", "The assistant answers in English.")

    def test_4_a_group_of_people(self):
        self.kept("Anyone can open an account.", "Accounts are open to residents of the EU.")

    def test_5_partner_shops(self):
        self.kept("The card works at every shop.", "The card works at partner shops.")

    def test_6_a_time_that_has_passed(self):
        self.kept("The discount is on.", "The discount ended last week.")

    def test_7_days_of_the_week(self):
        self.kept("Support answers around the clock.", "Support answers on weekdays.")


class KnownLimit(unittest.TestCase):
    """What the capitalised-word mark costs (decision 264): a place named beside a restatement counts as narrowing, so the
    passage is kept and the finding is judged-partly-supported."""

    def test_a_place_named_beside_a_restatement_counts_as_narrowing(self):
        st = "The Harbor Bakery opened its second shop in March 2025."
        page = ("About the Harbor Bakery.\nOn March 14th, 2025, our second shop opened its doors on Quay Street. "
                "We bake the bread for both shops in the first one every morning.")
        d = decide(st, page, "We bake the bread for both shops",
                   "On March 14th, 2025, our second shop opened its doors on Quay Street")
        StillALimit.assert_kept(self, d)


# ======================================================================================================== the public set

class ThePublicSet(unittest.TestCase):
    """The regression set's exception rows (tests_claim/fixtures/judge_regression/cases.jsonl): a falsifying row's
    must_exception passage is kept, a not-falsifying row's must_not_exception passage is dropped."""

    def test_rows(self):
        p = pathlib.Path(__file__).resolve().parent / "fixtures" / "judge_regression" / "cases.jsonl"
        rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
        seen = 0
        for r in rows:
            key = "must_exception" if r.get("must_exception") else "must_not_exception" if r.get("must_not_exception") else None
            if key is None:
                continue
            text = r["evidence"]["text"]
            span = text[slice(*r[key])]
            with self.subTest(row=r["id"]):
                items = [item(text)]
                masked = js.prepare(r["statement"], True, items)["items"]
                self.assertIn(span, masked[0]["visible"].replace("\n", " "))
                answer = exceptions(span, claim_words=r["statement"])  # 1.16.0: claim words, and an agreeing second answer
                d = js.decide(r["statement"], True, items, [chat("judged-supports", [q(masked, span)])], 1,
                              check_output=answer, agree_output=answer)
                want = "judged-partly-supported" if key == "must_exception" else "judged-supports"
                self.assertEqual(d["finding"], want)
                seen += 1
        self.assertGreaterEqual(seen, 6)


# ======================================================================================================== through the API

MODELS = [{"id": JUDGE, "vendor": "acme", "kind": "chat", "price_factor": 1, "timeout": 3}]


class ThroughTheApi(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-narrow-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json"), "WITNESS_JUDGE_CHECK_MODEL": CHECK}
        self.s = h.Stack(config_overrides={"judge": judge.from_env(env)})

    def tearDown(self):
        self.s.close()
        self.fake.close()

    def test_a_menu_quote_leaves_the_record_supported_and_says_why(self):
        items = [{"visible": fm.visible_of(MENU_PAGE.encode(), "text/plain")}]
        self.fake.script(JUDGE, fm.content(chat("judged-supports", [q(items, "the export is the same file you see on screen")])))
        self.fake.script(CHECK, fm.content(exceptions("Enterprise")))
        body = request(claim("judge.supports", {}, True, PDF),
                       [obj_item("evidence", MENU_PAGE.encode(), "text/plain", "page.txt")], "public",
                       models={"ids": [JUDGE]})
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual((p["finding"], p["outcome"]), ("judged-supports", "SUPPORTED"))
        ec = p["judgment"]["exception_check"]
        start = items[0]["visible"].find("Enterprise")
        self.assertEqual(ec["verified"], [])
        self.assertEqual(ec.get("dropped"), [{"source": 0, "start": start, "end": start + len("Enterprise"), "why": "menu"}])


# ======================================================================================================== versions

PROMPTS_1_12_0 = {  # suffix -> sha256 of the 1.12.0 file; 1.13.0 changes code only
    "": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
    "-exceptions": "565458d4e2a03fe359005cb2d4206f6a0f7cf56fb214984481b69aa07ed776af",
    "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
    "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
    "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae",
    "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
}


class Versions(unittest.TestCase):
    def test_method_and_library(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")

    def test_the_prompts_are_1_12_0_byte_for_byte(self):
        import hashlib
        d = js.EXCEPTION_PROMPT_FILE.parent
        self.assertEqual(sorted(p.name for p in d.iterdir()), sorted([f"judge.supports-1.18.0{s}.txt" for s in PROMPTS_1_12_0] + ["judge.supports-1.18.0-exception-words.txt", "judge.supports-1.18.0-contradicted-retry.txt"]))  # 1.16.0 adds one (D135), 1.18.0 one
        for suffix, sha in PROMPTS_1_12_0.items():
            p = d / f"judge.supports-1.18.0{suffix}.txt"
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha, p.name)


if __name__ == "__main__":
    unittest.main()
