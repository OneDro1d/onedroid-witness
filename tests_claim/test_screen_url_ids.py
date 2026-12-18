"""D139 (D133, the pali run of 8 Dec): an article id in a URL's path is not a phone number.

AOL and Yahoo syndication URLs end in a long digit run (".../even-full-reservoir-wouldnt-ensured-110000754.html": 9 digits).
The phone rule read it as a phone number, so a public claim citing such a page, or a public observation of it, was refused
422 personal-data (rules: phone) with nothing signed. Now a run of URL_PATH_ID_DIGITS (7) or more consecutive digits inside a
URL's path is not read as a phone number. A phone number written with separators in the path, and any phone number in a
URL's query string or fragment, in the claim's sentence, or in any other signed field, is still refused."""
import unittest

from claim_witness import screen
from tests_claim import helpers as h
from tests_claim.helpers import claim, obj_item, request

AOL = "https://www.aol.com/news/even-full-reservoir-wouldnt-ensured-110000754.html"
YAHOO = "https://www.yahoo.com/news/articles/even-full-reservoir-wouldnt-ensured-110000754.html"
LATIMES = "https://www.latimes.com/environment/story/2025-11-21/palisades-fire-reservoir-water-state-report"
ARXIV = "https://arxiv.org/abs/2604.22069"
ARXIV_PDF_V = "https://arxiv.org/pdf/2604.22069v3"
ARXIV_OLD_4 = "https://arxiv.org/abs/1501.0001"


class Rule(unittest.TestCase):
    def test_the_aol_article_id_is_not_a_phone(self):
        self.assertEqual(screen.personal_data_hits(AOL), [])

    def test_the_yahoo_article_id_is_not_a_phone(self):
        self.assertEqual(screen.personal_data_hits(YAHOO), [])

    def test_the_aol_url_inside_a_sentence_is_not_a_phone(self):
        self.assertEqual(screen.personal_data_hits(f"AOL reported it ({AOL}) on 21 November."), [])

    def test_a_dated_path_still_passes(self):
        self.assertEqual(screen.personal_data_hits(LATIMES), [])

    def test_a_phone_in_the_sentence_is_still_a_phone(self):
        self.assertIn("phone", screen.personal_data_hits("Call the newsroom on +1 415 555 0134 for comment."))

    def test_a_phone_beside_a_url_is_still_a_phone(self):
        self.assertIn("phone", screen.personal_data_hits(f"See {AOL} or call +1 415 555 0134."))

    def test_a_phone_in_the_query_string_is_still_a_phone(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/contact?phone=4155550134"))

    def test_a_phone_in_the_fragment_is_still_a_phone(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/contact#4155550134"))

    def test_a_phone_with_separators_in_the_path_is_still_a_phone(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/call/415-555-0134"))
        self.assertIn("phone", screen.personal_data_hits("https://example.com/call/+1.415.555.0134/now"))

    def test_the_threshold_is_named(self):
        self.assertEqual(screen.URL_PATH_ID_DIGITS, 7)

    def test_only_the_phone_rule_changes(self):
        # an email or a national id in a URL path is still found
        self.assertIn("email", screen.personal_data_hits("https://example.com/u/jan.kowalski@example.pl/profile"))
        self.assertIn("national-id", screen.personal_data_hits("https://example.com/id/123-45-6789"))

    def test_a_card_number_in_a_url_path_is_still_found(self):
        # the card rule reads the text unmasked: a 16-digit Luhn-valid card number in a path is still found
        self.assertIn("payment-card", screen.personal_data_hits("https://example.com/pay/4111111111111111/confirm"))

    def test_an_iban_in_a_url_path_is_still_found(self):
        # the IBAN rule reads the text unmasked
        self.assertIn("iban", screen.personal_data_hits("https://example.com/iban/DE89370400440532013000"))

    def test_an_arxiv_id_in_the_path_is_not_a_phone(self):
        # 18 Dec 2026, 3adao public round: a quote.in-source citing https://arxiv.org/abs/2604.22069 was refused 422
        # personal-data (rules: phone). The id is YYMM.NNNNN: a dot joins a 4- and a 5-digit run, so the 7+ digit mask
        # missed it and the phone pattern (which allows "." as a separator) read 9 digits.
        self.assertEqual(screen.personal_data_hits(ARXIV), [])
        self.assertEqual(screen.personal_data_hits(ARXIV_PDF_V), [])
        self.assertEqual(screen.personal_data_hits(ARXIV_OLD_4), [])

    def test_an_arxiv_url_inside_a_sentence_is_not_a_phone(self):
        self.assertEqual(screen.personal_data_hits(f"The paper ({ARXIV}) says about one in six LPs avoids losses."), [])

    def test_an_arxiv_shaped_number_outside_a_url_is_still_read(self):
        # only a URL's path is masked: the same digits in a sentence are read by the phone rule as before
        self.assertIn("phone", screen.personal_data_hits("Call 2604.22069 for the desk."))

    def test_an_arxiv_shaped_number_in_the_query_string_is_still_read(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/search?q=2604.22069"))

    def test_digits_in_the_host_are_still_read_by_the_phone_rule(self):
        # only the path is masked: a phone number as the host's first label is still refused
        self.assertIn("phone", screen.personal_data_hits("https://4155550134.example.com/page"))


class ThroughTheApi(unittest.TestCase):
    def setUp(self):
        self.s = h.Stack()

    def tearDown(self):
        self.s.close()

    def quote(self, q, visibility="public"):
        return request(claim("quote.in-source", {"quote": q}), [obj_item("source", f"prefix {q} suffix".encode())], visibility)

    def test_a_public_claim_citing_the_aol_url_is_accepted(self):
        code, out, _ = self.s.witness_call(self.quote(f"the reservoir story at {AOL}"))
        self.assertEqual(code, 200, out)

    def test_a_public_claim_with_a_phone_in_its_sentence_is_refused(self):
        code, out, _ = self.s.witness_call(self.quote("the newsroom answers on +1 415 555 0134"))
        self.assertEqual((code, out.get("error")), (422, "personal-data"), out)
        self.assertIn("phone", out["detail"])

    def test_a_public_claim_with_a_phone_in_a_query_string_is_refused(self):
        code, out, _ = self.s.witness_call(self.quote("the form at https://example.com/contact?phone=4155550134"))
        self.assertEqual((code, out.get("error")), (422, "personal-data"), out)
        self.assertIn("phone", out["detail"])

    def test_a_public_claim_citing_an_arxiv_url_is_accepted(self):
        code, out, _ = self.s.witness_call(self.quote(f"the abstract at {ARXIV}"))
        self.assertEqual(code, 200, out)

    def test_screen_public_accepts_an_arxiv_url_as_an_evidence_name(self):
        self.s.witness.screener.screen_public({"params": {"quote": "about one in six"}, "statement": None}, None,
                                           [{"kind": "object", "name": ARXIV}])

    def test_screen_public_accepts_the_aol_url_as_url_evidence(self):
        self.s.witness.screener.screen_public({"params": {"url": AOL}, "statement": None}, None,
                                           [{"kind": "url", "url": AOL, "name": "aol"}])


if __name__ == "__main__":
    unittest.main()
