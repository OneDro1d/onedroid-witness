"""D14 contract 3 (Michal's "D14 A", Slack C0CDYK0D6KW/1797816709.669759): the personal-data screen of public claims
(screen.personal_data_hits). Generated inputs, fixed seeds, standard library only.

A miss publishes personal data in a signed, sealed, public record; a false hit refuses an honest public claim (W-20, the
arXiv case of 18 Dec). Until now only fixed examples checked it.

The contract:
  R1  recall: generated phone numbers (5 written shapes, 10 to 13 digits), email addresses, IBANs with a valid checksum,
      Luhn-valid card numbers and US national ids, alone, inside prose or inside a URL's query, are each hit by their rule.
  R2  precision: generated everyday shapes that are no personal data (years, ISO dates, versions, percentages, prices with
      thousands commas, times, numbers of up to 8 digits, arXiv ids and 7+ digit article ids in a URL's path) are hit by no
      rule.
  R3  the chosen side of an ambiguity: 9 or more digits in groups of three with spaces ("422 000 000") are refused, because
      the same shape is a phone number ("123 456 789"); the hint tells a writer to use commas.
Known defects (KnownDefects, found by this contract on 21 Dec): a DOI (bare or in a publisher's article URL) and a
hyphenated ISBN are refused as phone numbers (P1-P3, false hits), and a phone number percent-encoded in a URL's query
(+48%20820%20416%20130) is not hit (P4, a MISS: the worse direction)."""
import random
import string
import unittest

from claim_witness import screen

SEEDS = (1, 2, 3, 20261221)
PER_SEED = 300


def digits(rng, n):
    return "".join(rng.choice(string.digits) for _ in range(n))


def phone(rng):
    return rng.choice((
        lambda: f"+48 {digits(rng, 3)} {digits(rng, 3)} {digits(rng, 3)}",
        lambda: f"({digits(rng, 3)}) {digits(rng, 3)}-{digits(rng, 4)}",
        lambda: f"{digits(rng, 3)}.{digits(rng, 3)}.{digits(rng, 4)}",
        lambda: f"+1-{digits(rng, 3)}-{digits(rng, 3)}-{digits(rng, 4)}",
        lambda: f"0049 {digits(rng, 2)} {digits(rng, 7)}",
    ))()


def email(rng):
    local = "".join(rng.choice(string.ascii_lowercase + string.digits + "._+") for _ in range(rng.randint(1, 10)))
    local = local.strip("._+") or "a"
    dom = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(2, 10)))
    return f"{local}@{dom}.{rng.choice(('com', 'pl', 'io', 'co.uk', 'museum'))}"


def iban(rng):
    bban = digits(rng, 18)
    moved = bban + "DE00"
    check = 98 - int("".join(str(int(c, 36)) for c in moved)) % 97
    s = f"DE{check:02d}{bban}"
    return " ".join(s[i:i + 4] for i in range(0, len(s), 4)) if rng.random() < 0.5 else s


def card(rng):
    body = digits(rng, 15)
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    s = body + str((10 - total % 10) % 10)
    return "-".join(s[i:i + 4] for i in range(0, 16, 4)) if rng.random() < 0.5 else s


def ssn(rng):
    return f"{digits(rng, 3)}-{digits(rng, 2)}-{digits(rng, 4)}"


KINDS = {"phone": phone, "email": email, "iban": iban, "payment-card": card, "national-id": ssn}


def wrap(rng, s, kind):
    shapes = [lambda: s, lambda: f"Contact {s} today.", lambda: f"Details: {s}"]
    if kind == "phone":  # a phone in a URL's query, its spaces written as hyphens (the %20 form is known defect P4)
        shapes.append(lambda: f"https://example.com/form?ref={s.replace(' ', '-')}")
    return rng.choice(shapes)()


def safe(rng):
    return rng.choice((
        lambda: f"In {rng.randint(1900, 2099)} sales grew.",
        lambda: f"On {rng.randint(1990, 2030)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d} it shipped.",
        lambda: f"Version {rng.randint(0, 20)}.{rng.randint(0, 99)}.{rng.randint(0, 9)} is out.",
        lambda: f"It scores {rng.randint(0, 99)}.{rng.randint(0, 9)}% on the test.",
        lambda: f"It costs US${rng.randint(1, 999_999_999):,}.{rng.randint(0, 99):02d}.",
        lambda: f"At {rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}Z the run ended.",
        lambda: f"{rng.randint(1, 99_999_999)} users signed up.",
        lambda: f"https://arxiv.org/abs/{rng.randint(15, 29)}{rng.randint(1, 12):02d}.{digits(rng, 5)}",
        lambda: f"https://www.aol.com/news/story-{digits(rng, 9)}.html",
    ))()


class Recall(unittest.TestCase):
    def test_r1_each_kind_is_hit_by_its_rule(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                kind = rng.choice(sorted(KINDS))
                text = wrap(rng, KINDS[kind](rng), kind)
                self.assertIn(kind, screen.personal_data_hits(text), f"seed {seed} case {n}: {text!r}")


class Precision(unittest.TestCase):
    def test_r2_everyday_shapes_are_hit_by_no_rule(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                text = safe(rng)
                self.assertEqual(screen.personal_data_hits(text), [], f"seed {seed} case {n}: {text!r}")

    def test_r3_space_grouped_nine_digits_are_refused(self):
        for text in ("revenue of 422 000 000 EUR", "123 456 789"):
            self.assertIn("phone", screen.personal_data_hits(text), text)
        self.assertEqual(screen.personal_data_hits("revenue of 422,000,000 EUR"), [])


class Guards(unittest.TestCase):
    def test_a_phone_beside_a_masked_identifier_is_still_hit(self):
        for text in ("See doi:10.1038/s41586-021-03819-2 or call +48 123 456 789.",
                     "ISBN 978-3-16-148410-0, orders: (555) 123-4567",
                     "https://www.nature.com/articles/s41586-021-03819-2?call=+1-202-555-0147",
                     "https://example.com/contact/+48-123-456-789"):
            self.assertIn("phone", screen.personal_data_hits(text), text)


class FixedDefects(unittest.TestCase):
    """Found by this contract on 21 Dec and fixed in screen.py (fix/screen-ids-and-encoded)."""

    def test_p1_a_publisher_article_url_is_no_phone(self):
        self.assertEqual(screen.personal_data_hits("https://www.nature.com/articles/s41586-021-03819-2"), [])

    def test_p2_a_doi_is_no_phone(self):
        self.assertEqual(screen.personal_data_hits("doi:10.1038/s41586-021-03819-2"), [])

    def test_p3_a_hyphenated_isbn_is_no_phone(self):
        self.assertEqual(screen.personal_data_hits("ISBN 978-3-16-148410-0"), [])

    def test_p4_a_percent_encoded_phone_in_a_query_is_hit(self):
        # a MISS (personal data would be published): the screen reads the URL as written, and %20 is no separator to it
        self.assertIn("phone", screen.personal_data_hits("https://example.com/form?ref=+48%20820%20416%20130"))


class GateFix(unittest.TestCase):
    """trilix's gate of #88 at 2d29358 (FIX, nuntius da1b4655): the masks of P1-P3 must not cover a phone number, and P4's
    decoding must cover more than %20. Every number here is fake."""

    def test_f1_a_label_before_phone_digits_is_no_isbn(self):  # 8204161300 fails the ISBN-10 check digit
        self.assertIn("phone", screen.personal_data_hits("ISBN: 820 416 130 0"))

    def test_f1_a_phone_right_after_an_isbn_is_hit(self):  # pre-existing on main, fixed by the exact-ISBN rule
        self.assertIn("phone", screen.personal_data_hits("ISBN 978-3-16-148410-0 820 416 130"))

    def test_f1_valid_isbns_are_still_no_phone(self):
        for text in ("ISBN 978-3-16-148410-0", "isbn=9783161484100", "ISBN-10: 0-306-40615-2", "ISBN 0 306 40615 2"):
            self.assertEqual(screen.personal_data_hits(text), [], text)

    def test_f1_thirteen_digits_failing_the_check_are_screened(self):  # mutant S2
        self.assertIn("phone", screen.personal_data_hits("ISBN 978-3-16-148410-1"))

    def test_f1_a_phone_right_after_an_isbn_10_is_hit(self):  # mutant S3: the mask ends where the ISBN ends
        self.assertIn("phone", screen.personal_data_hits("ISBN 0-306-40615-2 820 416 130"))

    def test_f2_a_phone_shaped_article_id_is_not_masked(self):  # mutant S6
        self.assertIn("phone", screen.personal_data_hits("https://example.com/u/tel4882-820-416-130"))

    def test_f2_two_digits_after_letters_is_no_article_id(self):  # mutant S7: not phone-shaped, still no article id
        self.assertIn("phone", screen.personal_data_hits("https://example.com/p/ab12-34567-8901"))

    def test_f2_a_doi_with_a_phone_run_is_not_masked(self):
        self.assertIn("phone", screen.personal_data_hits("see 10.1234/48820416130 for details"))

    def test_f2_a_doi_with_phone_shaped_hyphen_groups_is_not_masked(self):
        self.assertIn("phone", screen.personal_data_hits("see 10.1234/48-820-416-130 for details"))

    def test_f2_a_path_word_glued_to_a_phone_is_no_article_id(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/u/tel48-820-416-130"))

    def test_f2_real_ids_are_still_no_phone(self):
        for text in ("doi:10.1038/s41586-021-03819-2", "https://www.nature.com/articles/s41586-021-03819-2",
                     "https://doi.org/10.1016/j.cell.2020.01.001", "https://arxiv.org/abs/2604.22069"):
            self.assertEqual(screen.personal_data_hits(text), [], text)

    def test_f3_a_form_encoded_phone_is_hit(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/c?tel=%2B48+820+416+130"))

    def test_f3_a_double_encoded_phone_is_hit(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/c?tel=%252B48%2520820%2520416%2520130"))

    def test_f3_a_triple_encoded_phone_is_hit(self):
        self.assertIn("phone", screen.personal_data_hits("https://example.com/c?tel=%25252B48%252520820%252520416%252520130"))


if __name__ == "__main__":
    unittest.main()
