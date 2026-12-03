"""A search whose words are exactly a record id finds that record first (mission indie-evidence-ready item 2, 3 Dec 2026).

Measured on production (witness dev-4ea5fda) and dev (dev-16f7a49), 3 Dec: searching a public record's own 64-hex id answered
that record third (prod) and fifth (dev), and dev said keyword_hits false: the id is not one of the record's indexed words, so
only the meaning ranking found it. An agent or a person who pastes an id into the search box should get that record on top.

The rule: when q, trimmed, is one record id (64 hex characters, either case) of a public, kept record that is not taken down
and that passes the method, outcome, since and browse filters, that record comes first and says matched_by ["keyword", ...]
(the query names it exactly), and keyword and hybrid answers say keyword_hits true. Semantic mode runs no full-text match and
is unchanged. A private, taken-down or unknown id changes nothing (no record is revealed by its id), and the record is never
repeated on a later page."""
import unittest

from tests_claim import test_search_matched_by as mb


class SearchRecordId(mb.Base):
    def three(self):
        a = self.kept("the automobile is red")
        b = self.kept("the banana is ripe")
        c = self.kept("an apple a day")
        return a, b, c

    def test_hybrid_puts_the_record_named_by_its_id_first(self):
        a, b, c = self.three()
        code, res, _ = self.search(q=a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["mode_used"], "hybrid")
        self.assertEqual(self.result_ids(res)[0], a)
        self.assertEqual(self.matched(res)[a][0], "keyword")
        self.assertIs(res["keyword_hits"], True)

    def test_keyword_mode_answers_the_record_named_by_its_id(self):
        a, b, c = self.three()
        code, res, _ = self.search(q=b, mode="keyword")
        self.assertEqual(code, 200, res)
        self.assertEqual(self.result_ids(res), [b])
        self.assertEqual(self.matched(res)[b], ["keyword"])
        self.assertIs(res["keyword_hits"], True)

    def test_spaces_around_and_upper_case_are_the_same_id(self):
        a, b, c = self.three()
        code, res, _ = self.search(q=f"  {c.upper()} ")
        self.assertEqual(code, 200, res)
        self.assertEqual(self.result_ids(res)[0], c)
        self.assertIs(res["keyword_hits"], True)

    def test_the_record_is_not_repeated_on_a_later_page(self):
        a, b, c = self.three()
        code, first, _ = self.search(q=a, limit=1)
        self.assertEqual(self.result_ids(first), [a])
        seen = [a]
        offset = first["next_offset"]
        while offset is not None:
            code, page, _ = self.search(q=a, limit=1, offset=offset)
            self.assertEqual(code, 200, page)
            seen += self.result_ids(page)
            offset = page["next_offset"]
        self.assertEqual(sorted(seen), sorted([a, b, c]))
        self.assertEqual(len(seen), len(set(seen)), seen)

    def test_a_filter_the_record_does_not_pass_keeps_it_out(self):
        a, b, c = self.three()
        code, res, _ = self.search(q=a, method="match.text", mode="keyword")
        self.assertEqual(code, 200, res)
        self.assertEqual(res["records"], [])
        self.assertIs(res["keyword_hits"], False)

    def test_a_taken_down_record_is_not_found_by_its_id(self):
        a, b, c = self.three()
        code, td, _ = self.s.call("POST", f"/v1/records/{a}/takedown", {}, key=mb.g.A)
        self.assertEqual(code, 200, td)
        code, res, _ = self.search(q=a)
        self.assertEqual(code, 200, res)
        self.assertNotIn(a, self.result_ids(res))
        self.assertIs(res["keyword_hits"], False)

    def test_a_private_record_is_never_found_by_its_id(self):
        self.three()
        out = self.check(visibility="private", statement="the cherry is sour")
        self.keep(out)
        rid = out["record_id"]
        for key in (None, mb.g.A, mb.g.B):  # anonymous, the owner, another account
            code, res, _ = self.search(q=rid, key=key)
            self.assertEqual(code, 200, res)
            self.assertNotIn(rid, self.result_ids(res), key)
            self.assertIs(res["keyword_hits"], False, key)

    def test_an_unknown_id_finds_nothing_by_keyword(self):
        self.three()
        code, res, _ = self.search(q="0" * 64, mode="keyword")
        self.assertEqual(code, 200, res)
        self.assertEqual(res["records"], [])
        self.assertIs(res["keyword_hits"], False)

    def test_semantic_mode_is_unchanged(self):
        a, b, c = self.three()
        code, res, _ = self.search(q=a, mode="semantic")
        self.assertEqual(code, 200, res)
        self.assertNotIn("keyword_hits", res)
        self.assertTrue(all(m == ["meaning"] for m in self.matched(res).values()))


class MemorySearchRecordId(SearchRecordId, unittest.TestCase):
    pass


if __name__ == "__main__":
    unittest.main()
