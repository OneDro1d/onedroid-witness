"""Search says how each hit matched (README_CLAIM decision 247): a real embedder gives every text a small positive similarity to
every other, so a meaning ranking with no floor answers a full page for any query, a made-up word included (measured on dev,
3 Dec 2026: "zqxjvwkplm" had the highest top cosine of ten queries, 0.368, so no similarity floor separates it from real
queries). The answer therefore labels each hit instead of hiding the meaning ranking:

- every record of a search with words carries `matched_by`, a list of "keyword" (the record holds every word: the full-text
  match) and "meaning" (the embedding ranking found it), in that order;
- the answer says `keyword_hits`, true when the full-text match found at least one record (a yes or no, never a count);
- records that hold the words come before records found by meaning only;
- a listing with no words (newest first) carries neither field.

NoisyEmbedder is FakeEmbedder's four topics plus one shared axis, the shape of a real embedding space, so an unrelated query is
close to everything by a little."""
import unittest

from tests_claim import test_graph_search as g


class NoisyEmbedder(g.FakeEmbedder):
    def embed(self, text):
        return super().embed(text) + [0.25]


class Base(g.Base):
    embedder = NoisyEmbedder()

    def setUp(self):
        self.embedder.fail = False
        super().setUp()

    def kept(self, statement):
        out = self.check(statement=statement)
        self.keep(out)
        return out["record_id"]

    def matched(self, res):
        return {r["record_id"]: r.get("matched_by") for r in res["records"]}


class SearchMatchedBy(Base):
    def test_a_made_up_word_is_answered_as_meaning_only(self):
        car = self.kept("the automobile is red")
        fruit = self.kept("the banana is ripe")
        code, res, _ = self.search(q="zqxjvwkplm")
        self.assertEqual(code, 200, res)
        self.assertEqual(res["mode_used"], "hybrid")
        self.assertEqual(sorted(self.result_ids(res)), sorted([car, fruit]))  # the noisy space finds everything
        self.assertEqual(set(map(tuple, self.matched(res).values())), {("meaning",)})
        self.assertIs(res["keyword_hits"], False)

    def test_records_holding_the_words_come_first_and_say_both(self):
        car = self.kept("the automobile is red")
        fruit = self.kept("the banana is ripe")
        apple = self.kept("an apple a day")
        code, res, _ = self.search(q="banana")
        self.assertEqual(code, 200, res)
        self.assertIs(res["keyword_hits"], True)
        ids = self.result_ids(res)
        self.assertEqual(ids[0], fruit)
        m = self.matched(res)
        self.assertEqual(m[fruit], ["keyword", "meaning"])
        self.assertEqual(m[apple], ["meaning"])
        self.assertEqual(m[car], ["meaning"])

    def test_every_keyword_hit_comes_before_every_meaning_only_hit(self):
        # Under reciprocal-rank fusion alone a record that holds the word but has no embedding (kept while the embedder was
        # down) scores only its keyword rank, 1/(60+2), and a meaning-only record at the top of the meaning ranking scores
        # 1/(60+1): the meaning-only one would come first.
        self.embedder.fail = True
        unembedded = self.kept("one vessel registered")
        self.embedder.fail = False
        self.kept("the vessel is large")  # newest kept first: keyword rank 0, so `unembedded` is keyword rank 1
        boat = self.kept("boat")  # the same vector as the query "vessel": meaning only, near the top
        code, res, _ = self.search(q="vessel")
        self.assertEqual(code, 200, res)
        labels = [r["matched_by"] for r in res["records"]]
        first_meaning_only = next(i for i, m in enumerate(labels) if m == ["meaning"])
        self.assertTrue(all("keyword" in m for m in labels[:first_meaning_only]), labels)
        self.assertTrue(all(m == ["meaning"] for m in labels[first_meaning_only:]), labels)
        m = self.matched(res)
        self.assertEqual(m[unembedded], ["keyword"])  # no embedding: found by keyword only
        self.assertEqual(m[boat], ["meaning"])
        self.assertLess(self.result_ids(res).index(unembedded), self.result_ids(res).index(boat))

    def test_keyword_mode_labels_every_hit_keyword(self):
        fruit = self.kept("the banana is ripe")
        self.kept("the automobile is red")
        code, res, _ = self.search(q="banana", mode="keyword")
        self.assertEqual(code, 200, res)
        self.assertEqual(self.matched(res), {fruit: ["keyword"]})
        self.assertIs(res["keyword_hits"], True)
        code, res, _ = self.search(q="zqxjvwkplm", mode="keyword")
        self.assertEqual(res["records"], [])
        self.assertIs(res["keyword_hits"], False)

    def test_semantic_mode_labels_every_hit_meaning(self):
        self.kept("the banana is ripe")
        code, res, _ = self.search(q="banana", mode="semantic")
        self.assertEqual(code, 200, res)
        self.assertTrue(res["records"])
        self.assertEqual(set(map(tuple, self.matched(res).values())), {("meaning",)})
        self.assertNotIn("keyword_hits", res)  # semantic mode does not run the full-text match

    def test_a_listing_with_no_words_carries_neither_field(self):
        self.kept("the banana is ripe")
        code, res, _ = self.search()
        self.assertEqual(code, 200, res)
        self.assertTrue(res["records"])
        self.assertNotIn("keyword_hits", res)
        self.assertTrue(all("matched_by" not in r for r in res["records"]))

    def test_no_embedder_hybrid_is_keyword_labelled(self):
        self.s.witness.cfg.embedder = None
        fruit = self.kept("the banana is ripe")
        code, res, _ = self.search(q="banana")
        self.assertEqual((res["mode_used"], res["degraded"]), ("keyword", True))
        self.assertEqual(self.matched(res), {fruit: ["keyword"]})
        self.assertIs(res["keyword_hits"], True)

    def test_a_filter_that_matches_nothing_still_says_keyword_hits(self):
        # trilix holdout H1 (4f687f55): "keyword and hybrid answers say keyword_hits", an empty filter included
        self.kept("the banana is ripe")
        for mode in ("hybrid", "keyword"):
            code, res, _ = self.search(q="banana", subject="0" * 32, mode=mode)
            self.assertEqual(code, 200, res)
            self.assertEqual((res["mode_used"], res["records"], res["next_offset"]), (mode, [], None), mode)
            self.assertIs(res.get("keyword_hits"), False, mode)

    def test_still_no_total(self):
        self.kept("the banana is ripe")
        self.assertNotIn("total", self.search(q="banana")[1])


class MemorySearchMatchedBy(SearchMatchedBy, unittest.TestCase):
    pass


if __name__ == "__main__":
    unittest.main()
