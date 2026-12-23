"""Decision 281: a list of kept records or jobs never holds their contents. What needs the contents opens one row at a time, and
the start of the service does not open an answer whose edges are already written."""
import json
import re
import tracemalloc
import unittest
from pathlib import Path

from claim_witness import crypto
from claim_witness.storage import KEPT_ROW_FIELDS, MemoryStorage
from tests_claim import test_graph_search as g
from tests_claim.test_graph_search_pg import OnPostgres, skip
from tests_claim import test_graph_search_pg as on_pg

setUpModule, tearDownModule = on_pg.setUpModule, on_pg.tearDownModule
SRC = Path(__file__).resolve().parent.parent / "claim_witness"


class Rows(g.Base):
    def setUp(self):
        super().setUp()
        self.st, self.opened = self.s.storage, {"job": [], "kept": []}
        for name, method in (("job", "get_job"), ("kept", "get_kept")):
            def spy(rid, real=getattr(self.st, method), seen=self.opened[name]):
                seen.append(rid)
                return real(rid)
            setattr(self.st, method, spy)

    def reset(self):
        for v in self.opened.values():
            v.clear()

    def test_a_row_holds_no_contents(self):
        pub, priv = self.check(), self.check(visibility="private")
        self.keep(pub)
        self.keep(priv)
        rows = self.st.kept_rows()
        self.assertEqual([r["record_id"] for r in rows], [pub["record_id"], priv["record_id"]])
        for r in rows:
            self.assertEqual(set(r), set(KEPT_ROW_FIELDS) | {"has_evidence_key"})
            full = self.st.get_kept(r["record_id"])
            self.assertEqual({k: full[k] for k in KEPT_ROW_FIELDS}, {k: r[k] for k in KEPT_ROW_FIELDS})
            self.assertEqual(r["has_evidence_key"], full["evidence_key_box"] is not None)
        self.assertFalse(set(KEPT_ROW_FIELDS) & {"envelope", "wrapped_key", "body_box", "evidence_key_box"})
        self.assertEqual([r["record_id"] for r in self.st.kept_rows(visibility="private")], [priv["record_id"]])
        self.assertEqual(self.st.kept_rows(account="nobody"), [])

    def test_a_start_opens_no_answer_whose_edges_are_written(self):
        outs = [self.check() for _ in range(3)]
        self.assertEqual({r for _, r in self.st.answered_jobs()}, {o["record_id"] for o in outs})
        self.reset()
        n = self.s.witness.graph.backfill()
        self.assertEqual((n["records"], n["edges"], self.opened["job"]), (3, 3, []))
        self.st.delete_edges_touching(outs[1]["record_id"])  # the one without its edges is opened, and only that one
        n2 = self.s.witness.graph.backfill()
        self.assertEqual((n2, len(self.opened["job"])), (n, 1))
        self.assertEqual(len(self.graph(outs[1]["record_id"])[1]["edges"]), 1)

    def test_the_regular_clean_up_opens_no_record(self):
        for _ in range(3):
            self.keep(self.check())
        self.reset()
        self.s.witness.purge()
        self.assertEqual(self.opened, {"job": [], "kept": []})

    def test_a_start_with_everything_indexed_opens_nothing_for_search_and_browse(self):
        self.keep(self.check())
        self.reset()
        self.assertEqual((self.s.witness.search.backfill(), self.s.witness.browse.backfill()), (0, 0))
        self.assertEqual(self.opened["kept"], [])


    def test_the_texts_without_an_embedding_are_listed_by_id(self):
        outs = [self.check() for _ in range(3)]
        for o in outs:
            self.keep(o)
        ids = sorted(o["record_id"] for o in outs)
        self.assertEqual((self.st.docs_missing_embedding(10), self.st.docs_missing_embedding(2)), (ids, ids[:2]))

        class Embedder:
            def __init__(self):
                self.seen = []

            def embed(self, text):
                self.seen.append(text)
                return [1.0, 0.0]
        search = self.s.witness.search
        self.s.witness.cfg.embedder = e = Embedder()
        real = self.st.docs_missing_embedding
        self.st.docs_missing_embedding = lambda limit: real(limit) + ["f" * 64]  # one that is gone when its turn comes
        self.assertEqual((search.embed_missing(10), len(e.seen), real(10)), (3, 3, []))

    def test_batches_by_age(self):
        for n, (state, at) in enumerate((("anchored", 100), ("anchored", 200), ("pending", 300))):
            self.st.write_batch({"id": f"b{n}", "first_seq": n, "last_seq": n, "size": 1, "root": "00" * 32, "header": {"n": n},
                                 "notary": None, "state": state, "created_at": at}, [])
        def ids(*a, **k):
            return [b["id"] for b in self.st.batches(*a, **k)]
        self.assertEqual((ids(), ids("anchored"), ids("anchored", created_after=100), ids(created_after=200.5), ids("pending")),
                         (["b0", "b1", "b2"], ["b0", "b1"], ["b1"], ["b2"], ["b2"]))


class OnMemory(Rows, unittest.TestCase):
    pass


@skip
class OnRealPostgres(OnPostgres, Rows, unittest.TestCase):
    def test_a_start_holds_one_large_answer_at_a_time(self):
        size, n = 2_000_000, 20
        for _ in range(n):
            self.check()
        key = self.s.witness.cfg.master_key
        for job_id, _ in self.st.answered_jobs():
            answer = dict(json.loads(crypto.open_box(key, job_id, self.st.get_job(job_id)["answer"])), padding="x" * size)
            self.st.update_job(job_id, answer=crypto.seal_box(key, job_id, json.dumps(answer).encode()))
        self.st.clear_graph()  # so every answer has to be opened
        self.reset()
        tracemalloc.start()
        try:
            got = self.s.witness.graph.backfill()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual((got["records"], len(self.opened["job"])), (n, n))
        self.assertLess(peak, 8 * size)  # all at once: 20 answers of that size and more


    def test_a_start_holds_one_text_to_embed_at_a_time(self):
        body, n = "\U0001f600" * 100_000, 40  # 400 KB in the database, and 4 bytes a character in Python
        for _ in range(n):
            self.keep(self.check())
        self.st._q("UPDATE search_docs SET body = %s", (body,))

        class Embedder:
            def embed(self, text):
                return [1.0, 0.0]
        self.s.witness.cfg.embedder = Embedder()
        tracemalloc.start()
        try:
            got = self.s.witness.search.embed_missing(1000)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(got, n)
        self.assertLess(peak, 5_000_000)  # all at once: 16 MB and more


class NoWholeTableRead(unittest.TestCase):
    def test_the_service_never_lists_contents(self):
        for f in sorted(SRC.rglob("*.py")):
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("kept_list", text, f.name)
            if f.name not in ("storage.py", "pg.py"):
                self.assertIsNone(re.search(r"\.all_jobs\(", text), f.name)
        self.assertFalse(hasattr(MemoryStorage, "kept_list"))


if __name__ == "__main__":
    unittest.main()
