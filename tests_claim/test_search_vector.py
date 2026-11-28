"""Vector index for semantic search (pgvector HNSW, cosine), README_CLAIM.md decision 224.

When the database offers the `vector` extension, the API ensures at start (every start, idempotently: PostgresStorage.ensure_vector)
the extension, a column search_docs.embedding_vec vector(D) and an HNSW index (embedding_vec vector_cosine_ops); D is
WITNESS_EMBEDDER_DIM (default 1536). Writes fill embedding_vec when the vector has length D; real[] stays the source and the
fallback. Semantic candidates then come from the index (iterative scan, ef_search 1000) and are ranked exactly as before.
Without the extension nothing fails, one start line says the vector index is off, and search behaves exactly as today.

The SQL and the decisions are pinned here with a recording connection; the "off" path and (where the test server offers
pgvector: the pgserver wheel ships 0.6.2) the "on" path run the embedder suite on real Postgres. The parity of the indexed path
with the Python cosine path runs only against a pgvector Postgres named by WITNESS_TEST_PGVECTOR_URL (skipped otherwise)."""
import contextlib
import math
import os
import pathlib
import unittest

import psycopg

from claim_witness import pg as pg_mod
from claim_witness import search as search_mod
from claim_witness import storage as storage_mod
from tests_claim import helpers as h
from tests_claim import test_graph_search as g

ROOT = pathlib.Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------------------------------------ a recording connection

class FakeCursor:
    def __init__(self, rows, rowcount=0):
        self.rows, self.rowcount = rows, rowcount

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeConn:
    """Records every statement; `answer(sql, args)` gives the rows (or raises)."""

    def __init__(self, answer=None):
        self.closed = self.broken = False
        self.log = []
        self.answer = answer or (lambda sql, args: [])

    def execute(self, sql, args=None):
        self.log.append((sql, args))
        rows = self.answer(sql, args)
        return FakeCursor(rows or [], rowcount=len(rows or []))

    @contextlib.contextmanager
    def transaction(self):
        self.log.append(("BEGIN", None))
        try:
            yield
        except BaseException:
            self.log.append(("ROLLBACK", None))
            raise
        self.log.append(("COMMIT", None))

    def sqls(self):
        return [s for s, _a in self.log]


def fake_storage(answer=None):
    st = pg_mod.PostgresStorage("host=/nonexistent dbname=none")
    st.conn = FakeConn(answer)
    return st


def available(version="0.8.7", column=None, fail_on=None, filled=3):
    """An answer function for a database that offers pgvector `version` (None: not offered), whose search_docs has the
    embedding_vec column typed `column` (None: no column), failing with InsufficientPrivilege on a statement starting with
    `fail_on`."""
    def answer(sql, args):
        if fail_on and sql.startswith(fail_on):
            raise psycopg.errors.InsufficientPrivilege("permission denied")
        if "pg_available_extensions" in sql:
            return [(version,)] if version else []
        if "pg_extension" in sql:
            return [(version,)] if version else []
        if "pg_attribute" in sql:
            return [(column,)] if column else []
        if sql.startswith("UPDATE search_docs SET embedding_vec"):
            return [()] * filled
        return []
    return answer


DDL_1536 = ["CREATE EXTENSION IF NOT EXISTS vector",
            "ALTER TABLE search_docs ADD COLUMN IF NOT EXISTS embedding_vec vector(1536)",
            "CREATE INDEX IF NOT EXISTS search_docs_embedding_hnsw ON search_docs USING hnsw (embedding_vec vector_cosine_ops)"]


class DimFromEnv(unittest.TestCase):
    def test_default_is_1536_and_the_env_var_sets_it(self):
        self.assertEqual(search_mod.embedder_dim_from_env({}), 1536)
        self.assertEqual(search_mod.embedder_dim_from_env({"WITNESS_EMBEDDER_DIM": "  "}), 1536)
        self.assertEqual(search_mod.embedder_dim_from_env({"WITNESS_EMBEDDER_DIM": "4"}), 4)
        self.assertEqual(search_mod.embedder_dim_from_env({"WITNESS_EMBEDDER_DIM": " 3072 "}), 3072)

    def test_a_bad_value_stops_the_start(self):
        for bad in ("abc", "0", "-1", "1.5", "16001"):
            with self.assertRaises(SystemExit, msg=bad):
                search_mod.embedder_dim_from_env({"WITNESS_EMBEDDER_DIM": bad})

    def test_documented_with_the_other_embedder_vars(self):
        import claim_witness.__main__ as main_mod
        self.assertIn("WITNESS_EMBEDDER_DIM", main_mod.__doc__)
        self.assertIn("WITNESS_EMBEDDER_DIM", search_mod.__doc__)


class SqlBuilders(unittest.TestCase):
    def test_ddl(self):
        self.assertEqual(pg_mod.vector_ddl(1536), DDL_1536)
        self.assertEqual(pg_mod.vector_ddl(4)[1], "ALTER TABLE search_docs ADD COLUMN IF NOT EXISTS embedding_vec vector(4)")
        for bad in (0, -3, "1536; DROP TABLE x", 1.5, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                pg_mod.vector_ddl(bad)

    def test_backfill_is_bounded_and_takes_only_rows_of_length_d(self):
        sql = pg_mod.vector_backfill_sql(1536, 5000)
        self.assertTrue(sql.startswith("UPDATE search_docs SET embedding_vec = embedding::vector(1536)"), sql)
        for part in ("embedding_vec IS NULL", "embedding IS NOT NULL", "cardinality(embedding) = 1536", "LIMIT 5000"):
            self.assertIn(part, sql)

    def test_query_settings_iterative_scan_and_ef_search(self):
        self.assertEqual(pg_mod.vector_query_settings("0.8.7"),
                         ["SET LOCAL hnsw.ef_search = 1000", "SET LOCAL hnsw.iterative_scan = relaxed_order"])
        self.assertEqual(pg_mod.vector_query_settings("0.7.4"), ["SET LOCAL hnsw.ef_search = 1000"])
        self.assertGreaterEqual(1000, search_mod.POOL)  # the index is asked for at least the whole pool

    def test_near_query(self):
        sql = pg_mod.near_sql(1536, " AND k.method = %s")
        self.assertEqual(sql, "SELECT d.record_id, d.embedding FROM search_docs d JOIN kept_records k ON k.record_id = d.record_id "
                              "WHERE k.visibility = 'public' AND k.taken_down_at IS NULL AND d.embedding_vec IS NOT NULL "
                              "AND k.method = %s ORDER BY d.embedding_vec <=> %s::real[]::vector(1536) LIMIT %s")

    def test_no_migration_needs_pgvector(self):
        # the vector column and index are ensured at start, not in a migration (a migration runs once; pgvector may come later)
        for f in sorted((ROOT / "claim_witness" / "migrations").glob("*.sql")):
            text = f.read_text()
            self.assertNotIn("CREATE EXTENSION", text, f.name)
            self.assertNotIn("embedding_vec", text, f.name)


class EnsureVector(unittest.TestCase):
    def test_off_when_the_database_does_not_offer_vector(self):
        st = fake_storage(available(version=None))
        got = st.ensure_vector(1536)
        self.assertFalse(got["on"])
        self.assertIn("not available", got["reason"])
        self.assertIsNone(st.vector_dim)
        self.assertFalse([s for s in st.conn.sqls() if "CREATE" in s or "ALTER" in s])

    def test_on_creates_the_extension_column_and_index_under_the_migration_lock_then_backfills(self):
        st = fake_storage(available(filled=31))
        got = st.ensure_vector(1536)
        self.assertEqual((got["on"], got["version"], got["dim"], got["filled"]), (True, "0.8.7", 1536, 31))
        self.assertEqual(st.vector_dim, 1536)
        sqls = st.conn.sqls()
        i = sqls.index("BEGIN")
        self.assertEqual(sqls[i + 1], "SELECT pg_advisory_xact_lock(%s)")
        self.assertEqual(st.conn.log[i + 1][1], (pg_mod.MIGRATION_LOCK,))
        ddl = [s for s in sqls if s.startswith(("CREATE", "ALTER"))]
        self.assertEqual(ddl, DDL_1536)
        self.assertLess(sqls.index(DDL_1536[2]), sqls.index("COMMIT"))
        backfill = [s for s in sqls if s.startswith("UPDATE search_docs SET embedding_vec")]
        self.assertEqual(len(backfill), 1)
        self.assertGreater(sqls.index(backfill[0]), sqls.index("COMMIT"))  # after the DDL committed, on its own

    def test_every_start_ensures_again_so_a_later_extension_still_gets_its_index(self):
        state = {"offered": False}

        def answer(sql, args):
            return available(version="0.8.7" if state["offered"] else None)(sql, args)
        st = fake_storage(answer)
        self.assertFalse(st.ensure_vector(1536)["on"])
        state["offered"] = True  # the extension was installed on the server after the migrations were recorded
        self.assertTrue(st.ensure_vector(1536)["on"])
        self.assertEqual([s for s in st.conn.sqls() if s.startswith(("CREATE", "ALTER"))], DDL_1536)
        self.assertTrue(st.ensure_vector(1536)["on"])  # and again: IF NOT EXISTS throughout

    def test_off_when_the_column_has_another_dimension(self):
        st = fake_storage(available(column="vector(3072)"))
        got = st.ensure_vector(1536)
        self.assertFalse(got["on"])
        self.assertIn("vector(3072)", got["reason"])
        self.assertIn("1536", got["reason"])
        self.assertIsNone(st.vector_dim)
        self.assertNotIn(DDL_1536[1], st.conn.sqls())

    def test_off_over_the_hnsw_dimension_limit(self):
        st = fake_storage(available())
        got = st.ensure_vector(3072)
        self.assertFalse(got["on"])
        self.assertIn("2000", got["reason"])
        self.assertIsNone(st.vector_dim)

    def test_a_refused_create_is_off_never_fatal(self):
        st = fake_storage(available(fail_on="CREATE EXTENSION"))
        got = st.ensure_vector(1536)
        self.assertFalse(got["on"])
        self.assertIn("InsufficientPrivilege", got["reason"])
        self.assertIn("ROLLBACK", st.conn.sqls())
        self.assertIsNone(st.vector_dim)

    def test_a_failed_backfill_leaves_the_index_on(self):
        st = fake_storage(available(fail_on="UPDATE search_docs SET embedding_vec"))
        got = st.ensure_vector(1536)
        self.assertTrue(got["on"])
        self.assertIn("InsufficientPrivilege", got["backfill_error"])
        self.assertEqual(st.vector_dim, 1536)


class Writes(unittest.TestCase):
    def test_put_fills_the_vector_column_when_the_length_is_d(self):
        st = fake_storage()
        st.vector_dim = 4
        st.put_search_doc("r1", "body", ["body"], [1.0, 2.0, 3.0, 4.0])
        sql, args = st.conn.log[-1]
        self.assertIn("embedding_vec", sql)
        self.assertIn("%s::real[]::vector(4)", sql)
        self.assertIn("embedding_vec = EXCLUDED.embedding_vec", sql)
        self.assertEqual(args[-1], [1.0, 2.0, 3.0, 4.0])
        self.assertEqual(args[-2], [1.0, 2.0, 3.0, 4.0])

    def test_another_length_or_a_non_finite_value_goes_to_real_only(self):
        st = fake_storage()
        st.vector_dim = 4
        for emb in ([1.0, 2.0, 3.0], [1.0, 2.0, 3.0, 4.0, 5.0], [1.0, math.nan, 3.0, 4.0], [1.0, math.inf, 3.0, 4.0], None):
            st.put_search_doc("r1", "body", ["body"], emb)
            sql, args = st.conn.log[-1]
            self.assertIn("embedding_vec", sql)
            self.assertIsNone(args[-1], emb)
            self.assertEqual(args[-2], list(emb) if emb else None)

    def test_without_the_index_the_statements_are_todays(self):
        st = fake_storage()
        st.put_search_doc("r1", "body", ["body"], [1.0, 2.0, 3.0, 4.0])
        st.set_embedding("r1", [1.0, 2.0, 3.0, 4.0])
        for sql, _a in st.conn.log:
            self.assertNotIn("embedding_vec", sql)
            self.assertNotIn("::vector", sql)

    def test_set_embedding(self):
        st = fake_storage()
        st.vector_dim = 4
        st.set_embedding("r1", [1.0, 2.0, 3.0, 4.0])
        sql, args = st.conn.log[-1]
        self.assertEqual(sql, "UPDATE search_docs SET embedding = %s::real[], embedding_vec = %s::real[]::vector(4) "
                              "WHERE record_id = %s")
        self.assertEqual(args, ([1.0, 2.0, 3.0, 4.0], [1.0, 2.0, 3.0, 4.0], "r1"))
        st.set_embedding("r1", [1.0, 2.0])
        self.assertEqual(st.conn.log[-1][1], ([1.0, 2.0], None, "r1"))


class NearQuery(unittest.TestCase):
    def test_runs_the_settings_and_the_ordered_query_in_one_transaction(self):
        rows = [("r2", [0.0, 1.0, 0.0, 0.0]), ("r1", [1.0, 0.0, 0.0, 0.0])]
        st = fake_storage(lambda sql, args: rows if sql.startswith("SELECT d.record_id") else [])
        st.vector_dim, st.vector_version = 4, "0.8.7"
        got = st.semantic_docs_near([0.0, 1.0, 0.0, 0.0], "quote.in-source", None, None, 1000)
        self.assertEqual(got, rows)
        sqls = st.conn.sqls()
        self.assertEqual(sqls, ["BEGIN", "SET LOCAL hnsw.ef_search = 1000", "SET LOCAL hnsw.iterative_scan = relaxed_order",
                                pg_mod.near_sql(4, " AND k.method = %s"), "COMMIT"])
        self.assertEqual(st.conn.log[3][1], ("quote.in-source", [0.0, 1.0, 0.0, 0.0], 1000))

    def test_memory_storage_has_no_vector_index(self):
        self.assertIsNone(storage_mod.MemoryStorage().vector_dim)


# --------------------------------------------------------------------------- the search decision, on memory storage

class IndexedMemory(storage_mod.MemoryStorage):
    """Memory storage with a stand-in vector index of dimension `vector_dim`: it answers the candidates in an order of its
    own (reversed exact order, so ties and order both have to be re-established by the search), counting calls."""

    vector_dim = 4

    def __init__(self, fail=False):
        super().__init__()
        self.near_calls, self.fail = 0, fail

    def semantic_docs_near(self, qvec, method, outcome, since, limit):
        self.near_calls += 1
        if self.fail:
            raise psycopg.OperationalError("index gone")
        rows = self.semantic_docs(method, outcome, since, limit)
        return sorted(rows, key=lambda r: (search_mod.cosine(qvec, r[1]), r[0]))  # worst first: the search must re-rank


class SearchDecision(g.Base, unittest.TestCase):
    embedder = g.FakeEmbedder()
    storage_cls = IndexedMemory

    def make_storage(self):
        return self.storage_cls()

    def setUp(self):
        self.embedder.fail = False
        super().setUp()

    def kept(self, statement):
        out = self.check(statement=statement)
        self.keep(out)
        return out["record_id"]

    def corpus(self):
        return [self.kept(t) for t in ("the car is red", "the automobile and the vehicle", "a car with fruit", "fruit in a car",
                                       "the ship is a vessel", "law about cars and the car act", "banana only")]

    def answers(self):
        out = []
        for q, mode in (("car", "semantic"), ("car", "hybrid"), ("fruit car", "semantic"), ("fruit car", "hybrid"),
                        ("vessel law", "semantic")):
            for limit, offset in ((20, 0), (2, 0), (2, 2)):
                code, res, _ = self.search(q=q, mode=mode, limit=str(limit), offset=str(offset))
                self.assertEqual(code, 200, res)
                out.append((q, mode, limit, offset, res["mode_used"], self.result_ids(res), res["next_offset"]))
        return out

    def test_the_index_feeds_semantic_and_hybrid_with_todays_order_and_ties(self):
        self.corpus()
        st = self.s.storage
        indexed = self.answers()
        self.assertGreater(st.near_calls, 0)
        calls = st.near_calls
        st.vector_dim = None  # today's path: Python cosine over semantic_docs
        python = self.answers()
        self.assertEqual(st.near_calls, calls)
        self.assertEqual(indexed, python)
        self.assertTrue(any(len(a[5]) > 1 for a in python))

    def test_a_query_vector_of_another_length_takes_the_python_path(self):
        self.corpus()
        st = self.s.storage
        st.vector_dim = 1536
        self.answers()
        self.assertEqual(st.near_calls, 0)

    def test_an_index_failure_falls_back_to_python(self):
        self.corpus()
        st = self.s.storage
        expected = None
        st.vector_dim = None
        expected = self.answers()
        st.vector_dim, st.fail = 4, True
        self.assertEqual(self.answers(), expected)
        self.assertGreater(st.near_calls, 0)

    def test_embedder_down_is_unchanged(self):
        self.corpus()
        self.embedder.fail = True
        code, res, _ = self.search(q="car", mode="semantic")
        self.assertEqual((code, res["error"]), (503, "embedder-unavailable"))
        code, res, _ = self.search(q="car", mode="hybrid")
        self.assertEqual((code, res["mode_used"], res["degraded"]), (200, "keyword", True))
        self.assertEqual(self.s.storage.near_calls, 0)


class StartLine(unittest.TestCase):
    def test_memory_storage(self):
        line = search_mod.vector_start(storage_mod.MemoryStorage(), {})
        self.assertEqual(line, "claim-witness: vector index off (memory storage); semantic search ranks in Python")

    def test_on_and_off_lines(self):
        st = fake_storage(available(filled=31))
        self.assertEqual(search_mod.vector_start(st, {}),
                         "claim-witness: vector index on (pgvector 0.8.7, search_docs.embedding_vec vector(1536), HNSW cosine, "
                         "iterative scan); 31 row(s) filled")
        st = fake_storage(available(version=None))
        self.assertEqual(search_mod.vector_start(st, {"WITNESS_EMBEDDER_DIM": "4"}),
                         "claim-witness: vector index off (pgvector is not available on this database); semantic search ranks "
                         "in Python")

    def test_never_fatal(self):
        class Broken(storage_mod.MemoryStorage):
            def ensure_vector(self, dim):
                raise psycopg.OperationalError("gone")
        line = search_mod.vector_start(Broken(), {})
        self.assertTrue(line.startswith("claim-witness: vector index off (OperationalError"), line)

    def test_run_api_prints_it_before_the_search_backfill(self):
        text = (ROOT / "claim_witness" / "__main__.py").read_text()
        self.assertIn("search.vector_start(storage, env)", text)
        self.assertLess(text.index("search.vector_start(storage, env)"), text.index("witness.search.backfill()"))


class Readme(unittest.TestCase):
    def test_decision_and_search_section(self):
        text = (ROOT / "README_CLAIM.md").read_text()
        b7 = text.split("## B7: the record graph and search", 1)[1].split("### Builder decisions, B7", 1)[0]
        for part in ("WITNESS_EMBEDDER_DIM", "embedding_vec", "HNSW"):
            self.assertIn(part, b7)
        self.assertIn("224. **pgvector HNSW cosine index when the database offers it", text)
        dec = text.split("224. **", 1)[1]
        for part in ("real[]", "WITNESS_EMBEDDER_DIM", "hnsw.iterative_scan", "ef_search"):
            self.assertIn(part, dec)


# ------------------------------------------------------------------- real Postgres without pgvector (the pgserver wheel)

from tests_claim import test_graph_search_pg as gpg  # noqa: E402
from tests_claim.test_storage import pg_bin_dir  # noqa: E402

skip_pg = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")


def setUpModule():
    gpg.setUpModule()


def tearDownModule():
    gpg.tearDownModule()


def _offered(st):
    return st._q("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'", fetch="one") is not None


def _columns(st):
    return {r[0] for r in st._q("SELECT column_name FROM information_schema.columns WHERE table_name = 'search_docs'", fetch="all")}


@skip_pg
class PostgresWithoutPgvector(g.SearchWithEmbedder, unittest.TestCase):
    """The whole embedder suite on real Postgres with the vector index off: exactly today's behaviour, no schema change. Where
    the test server has no pgvector it is off for that reason; where it has one (the pgserver wheel ships pgvector 0.6.2) it
    is made off by a dimension over the HNSW limit, which is decided before any statement."""

    def make_storage(self):
        st = gpg.fresh_storage()
        self.offered = _offered(st)
        self.dim = 3072 if self.offered else 4
        self.ensured = st.ensure_vector(self.dim)
        return st

    def test_off_is_reported_and_nothing_is_added(self):
        self.assertFalse(self.ensured["on"])
        self.assertIsNone(self.s.storage.vector_dim)
        self.assertNotIn("embedding_vec", _columns(self.s.storage))
        why = ("WITNESS_EMBEDDER_DIM 3072: an HNSW index takes at most 2000 dimensions" if self.offered
               else "pgvector is not available on this database")
        self.assertEqual(search_mod.vector_start(self.s.storage, {"WITNESS_EMBEDDER_DIM": str(self.dim)}),
                         f"claim-witness: vector index off ({why}); semantic search ranks in Python")
        self.assertNotIn("embedding_vec", _columns(self.s.storage))


@skip_pg
class PostgresWithPgvector(g.SearchWithEmbedder, unittest.TestCase):
    """The same suite on the index, when the test server offers pgvector (skipped where it does not)."""

    def make_storage(self):
        st = gpg.fresh_storage()
        if not _offered(st):
            self.skipTest("this test Postgres does not offer pgvector")
        self.ensured = st.ensure_vector(4)
        return st

    def test_on_and_the_start_line(self):
        self.assertTrue(self.ensured["on"], self.ensured)
        self.assertEqual(self.s.storage.vector_dim, 4)
        self.assertIn("embedding_vec", _columns(self.s.storage))
        line = search_mod.vector_start(self.s.storage, {"WITNESS_EMBEDDER_DIM": "4"})  # a second start: idempotent
        self.assertTrue(line.startswith(f"claim-witness: vector index on (pgvector {self.ensured['version']}, "
                                        "search_docs.embedding_vec vector(4), HNSW cosine"), line)


# --------------------------------------------------------------------- a pgvector Postgres (WITNESS_TEST_PGVECTOR_URL)

PGVECTOR_URL = (os.environ.get("WITNESS_TEST_PGVECTOR_URL") or "").strip()
skip_vec = unittest.skipUnless(PGVECTOR_URL, "WITNESS_TEST_PGVECTOR_URL is not set: no pgvector Postgres to test the index on")
NV = [0]


def pgvector_storage():
    from psycopg import conninfo
    NV[0] += 1
    name = f"cwvec_{os.getpid()}_{NV[0]}"
    with psycopg.connect(PGVECTOR_URL, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name}")
        c.execute(f"CREATE DATABASE {name}")
    st = pg_mod.PostgresStorage(conninfo.make_conninfo(PGVECTOR_URL, dbname=name))
    st.migrate()
    return st


@skip_vec
class PgvectorParity(SearchDecision):
    """On a real pgvector Postgres: the index exists, writes fill it, and every answer equals today's Python cosine path."""

    def make_storage(self):
        st = pgvector_storage()
        self.ensured = st.ensure_vector(4)
        return st

    def test_the_index_feeds_semantic_and_hybrid_with_todays_order_and_ties(self):
        self.assertTrue(self.ensured["on"], self.ensured)
        ids = self.corpus()
        st = self.s.storage
        idx = [r[0] for r in st._q("SELECT indexdef FROM pg_indexes WHERE tablename = 'search_docs'", fetch="all")]
        self.assertTrue(any("hnsw" in i and "vector_cosine_ops" in i for i in idx), idx)
        self.assertEqual(st._q("SELECT count(*) FROM search_docs WHERE embedding_vec IS NOT NULL", fetch="one")[0], len(ids))
        indexed = self.answers()
        st.vector_dim = None
        python = self.answers()
        self.assertEqual(indexed, python)
        st.vector_dim = 4
        with st.lock:
            c = st._c()
            with c.transaction():
                c.execute("SET LOCAL enable_seqscan = off")  # 7 rows: the planner would sort them; ask whether the index serves
                plan = "\n".join(r[0] for r in c.execute("EXPLAIN SELECT record_id FROM search_docs ORDER BY embedding_vec <=> "
                                                         "%s::real[]::vector(4) LIMIT 5", ([1.0, 0.0, 0.0, 0.0],)))
        self.assertIn("search_docs_embedding_hnsw", plan)

    def test_a_query_vector_of_another_length_takes_the_python_path(self):
        self.corpus()
        self.s.storage.vector_dim = 1536
        self.assertTrue(self.answers())

    def test_an_index_failure_falls_back_to_python(self):
        self.corpus()
        st = self.s.storage
        st.vector_dim = None
        expected = self.answers()
        st.vector_dim = 4
        st._q("DROP INDEX search_docs_embedding_hnsw")
        st._q("ALTER TABLE search_docs DROP COLUMN embedding_vec")  # the query now fails: the search falls back
        self.assertEqual(self.answers(), expected)
        got = st.ensure_vector(4)  # the next start puts both back and fills the column from real[]
        self.assertTrue(got["on"])
        self.assertEqual(got["filled"], 7)
        self.assertEqual(self.answers(), expected)

    def test_embedder_down_is_unchanged(self):
        self.corpus()
        self.embedder.fail = True
        code, res, _ = self.search(q="car", mode="semantic")
        self.assertEqual((code, res["error"]), (503, "embedder-unavailable"))

    def test_wrong_length_writes_go_to_real_only(self):
        self.assertTrue(self.ensured["on"])
        st = self.s.storage
        rid = self.kept("the car is red")
        st.set_embedding(rid, [1.0, 2.0, 3.0])
        row = st._q("SELECT embedding, embedding_vec FROM search_docs WHERE record_id = %s", (rid,), fetch="one")
        self.assertEqual((list(row[0]), row[1]), ([1.0, 2.0, 3.0], None))


if __name__ == "__main__":
    unittest.main()
