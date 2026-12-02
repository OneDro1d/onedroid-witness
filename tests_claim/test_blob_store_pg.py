"""P3 on real Postgres 16: the blob-store suite of test_blob_store.py again with PostgresStorage (migration 011), plus the
Postgres-only facts: a database at 010 with file rows upgrades to 011 and its rows still read (in the database, not in the
blob store); the CHECK refuses a file row that is neither here nor in the blob store; a moved row holds no bytes."""
import unittest

from tests_claim import test_blob_store as b
from tests_claim.test_storage import ThrowawayPostgres, pg_bin_dir

PG = None


def setUpModule():
    global PG
    if pg_bin_dir() is not None:
        PG = ThrowawayPostgres(pg_bin_dir())


def tearDownModule():
    if PG is not None:
        PG.stop()


N = [0]


def fresh_dsn():
    import psycopg
    N[0] += 1
    name = f"bs{N[0]}"
    with psycopg.connect(PG.dsn, autocommit=True) as c:
        c.execute(f"create database {name}")
    return PG.dsn.replace("dbname=postgres", f"dbname={name}")


def fresh_storage():
    from claim_witness import pg
    st = pg.PostgresStorage(fresh_dsn())
    st.migrate()
    return st


class OnPostgres:
    def make_storage(self):
        return fresh_storage()


skip = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")

for cls in (b.Moves, b.Broken, b.NoBlobStore, b.Unkept):
    globals()["Postgres" + cls.__name__] = skip(type("Postgres" + cls.__name__, (OnPostgres, cls), {}))


@skip
class PostgresFacts(unittest.TestCase):
    ROW = {"id": "o" * 64, "account": "acct_a", "visibility": "public", "lookup_tag": "t", "fetched_at": 1000,
           "created_at": 1000, "envelope": {"payload": "e30"}, "signer": "w:k"}

    def test_a_database_at_010_upgrades_and_its_file_rows_still_read(self):
        import psycopg
        from claim_witness import pg
        dsn = fresh_dsn()
        with psycopg.connect(dsn, autocommit=True) as c:
            with c.transaction():
                c.execute("CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
                for f in sorted(pg.MIGRATIONS.glob("*.sql")):
                    if f.name < "011":
                        c.execute(f.read_text(encoding="utf-8"))
                        c.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (f.name,))
        st = pg.PostgresStorage(dsn)
        self.assertNotIn("011_observation_blobs.sql", st.applied_migrations())
        st.put_observation(dict(self.ROW, kept=True), {"text.canonical.txt": b"old bytes"})
        st.migrate()
        self.assertIn("011_observation_blobs.sql", st.applied_migrations())
        rows = st.observation_file_rows("o" * 64)
        self.assertEqual(rows["text.canonical.txt"], {"data": b"old bytes", "sha256": None, "size": 9, "in_blob": False})
        self.assertEqual(st.get_observation_files("o" * 64), {"text.canonical.txt": b"old bytes"})
        self.assertEqual(st.kept_observations_with_data(10), ["o" * 64])
        st.migrate()  # idempotent

    def test_the_check_refuses_a_row_held_nowhere_and_a_moved_row_holds_no_bytes(self):
        import psycopg
        from claim_witness import blobs
        st = fresh_storage()
        st.put_observation(dict(self.ROW, kept=True), {"a.txt": b"aaaa", "b.txt": b"bb"})
        with self.assertRaises(psycopg.errors.CheckViolation):
            st._q("UPDATE observation_files SET data = NULL WHERE name = 'a.txt'")
        st.blobs = blobs.MemoryBlobStore()
        self.assertTrue(st.move_observation_files_to_blobs("o" * 64))
        held = st._q("SELECT name, data IS NULL, in_blob, size, sha256 FROM observation_files ORDER BY name", fetch="all")
        self.assertEqual([(r[0], r[1], r[2], r[3]) for r in held], [("a.txt", True, True, 4), ("b.txt", True, True, 2)])
        self.assertTrue(all(len(r[4]) == 64 for r in held))
        self.assertEqual(st.kept_observations_with_data(10), [])
        self.assertEqual(st.get_observation_files("o" * 64), {"a.txt": b"aaaa", "b.txt": b"bb"})
        st.delete_observation("o" * 64)
        self.assertEqual(st.blobs.keys(), [])
        self.assertEqual(st._q("SELECT count(*) FROM observation_files", fetch="one")[0], 0)


if __name__ == "__main__":
    unittest.main()
