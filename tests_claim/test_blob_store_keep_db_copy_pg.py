"""The S3 store ADDENDUM on real Postgres 16: the keep-db-copy suite of test_blob_store_keep_db_copy.py again with
PostgresStorage, plus the Postgres-only facts: a kept database copy is a row with in_blob true AND data (the migration 011
CHECK allows it), the drop sets data NULL only where the recorded sha256 still matches, and the move sweep skips kept copies."""
import unittest

from tests_claim import test_blob_store_keep_db_copy as k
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


def fresh_storage():
    import psycopg
    from claim_witness import pg
    N[0] += 1
    name = f"kdc{N[0]}"
    with psycopg.connect(PG.dsn, autocommit=True) as c:
        c.execute(f"create database {name}")
    st = pg.PostgresStorage(PG.dsn.replace("dbname=postgres", f"dbname={name}"))
    st.migrate()
    return st


class OnPostgres:
    def make_storage(self):
        return fresh_storage()


skip = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")

for cls in (k.KeepMoves, k.Guard, k.DropDbCopies):
    globals()["Postgres" + cls.__name__] = skip(type("Postgres" + cls.__name__, (OnPostgres, cls), {}))
del cls  # else the loader also finds the last memory class here and runs it twice


@skip
class PostgresKeepFacts(unittest.TestCase):
    def test_a_kept_copy_is_in_blob_with_data_and_the_drop_checks_the_sha(self):
        from claim_witness import blobs
        st = fresh_storage()
        st.put_observation(dict(k.ROW, id=k.O1), dict(k.F1))
        st.blobs, st.keep_db_copy = blobs.MemoryBlobStore(), True
        self.assertTrue(st.move_observation_files_to_blobs(k.O1))
        held = st._q("SELECT name, data IS NULL, in_blob, size, sha256 FROM observation_files ORDER BY name", fetch="all")
        self.assertEqual([(r[0], r[1], r[2], r[3]) for r in held], [("a.txt", False, True, 4), ("b.txt", False, True, 2)])
        self.assertEqual(st.kept_observations_with_data(10), [])
        self.assertEqual(st.count_blob_files(), 2)
        self.assertEqual(st.count_blob_only_files(), 0)
        self.assertEqual(sorted(st.blob_files_with_db_copy()),
                         [(k.O1, "a.txt", k.sha(b"aaaa")), (k.O1, "b.txt", k.sha(b"bb"))])
        # a stale sha (the row changed since it was listed) is never dropped
        self.assertEqual(st.drop_observation_db_copies([(k.O1, "a.txt", "0" * 64)]), 0)
        self.assertEqual(st.drop_observation_db_copies([(k.O1, "a.txt", k.sha(b"aaaa"))]), 1)
        self.assertEqual(st.drop_observation_db_copies([(k.O1, "a.txt", k.sha(b"aaaa"))]), 0)  # idempotent
        self.assertEqual(st.count_blob_only_files(), 1)
        self.assertEqual(st.blob_files_with_db_copy(), [(k.O1, "b.txt", k.sha(b"bb"))])
        self.assertEqual(st.get_observation_files(k.O1), k.F1)


if __name__ == "__main__":
    unittest.main()
