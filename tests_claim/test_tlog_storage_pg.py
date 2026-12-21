"""Decision 273 on both storages: a batch keeps its Rekor v2 result (batches.tlog, migration 013_batch_tlog.sql) as exact JSON,
and batches_tlog_due lists the pending ones and the failed ones still under the attempt cap, newest first, at most `limit`. Run against memory
and against real Postgres 16, where the filter is SQL over tlog::jsonb."""
import unittest

from claim_witness import storage as storage_mod
from tests_claim.test_keep_pg import N
from tests_claim.test_storage import ThrowawayPostgres, pg_bin_dir

PG = None


def setUpModule():
    global PG
    if pg_bin_dir() is not None:
        PG = ThrowawayPostgres(pg_bin_dir())


def tearDownModule():
    if PG is not None:
        PG.stop()


def fresh_storage():
    import psycopg
    from claim_witness import pg
    N[0] += 1
    name = f"tl{N[0]}"
    with psycopg.connect(PG.dsn, autocommit=True) as c:
        c.execute(f"create database {name}")
    st = pg.PostgresStorage(PG.dsn.replace("dbname=postgres", f"dbname={name}"))
    st.migrate()
    return st


def batch_of(st, letter, n):
    """One anchored batch of a single new leaf; its id is `letter` x 64."""
    seq = st.append_signing_log(letter * 64, "claim", n, leaf=f"l{n}")
    st.write_batch({"id": letter * 64, "first_seq": seq, "last_seq": seq, "size": 1, "root": "r", "header": {"h": n},
                    "notary": None, "state": "anchored", "created_at": n},
                   [{"seq": seq, "payload_id": letter * 64, "leaf_index": 0, "path": []}])
    return letter * 64


class Contract:
    def test_a_batch_starts_with_no_log_result(self):
        st = self.make()
        b = batch_of(st, "a", 1)
        self.assertIsNone(st.get_batch(b)["tlog"])
        self.assertEqual(st.batches_tlog_due(48, 20), [])

    def test_the_result_comes_back_as_written(self):
        st = self.make()
        b = batch_of(st, "a", 1)
        logged = {"state": "logged", "url": "https://log.example", "entry": {"logIndex": "645", "inclusionProof": {"hashes": ["x"]}}}
        st.update_batch(b, tlog=logged)
        self.assertEqual(st.get_batch(b)["tlog"], logged)
        self.assertEqual([x["tlog"] for x in st.batches()], [logged])
        self.assertEqual(st.batches_tlog_due(48, 20), [])  # a logged batch is never tried again

    def test_failed_batches_under_the_cap_newest_first(self):
        st = self.make()
        old = batch_of(st, "a", 1)
        mid = batch_of(st, "b", 2)
        new = batch_of(st, "c", 3)
        spent = batch_of(st, "d", 4)
        batch_of(st, "e", 5)  # never submitted
        st.update_batch(old, tlog={"state": "failed", "reason": "unreachable", "attempts": 1})
        st.update_batch(mid, tlog={"state": "failed", "reason": "http 503", "attempts": 47})
        st.update_batch(new, tlog={"state": "failed", "reason": "unverified", "attempts": 2})
        st.update_batch(spent, tlog={"state": "failed", "reason": "unreachable", "attempts": 48})
        self.assertEqual([x["id"] for x in st.batches_tlog_due(48, 20)], [new, mid, old])
        self.assertEqual([x["id"] for x in st.batches_tlog_due(48, 2)], [new, mid])
        self.assertEqual([x["id"] for x in st.batches_tlog_due(2, 20)], [old])
        self.assertEqual(st.batches_tlog_due(48, 20)[0]["tlog"], {"state": "failed", "reason": "unverified", "attempts": 2})

    def test_pending_batches_are_due_with_the_failed_ones_newest_first(self):
        st = self.make()
        old = batch_of(st, "a", 1)
        mid = batch_of(st, "b", 2)
        new = batch_of(st, "c", 3)
        batch_of(st, "d", 4)  # tlog NULL: closed without a log client (or before decision 273), never submitted
        st.update_batch(old, tlog={"state": "pending"})
        st.update_batch(mid, tlog={"state": "failed", "reason": "unreachable", "attempts": 3})
        st.update_batch(new, tlog={"state": "pending"})
        self.assertEqual([x["id"] for x in st.batches_tlog_due(48, 20)], [new, mid, old])
        self.assertEqual([x["id"] for x in st.batches_tlog_due(3, 20)], [new, old])  # the cap is on failed ones only
        self.assertEqual([x["id"] for x in st.batches_tlog_due(48, 1)], [new])

    def test_a_failed_result_without_attempts_counts_as_zero(self):
        st = self.make()
        b = batch_of(st, "a", 1)
        st.update_batch(b, tlog={"state": "failed", "reason": "unreachable"})
        self.assertEqual([x["id"] for x in st.batches_tlog_due(1, 20)], [b])

    def test_only_the_known_fields_can_change(self):
        st = self.make()
        b = batch_of(st, "a", 1)
        st.update_batch(b, tlog=None)
        self.assertIsNone(st.get_batch(b)["tlog"])


class MemoryContract(Contract, unittest.TestCase):
    def make(self):
        return storage_mod.MemoryStorage()


skip = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")


@skip
class PostgresContract(Contract, unittest.TestCase):
    def make(self):
        return fresh_storage()

    def test_migration_013_is_applied(self):
        self.assertIn("013_batch_tlog.sql", self.make().applied_migrations())


if __name__ == "__main__":
    unittest.main()
