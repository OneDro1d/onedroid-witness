"""Decision 258 on both storages: the seal-charge storage contract (signing_log.account, seal_charges) against memory and against
real Postgres 16 (migration 012_seal_charges.sql), then the feed suite again on Postgres."""
import unittest

from claim_witness import storage as storage_mod
from tests_claim import test_seal_charge_feed as feed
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
    name = f"sc{N[0]}"
    with psycopg.connect(PG.dsn, autocommit=True) as c:
        c.execute(f"create database {name}")
    st = pg.PostgresStorage(PG.dsn.replace("dbname=postgres", f"dbname={name}"))
    st.migrate()
    return st


class Contract:
    def test_the_account_marks_a_row_to_charge_until_cleared(self):
        st = self.make()
        s1 = st.append_signing_log("a" * 64, "claim", 1, leaf="l1")
        s2 = st.append_signing_log("b" * 64, "claim", 2, leaf="l2")
        st.append_signing_log("c" * 64, "claim", 3, leaf="l3")
        st.set_log_account(s1, "acct_a")
        st.set_log_account(s2, "acct_b")
        self.assertEqual(st.uncharged_rows(10), [])  # no batch yet
        st.write_batch({"id": "d" * 64, "first_seq": s1, "last_seq": s2, "size": 2, "root": "r", "header": {"h": 1},
                        "notary": None, "state": "pending", "created_at": 9},
                       [{"seq": s1, "payload_id": "a" * 64, "leaf_index": 0, "path": []},
                        {"seq": s2, "payload_id": "b" * 64, "leaf_index": 1, "path": []}])
        self.assertEqual(st.uncharged_rows(10), [])  # decision 259: a pending batch is left out
        st.update_batch("d" * 64, state="anchored")
        rows = st.uncharged_rows(10)
        self.assertEqual([(r["seq"], r["account"], r["batch_id"]) for r in rows], [(s1, "acct_a", "d" * 64), (s2, "acct_b", "d" * 64)])
        self.assertEqual(len(st.uncharged_rows(1)), 1)
        st.clear_log_account(s1)
        self.assertEqual([r["seq"] for r in st.uncharged_rows(10)], [s2])
        self.assertEqual({r["seq"]: r["account"] for r in st.signing_log()}[s1], None)

    def test_a_charge_is_stored_once_and_paged_in_order(self):
        st = self.make()
        env = {"payloadType": "x", "payload": "e30", "signatures": [{"keyid": "k", "sig": "s"}]}
        self.assertTrue(st.put_seal_charge("c1", "a" * 64, "d" * 64, env, 5))
        self.assertFalse(st.put_seal_charge("c1", "a" * 64, "d" * 64, dict(env, payload="other"), 6))
        self.assertTrue(st.put_seal_charge("c2", "b" * 64, "d" * 64, dict(env, payload="e31"), 7))
        self.assertTrue(st.has_seal_charge("c1"))
        self.assertFalse(st.has_seal_charge("c3"))
        rows = st.seal_charges(0, 10)
        self.assertEqual([(r["charge_id"], r["envelope"]["payload"]) for r in rows], [("c1", "e30"), ("c2", "e31")])
        self.assertLess(rows[0]["seq"], rows[1]["seq"])
        self.assertEqual([r["charge_id"] for r in st.seal_charges(rows[0]["seq"], 10)], ["c2"])
        self.assertEqual(st.seal_charges(rows[1]["seq"], 10), [])
        self.assertEqual(len(st.seal_charges(0, 1)), 1)


class MemoryContract(Contract, unittest.TestCase):
    def make(self):
        return storage_mod.MemoryStorage()


skip = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")


@skip
class PostgresContract(Contract, unittest.TestCase):
    def make(self):
        return fresh_storage()

    def test_migration_012_is_applied(self):
        self.assertIn("012_seal_charges.sql", self.make().applied_migrations())


@skip
class PostgresFeed(feed.Feed):
    def make_storage(self):
        return fresh_storage()


if __name__ == "__main__":
    unittest.main()
