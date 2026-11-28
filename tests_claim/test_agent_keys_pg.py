"""M-20261128-SIGNER-KEYS on both storages: the new storage contract (agent key label, list, revoke; signer_keys; action
receipts) against memory and against real Postgres 16 (migration 010_agent_keys.sql), then the API suites of A and B again
on Postgres."""
import unittest

from claim_witness import storage as storage_mod
from tests_claim import test_action_receipts as ar
from tests_claim import test_agent_keys as ak
from tests_claim import test_witness_key_rotation as rot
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
    name = f"ak{N[0]}"
    with psycopg.connect(PG.dsn, autocommit=True) as c:
        c.execute(f"create database {name}")
    st = pg.PostgresStorage(PG.dsn.replace("dbname=postgres", f"dbname={name}"))
    st.migrate()
    return st


class Contract:
    def row(self, kid, account="acct_a", at=5, label=None):
        return {"agent_key_id": kid, "account": account, "agent": "agt_" + kid, "public_key": "cHVi", "created_at": at,
                "label": label}

    def test_agent_key_label_list_and_revoke(self):
        st = self.make()
        st.add_agent_key(self.row("ak1", at=5, label="first"))
        st.add_agent_key(self.row("ak2", at=7))
        st.add_agent_key(self.row("ak3", account="acct_b", at=6))
        st.add_agent_key({"agent_key_id": "ak4", "account": "acct_a", "agent": "agt_4", "public_key": "cHVi", "created_at": 1})
        got = st.get_agent_key("ak1")
        self.assertEqual((got["label"], got["revoked_at"]), ("first", None))
        self.assertIsNone(st.get_agent_key("ak4")["label"])
        self.assertEqual([r["agent_key_id"] for r in st.agent_keys_of("acct_a")], ["ak2", "ak1", "ak4"])
        self.assertTrue(st.revoke_agent_key("ak1", 50))
        self.assertFalse(st.revoke_agent_key("ak1", 60))
        self.assertEqual(st.get_agent_key("ak1")["revoked_at"], 50)
        st.add_agent_key(self.row("ak1", at=99, label="again"))  # never un-revokes, never relabels
        got = st.get_agent_key("ak1")
        self.assertEqual((got["revoked_at"], got["label"], got["created_at"]), (50, "first", 5))

    def test_signer_keys(self):
        st = self.make()
        st.put_signer_key({"key_id": "w:20261125-1", "witness_id": "w", "sealed": b"\x00\x01sealed", "created_at": 9})
        got = st.get_signer_key("w:20261125-1")
        self.assertEqual((got["witness_id"], bytes(got["sealed"]), got["created_at"]), ("w", b"\x00\x01sealed", 9))
        self.assertIsNone(st.get_signer_key("w:other"))
        with self.assertRaises(storage_mod.Conflict):
            st.put_signer_key({"key_id": "w:20261125-1", "witness_id": "w", "sealed": b"x", "created_at": 10})

    def test_action_receipts(self):
        st = self.make()
        env = {"payloadType": "x", "payload": "e30", "signatures": []}
        st.add_action_receipt({"receipt_id": "r1", "action": "keep", "subject_kind": "record", "subject": "a" * 64,
                               "envelope": env, "at": 3})
        st.add_action_receipt({"receipt_id": "r2", "action": "agent-key-register", "subject_kind": "agent-key", "subject": "ak1",
                               "envelope": dict(env, payload="e31"), "at": 2})
        st.add_action_receipt({"receipt_id": "r3", "action": "delete", "subject_kind": "record", "subject": "a" * 64,
                               "envelope": dict(env, payload="e32"), "at": 4})
        self.assertEqual([e["payload"] for e in st.action_receipts("record", "a" * 64)], ["e30", "e32"])
        self.assertEqual([e["payload"] for e in st.action_receipts("agent-key", "ak1")], ["e31"])
        self.assertEqual(st.action_receipts("record", "b" * 64), [])


class MemoryContract(Contract, unittest.TestCase):
    def make(self):
        return storage_mod.MemoryStorage()


skip = unittest.skipIf(pg_bin_dir() is None, "no initdb/pg_ctl and no pgserver wheel: Postgres tests cannot run here")


@skip
class PostgresContract(Contract, unittest.TestCase):
    def make(self):
        return fresh_storage()

    def test_migration_010_is_applied(self):
        self.assertIn("010_agent_keys.sql", self.make().applied_migrations())


class OnPostgres:
    def make_storage(self):
        return fresh_storage()


for cls in (ak.SignedActions, ar.Receipts, ar.BundleAndVerify):
    globals()["Postgres" + cls.__name__] = skip(type("Postgres" + cls.__name__, (OnPostgres, cls), {}))
del cls  # the loop variable would otherwise be collected again as a memory test class


@skip
class PostgresKeys(ak.Keys):
    def setUp(self):
        from tests_claim import helpers as h
        self.s = h.Stack(storage=fresh_storage())


@skip
class PostgresAdminRoutes(rot.AdminRoutes):
    def setUp(self):
        from tests_claim import helpers as h
        self.s = h.Stack(storage=fresh_storage(), config_overrides={"operator_accounts": ["acct_op"]})
        self.s.auth.dev_keys.mapping[rot.OP] = "acct_op"
        self.s.core.wrap_key = rot.WRAP


if __name__ == "__main__":
    unittest.main()
