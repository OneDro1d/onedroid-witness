"""The numbers of /metrics on real Postgres (README decision 283): the same tests, and a connection of their own, so that a slow
query of a request, which holds the storage lock, does not make the service look down."""
import threading
import unittest

from tests_claim import test_keep_pg as kp
from tests_claim import test_metrics as tm

setUpModule, tearDownModule = kp.setUpModule, kp.tearDownModule


class OnPostgres:
    def make_storage(self):
        if kp.PG is None:
            self.skipTest("no Postgres here")
        return kp.fresh_storage()


class Sealing(OnPostgres, tm.Sealing):
    pass


class Swallowed(OnPostgres, tm.Swallowed):
    pass


class OwnConnection(OnPostgres, tm.Base, unittest.TestCase):
    def test_the_numbers_come_while_a_request_holds_the_storage(self):
        self.check()
        held, go = threading.Event(), threading.Event()

        def hold():
            with self.s.storage.lock:
                held.set()
                go.wait(20)
        t = threading.Thread(target=hold, daemon=True)
        t.start()
        try:
            self.assertTrue(held.wait(5))
            self.assertEqual(self.value("claim_witness_database_up"), 1)
            self.assertGreaterEqual(self.value("claim_witness_oldest_unsealed_age_seconds"), 0)
        finally:
            go.set()
            t.join(5)

    def test_a_lost_connection_is_opened_again(self):
        self.assertEqual(self.value("claim_witness_database_up"), 1)
        self.s.storage.watch_conn.close()
        self.assertEqual(self.value("claim_witness_database_up"), 1)


if __name__ == "__main__":
    unittest.main()
