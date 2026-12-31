"""k8s/claim-metrics-*.yaml: dev and prod are the same but for the namespace, and every series an alert reads exists."""
import pathlib
import re
import unittest

from claim_witness import metrics
from tests_claim import test_metrics as tm

K8S = pathlib.Path(__file__).resolve().parent.parent / "k8s"


class Rules(tm.Base, unittest.TestCase):
    def test_dev_and_prod_differ_in_the_namespace_only(self):
        dev, prod = ((K8S / f"claim-metrics-{e}.yaml").read_text() for e in ("dev", "prod"))
        self.assertEqual(dev.replace("witness-dev", "witness-prod"), prod)

    def test_the_network_rule_is_for_prod_only(self):
        for env in ("dev", "prod"):
            self.assertNotIn("NetworkPolicy", (K8S / f"claim-metrics-{env}.yaml").read_text())
        self.assertIn("namespace: witness-prod", (K8S / "claim-metrics-network-prod.yaml").read_text())
        self.assertFalse((K8S / "claim-metrics-network-dev.yaml").exists())

    def test_every_series_and_loop_an_alert_reads_is_served(self):
        text = (K8S / "claim-metrics-prod.yaml").read_text()
        served = self.s.witness.metrics.render(self.s.witness)
        names = set(re.findall(r"claim_witness_[a-z_]+", text))
        self.assertGreaterEqual(len(names), 7)
        for name in names:
            self.assertIn(f"# TYPE {name} ", served)
        for loop in metrics.LOOPS:
            self.assertIn(f'claim_witness_loop_failures_total{{loop="{loop}"}} 0', served)


if __name__ == "__main__":
    unittest.main()
