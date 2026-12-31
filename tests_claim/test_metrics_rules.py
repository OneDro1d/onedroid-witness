"""k8s/claim-metrics-*.yaml: dev and prod are the same but for the namespace, and every series an alert reads exists."""
import pathlib
import re
import unittest

from claim_witness import metrics
from tests_claim import test_metrics as tm

K8S = pathlib.Path(__file__).resolve().parent.parent / "k8s"


def rules(env):
    """{alert: its text} of one file; the files are plain enough to be read without a YAML package."""
    text = (K8S / f"claim-metrics-{env}.yaml").read_text()
    parts = re.split(r"(?m)^ +- alert: (\w+)$", text)
    return dict(zip(parts[1::2], parts[2::2]))


class Rules(tm.Base, unittest.TestCase):
    def test_every_alert_carries_its_namespace(self):
        """The cluster's Alertmanager gives a receiver only the alerts with its namespace, and sum() or absent(x == 1) drop it."""
        for env in ("dev", "prod"):
            got = rules(env)
            self.assertGreaterEqual(len(got), 15)
            for name, text in got.items():
                labels = re.search(r"labels: \{(.*)\}", text).group(1).split(", ")
                self.assertIn(f"namespace: witness-{env}", labels, name)
                self.assertIn("component: claim-witness", labels, name)

    def test_an_api_that_takes_no_requests_has_a_rule(self):
        """/metrics has a port and a thread of its own, so `up` says only that the process lives."""
        text = rules("prod")["ClaimWitnessNotReady"]
        self.assertIn('kube_pod_container_status_ready{namespace="witness-prod", pod=~"claim-witness-.*", container="api"}', text)
        self.assertIn("for: 5m", text)
        self.assertIn("severity: critical", text)

    def test_a_missing_number_is_told_for_every_number_an_alert_reads(self):
        got = rules("prod")
        missing = got.pop("ClaimWitnessNumbersMissing")
        names = {n for text in got.values() for n in re.findall(r"(?:claim_witness|kube_pod)_[a-z_]+", text)}
        names.discard("kube_pod_container_status_restarts_total")  # the same exporter as the readiness
        for n in names:
            self.assertIn(f"absent({n}{{", missing)

    def test_an_owners_chain_given_up_is_told(self):
        self.assertIn("claim_witness_owner_chains_failed", rules("prod")["ClaimWitnessGaveUp"])

    def test_errors_are_read_from_the_counter_that_starts_at_0(self):
        self.assertEqual(re.findall(r"claim_witness_[a-z_]+", rules("prod")["ClaimWitnessAnswersErrors"]), ["claim_witness_server_errors_total"])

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
