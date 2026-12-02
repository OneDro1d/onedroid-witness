"""D122 PR 1, trilix's two conditions on "no built-in check model" (e13bc97e):
1. the dev manifest sets WITNESS_JUDGE_CHECK_MODEL to google/gemma-4-31b-it, next to the other judge settings;
2. the witness says at start-up when no exception check is configured (and which model when one is)."""
import unittest

from claim_witness import judge
from tests_claim import helpers as h

CHECK = "google/gemma-4-31b-it"


class DevManifestNamesTheCheckModel(unittest.TestCase):
    def test_claim_dev_sets_the_check_model(self):
        text = (h.ROOT / "k8s" / "claim-dev.yaml").read_text()
        self.assertIn('- {name: WITNESS_JUDGE_CHECK_MODEL, value: "%s"}' % CHECK, text)

    def test_the_manifest_value_is_an_accepted_check_model(self):
        spec = judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": CHECK})
        self.assertEqual(spec.id, CHECK)


class StartLine(unittest.TestCase):
    def test_unset_says_no_exception_check(self):
        self.assertEqual(judge.check_model_line(None), "claim-witness: judge.supports: no exception check configured")

    def test_set_names_the_model(self):
        spec = judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": CHECK})
        self.assertEqual(judge.check_model_line(spec), "claim-witness: judge.supports: exception check " + CHECK)

    def test_start_prints_it(self):
        src = (h.ROOT / "claim_witness" / "__main__.py").read_text()
        self.assertIn("judge.check_model_line(", src)


if __name__ == "__main__":
    unittest.main()
