"""D122 PR 2 (brief BRIEF-d122-pr2-green.md, "Also in the PR"): the dev deploy carries the cascade's models.
1. k8s/claim-witness-judge-cascade.json holds the measured D119/D120 cascade (ConfigMap claim-witness-judge-cascade, key
   cascade.json, is made from it: k8s/claim-dev.yaml holds names only and no ConfigMap, test_deploy_files);
2. k8s/claim-dev.yaml mounts that ConfigMap optional into the api container, and WITNESS_JUDGE_CASCADE_FILE points at it;
3. the witness accepts that file (judge.load_cascade), and an absent one is "not configured"."""
import json
import re
import unittest

from claim_witness import judge
from tests_claim import helpers as h

CASCADE = {"stage1": ["nace-ai/drex-max", "perplexity/pplx-decider-v1.2", "morph/reflex"], "stage2": "openai/gpt-5.6-terra",
           "stage3": "anthropic/claude-opus-5.5"}
MOUNT = "/etc/claim-witness/judge-cascade"
FILE = h.ROOT / "k8s" / "claim-witness-judge-cascade.json"


def manifest():
    return (h.ROOT / "k8s" / "claim-dev.yaml").read_text()


class DevManifestNamesTheCascade(unittest.TestCase):
    def test_the_cascade_file_is_the_measured_cascade(self):
        self.assertEqual(json.loads(FILE.read_text()), CASCADE)

    def test_the_configmap_is_mounted_optional_and_named_by_the_env(self):
        text = manifest()
        self.assertIn("- {name: WITNESS_JUDGE_CASCADE_FILE, value: %s/cascade.json}" % MOUNT, text)
        self.assertIn("- {name: judge-cascade, mountPath: %s, readOnly: true}" % MOUNT, text)
        vol = re.search(r"- name: judge-cascade[^\n]*\n          configMap:\n            name: claim-witness-judge-cascade\n"
                        r"            optional: true\n            items:\n              - \{key: cascade.json, path: cascade.json\}",
                        text)
        self.assertIsNotNone(vol)
        self.assertIn("claim-witness-judge-cascade.json", text)  # the manifest says where the ConfigMap comes from

    def test_the_readme_says_how_to_make_the_configmap(self):
        readme = (h.ROOT / "README_CLAIM.md").read_text()
        self.assertIn("create configmap claim-witness-judge-cascade", readme)
        self.assertIn("--from-file=cascade.json=k8s/claim-witness-judge-cascade.json", readme)

    def test_the_witness_accepts_the_file(self):
        c = judge.load_cascade(str(FILE))
        self.assertEqual([m.id for m in c["stage1"]], CASCADE["stage1"])
        self.assertEqual({m.kind for m in c["stage1"]}, {"decision"})
        self.assertEqual((c["stage2"].id, c["stage2"].kind, c["stage3"].id, c["stage3"].kind),
                         (CASCADE["stage2"], "chat", CASCADE["stage3"], "chat"))

    def test_an_absent_file_is_not_configured(self):
        self.assertIsNone(judge.cascade_from_env({"WITNESS_JUDGE_CASCADE_FILE": "/nonexistent/cascade.json"}))
        self.assertIsNone(judge.cascade_from_env({}))


if __name__ == "__main__":
    unittest.main()
