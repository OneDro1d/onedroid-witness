"""GitHub Actions expressions are not an unfilled template (judge.supports 1.14.0).

judge.supports 1.7.0 holds back an observation whose visible text holds at least two template expressions such as
{{ stats.downloads }} (unfilled-template, test_page_not_loaded.py). A GitHub Actions workflow file is full of expressions
written ${{ github.token }} or ${{ steps.v.outputs.version }}: they are the file's real content, not a client-side template
that did not fill. On 9 Dec 2026 every judge call (6 of 6) citing an observation of a raw workflow file
(raw.githubusercontent.com/.../.github/workflows/*.yml) stopped CANNOT_WITNESS page-not-loaded with no model asked.

1.14.0: a {{ ... }} immediately preceded by "$" does not count toward unfilled-template. Two or more bare {{ ... }} still do,
exactly as in 1.7.0 to 1.13.0. No other pre-check and no prompt changes: the six prompts are 1.13.0's byte for byte.
"""
import hashlib
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge
from claim_witness import methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, payload_of, request

LOADED = {"settled_by": "network-idle", "settle_ms": 900}

# a synthetic workflow in the shape of a real one (an install check run on pushes and by hand)
WORKFLOW = """name: install-check

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  install:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - uses: actions/checkout@v4
      - id: v
        run: echo "version=$(cat VERSION)" >> "$GITHUB_OUTPUT"
      - name: Install the released script
        env:
          GH_TOKEN: ${{ github.token }}
          VERSION: ${{ steps.v.outputs.version }}
        run: |
          curl -fsSL https://example.invalid/install.sh | sh -s -- --version "$VERSION"
      - name: Report
        if: ${{ always() }}
        run: echo "ref ${{ github.ref_name }} on ${{ runner.os }}"
"""


# unit: the pure decision ----------------------------------------------------------------------------------------------

class GithubExpressions(unittest.TestCase):
    def test_github_expressions_alone_are_not_an_unfilled_template(self):
        text = "Token: ${{ github.token }}\nVersion: ${{ steps.v.outputs.version }}\nRef: ${{github.ref_name}}"
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, text))

    def test_a_workflow_file_is_not_an_unfilled_template(self):
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, WORKFLOW))
        self.assertIsNone(js.page_not_loaded({}, WORKFLOW))  # an older fetcher's capture: the text decides
        item = js.item_from_observation(WORKFLOW.encode(), None, manifest={"render": LOADED})
        self.assertIsNone(item["not_loaded"])

    def test_two_bare_expressions_are_still_an_unfilled_template(self):
        text = "Downloads\nTotal downloads: {{ stats.downloads }}\nStars: {{ name }}"
        self.assertEqual(js.page_not_loaded({"render": LOADED}, text), "unfilled-template")

    def test_one_bare_expression_beside_github_expressions_is_not_held_back(self):
        # the boundary from below: one bare expression (as a page that shows one template example) plus any number of
        # GitHub expressions is fewer than two
        text = WORKFLOW + "\n# docs: in your template write {{ name }} to show the user's name\n"
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, text))
        self.assertIsNone(js.page_not_loaded({"render": LOADED}, "{{ a }} ${{ b }} ${{ c }}"))

    def test_two_bare_expressions_beside_github_expressions_are_held_back(self):
        # the boundary from above: GitHub expressions neither add to nor hide the bare ones
        text = WORKFLOW + "\nTotal downloads: {{ stats.downloads }}\nStars: {{ stats.stars }}\n"
        self.assertEqual(js.page_not_loaded({"render": LOADED}, text), "unfilled-template")
        self.assertEqual(js.page_not_loaded({"render": LOADED}, "{{ a }} ${{ b }} {{ c }}"), "unfilled-template")

    def test_a_dollar_elsewhere_does_not_hide_a_bare_expression(self):
        # only a "$" right before the braces marks a GitHub expression
        text = "Price $ {{ price }}\nTotal: $5 {{ total }}"
        self.assertEqual(js.page_not_loaded({"render": LOADED}, text), "unfilled-template")

    def test_prepare_does_not_stop_on_a_workflow_file(self):
        item = js.item_from_observation(WORKFLOW.encode(), None, manifest={"render": LOADED})
        prep = js.prepare("The install check runs on macOS.", True, [item])
        self.assertNotEqual(prep.get("stop"), "page-not-loaded")
        self.assertNotIn("page_not_loaded", prep.get("detail") or {})


# versions -----------------------------------------------------------------------------------------------------------------

PROMPTS_1_13_0 = {  # suffix -> sha256 of the 1.13.0 file; 1.14.0 changes code only
    "": "78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3",
    "-exceptions": "565458d4e2a03fe359005cb2d4206f6a0f7cf56fb214984481b69aa07ed776af",
    "-others": "a4f3371f4c61ca29a24ff15c5ab041e4e3eb9e63688c4d0f00de8cd3861d93f0",
    "-second-question": "e3b1a49796169f01302a5a9d71165043c0b666ec628885e8926dad14a4f8a88d",
    "-shows": "4304a09668c71d63b80cb7b6e9845b6f48800ff3ff6927ce6752c53c9e85fbae",
    "-stage": "f225a26474beeb969296d573511036c25e1f8abd8a9d5e38d38a7ef2f60a2970",
}


class Versions(unittest.TestCase):
    def test_method_and_library(self):
        self.assertEqual(js.VERSION, "1.18.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.32.0")

    def test_the_prompts_are_1_13_0_byte_for_byte(self):
        d = js.PROMPT_FILE.parent
        self.assertEqual(sorted(p.name for p in d.iterdir()), sorted([f"judge.supports-1.18.0{s}.txt" for s in PROMPTS_1_13_0] + ["judge.supports-1.18.0-exception-words.txt", "judge.supports-1.18.0-contradicted-retry.txt"]))  # 1.16.0 adds one (D135), 1.18.0 one
        for suffix, sha in PROMPTS_1_13_0.items():
            p = d / f"judge.supports-1.18.0{suffix}.txt"
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha, p.name)


# integration: the record ------------------------------------------------------------------------------------------------

U = "https://raw.example/acme/indie/main/.github/workflows/install-check.yml"
STATEMENT = "The install check runs on macOS."
MODELS = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3}]


class Record(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-pnl-gha-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(MODELS))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s, self.ff, _ = stack(judge=judge.from_env(env))

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fake.close()

    def judge_over(self, body, media_type):
        self.ff.set(U, page(body, render=LOADED, media_type=media_type))
        code, obs, _ = self.s.call("POST", "/v1/observe", {"url": U, "visibility": "public"}, key="dev-key-a-0123456789abcdef")
        self.assertEqual(code, 200, obs)
        item = {"slot": "evidence", "kind": "observation", "id": obs["observation_id"]}
        code, out, _ = self.s.witness_call(request(claim("judge.supports", {}, True, STATEMENT), [item], "public"),
                                           key="dev-key-a-0123456789abcdef")
        self.assertEqual(code, 200, out)
        return payload_of(out["envelope"])["predicate"], out

    def test_a_raw_workflow_file_is_judged_not_page_not_loaded(self):
        body = WORKFLOW.encode()
        visible = fm.visible_of(body, "text/plain")
        self.fake.script("acme/judge-1", fm.answer("judged-supports", [fm.quote(0, visible, "macos-latest")]))
        p, _ = self.judge_over(body, "text/plain")
        self.assertEqual(len(self.fake.chat_requests()), 1, "the model is asked")
        self.assertNotEqual(p["reason"], "page-not-loaded")
        self.assertNotIn("page_not_loaded", p["detail"])
        self.assertEqual(p["method"]["version"], "1.18.0")

    def test_a_bare_template_page_is_still_page_not_loaded(self):
        html = (b"<html><body><h1>Downloads</h1><p>Total downloads: {{ stats.downloads }}</p>"
                b"<p>Stars: {{ stats.stars }}</p><p>Token: ${{ github.token }}</p></body></html>")
        p, _ = self.judge_over(html, "text/html")
        self.assertEqual((p["outcome"], p["reason"]), ("CANNOT_WITNESS", "page-not-loaded"))
        self.assertEqual(p["detail"]["page_not_loaded"], [{"source": 0, "why": "unfilled-template"}])
        self.assertEqual(self.fake.chat_requests(), [])


if __name__ == "__main__":
    unittest.main()
