"""Only an HTML page can be an unfilled template; the judge.supports limits text is true for decision models (1.14.0).

1. unfilled-template (judge.supports 1.7.0, test_page_not_loaded.py) exists for a RENDERED page whose script never filled
   its {{ stats.downloads }}. In a raw text file (text/plain, application/json, a Helm or Jinja template, a workflow file) a
   template expression is the file's content. 1.14.0 reads the media type of the observation's response body (the manifest's
   files entry "response.body", observation.from_capture) and counts template expressions only when it is HTML
   (canon.is_html, as match.text does). No media type at all (no manifest, no files entry, an older fetcher's entry without
   one) keeps the 1.7.0 to 1.13.0 behaviour: the text decides, so nothing held back before silently stops being held back.
   settle-deadline and loading-placeholder do not change.
2. The published limits said "A language model's reading ... kept only with exact quotes the witness verified": false for a
   decision model, which writes no text and gives no quotes (judge_supports docstring item 7, decision_run); its choice counts
   only when its confidence is at least DECISION_THRESHOLD. The limits now say both.
"""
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
DEADLINE = {"settled_by": "deadline", "settle_ms": 10000}

# 1.17.0 (test_contradicted_check_off): 1.14.0's text again; 1.15.0's "a contradiction stands only when a reader model
# quotes the passage" does not hold while the contradicted check is off (the default)
LIMITS = ("A language model's reading of the visible text of the evidence. A chat model's reading is kept only with exact "
          "quotes the witness verified; a decision model gives no quotes, and its choice counts only at 80% confidence or "
          "more. It is not proof that the statement is true, and another model may read the evidence differently.")


def manifest(media_type, render=LOADED):
    """An observation manifest (the §2.3 predicate shape) whose response.body has this media type."""
    return {"render": render, "files": [
        {"name": "capture.wacz", "sha256": "00" * 32, "size": 1, "media_type": "application/wacz"},
        {"name": "response.body", "sha256": "11" * 32, "size": 1, "media_type": media_type},
        {"name": "text.canonical.txt", "sha256": "22" * 32, "size": 1, "media_type": "text/plain; charset=utf-8"}]}


THREE_BARE = "Settings\nname: {{ x }}\nport: {{ port }}\nhost: {{ host_name }}"
TWO_BARE = "Downloads\nTotal downloads: {{ stats.downloads }}\nThis week: {{ stats.downloads }}"
GITHUB_ONLY = "Token: ${{ github.token }}\nVersion: ${{ steps.v.outputs.version }}\nRef: ${{ github.ref_name }}"


# unit: the pure decision ----------------------------------------------------------------------------------------------

class MediaType(unittest.TestCase):
    def test_a_text_plain_page_with_three_bare_expressions_is_not_held_back(self):
        self.assertIsNone(js.page_not_loaded(manifest("text/plain"), THREE_BARE))
        self.assertIsNone(js.page_not_loaded(manifest("text/plain; charset=utf-8"), THREE_BARE))

    def test_application_json_with_two_bare_expressions_is_not_held_back(self):
        self.assertIsNone(js.page_not_loaded(manifest("application/json"), '{"a": "{{ x }}", "b": "{{ x }}"}'))

    def test_other_non_html_types_are_not_held_back(self):
        for mt in ("text/x-yaml", "application/yaml", "text/markdown", "application/octet-stream"):
            with self.subTest(media_type=mt):
                self.assertIsNone(js.page_not_loaded(manifest(mt), TWO_BARE))

    def test_an_html_page_with_two_bare_expressions_is_held_back_as_before(self):
        for mt in ("text/html", "text/html; charset=utf-8", "TEXT/HTML", "application/xhtml+xml"):
            with self.subTest(media_type=mt):
                self.assertEqual(js.page_not_loaded(manifest(mt), TWO_BARE), "unfilled-template")

    def test_an_html_page_with_only_github_expressions_is_not_held_back(self):
        self.assertIsNone(js.page_not_loaded(manifest("text/html"), GITHUB_ONLY))

    def test_no_media_type_keeps_todays_behaviour(self):
        # an older fetcher, a manifest without files, no manifest at all: the text decides, as in 1.7.0 to 1.13.0
        no_media = {"render": LOADED, "files": [{"name": "response.body", "sha256": "11" * 32, "size": 1}]}
        other_files_only = {"render": LOADED, "files": [{"name": "transcript.txt", "sha256": "11" * 32, "size": 1,
                                                         "media_type": "text/plain"}]}
        for m in (no_media, other_files_only, {"render": LOADED}, {}, None, manifest(None), manifest("")):
            with self.subTest(manifest=m):
                self.assertEqual(js.page_not_loaded(m, TWO_BARE), "unfilled-template")

    def test_settle_deadline_and_loading_placeholder_are_unchanged(self):
        self.assertEqual(js.page_not_loaded(manifest("text/plain", render=DEADLINE), THREE_BARE), "settle-deadline")
        self.assertEqual(js.page_not_loaded(manifest("text/plain"), "Loading..."), "loading-placeholder")
        self.assertEqual(js.page_not_loaded(manifest("application/json"), "Please wait"), "loading-placeholder")

    def test_item_from_observation_and_prepare_judge_a_text_file(self):
        item = js.item_from_observation(THREE_BARE.encode(), None, manifest=manifest("text/plain"))
        self.assertIsNone(item["not_loaded"])
        prep = js.prepare("The service listens on a port.", True, [item])
        self.assertNotEqual(prep.get("stop"), "page-not-loaded")
        self.assertNotIn("page_not_loaded", prep.get("detail") or {})
        html = js.item_from_observation(TWO_BARE.encode(), None, manifest=manifest("text/html"))
        self.assertEqual(html["not_loaded"], "unfilled-template")
        self.assertEqual(js.prepare("Downloads are shown.", True, [html]).get("stop"), "page-not-loaded")


# the published limits ---------------------------------------------------------------------------------------------------

class Limits(unittest.TestCase):
    def test_the_limits_text_is_true_for_chat_and_decision_models(self):
        self.assertEqual(methods.get("judge.supports").limits, LIMITS)

    def test_the_threshold_in_the_text_is_the_codes(self):
        self.assertIn(f"{round(js.DECISION_THRESHOLD * 100)}% confidence", methods.get("judge.supports").limits)

    def test_the_limits_text_is_short(self):
        self.assertLessEqual(len(methods.get("judge.supports").limits), 400)


# integration: the record ------------------------------------------------------------------------------------------------

U = "https://raw.example/acme/charts/main/templates/configmap.yaml"
STATEMENT = "The config map sets the region eu-central-1."
MODELS = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3}]
TEMPLATE_FILE = """apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ release_name }}
  namespace: {{ namespace }}
data:
  replicas: "{{ replica_count }}"
  region: eu-central-1
"""


class Record(unittest.TestCase):
    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-pnl-media-"))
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

    def test_a_text_plain_template_file_goes_on_to_the_model(self):
        body = TEMPLATE_FILE.encode()
        visible = fm.visible_of(body, "text/plain")
        self.fake.script("acme/judge-1", fm.answer("judged-supports", [fm.quote(0, visible, "region: eu-central-1")]))
        p, _ = self.judge_over(body, "text/plain")
        self.assertEqual(len(self.fake.chat_requests()), 1, "the model is asked")
        self.assertNotEqual(p["reason"], "page-not-loaded")
        self.assertNotIn("page_not_loaded", p["detail"])
        self.assertEqual(p["method"]["version"], "1.17.0")
        self.assertEqual(p["limits"], LIMITS)

    def test_the_same_text_served_as_html_is_still_page_not_loaded(self):
        html = ("<html><body><pre>" + TEMPLATE_FILE + "</pre></body></html>").encode()
        p, _ = self.judge_over(html, "text/html")
        self.assertEqual((p["outcome"], p["reason"]), ("CANNOT_WITNESS", "page-not-loaded"))
        self.assertEqual(p["detail"]["page_not_loaded"], [{"source": 0, "why": "unfilled-template"}])
        self.assertEqual(self.fake.chat_requests(), [])


if __name__ == "__main__":
    unittest.main()
