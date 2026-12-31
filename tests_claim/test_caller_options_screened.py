"""The caller's words outside the claim: options.writer, options.claim_source and an evidence item's media_type (31 Dec 2026).

Found by trilix's gate of #97: an email in one of these three was signed into a public record unscreened, by a public check and
by record.disclose. Found next to it: options_used is in the open envelope of a PRIVATE record, so claim_source (the address or
the hash of the private document) and the writer's free text stood there for anybody who has the record id. Now they are
screened wherever they become public, and a private record keeps them in its body only. Local fake models, made-up data."""
import json
import pathlib
import tempfile
import unittest

from claim_witness import judge, screen
from tests_claim import helpers as h
from tests_claim import test_judge_api as ja
from tests_claim import test_record_methods as rm
from tests_claim.helpers import claim, obj_item, request

EMAIL = "jane.roe@example.org"
URL = "https://example.org/warranty"
BAD = {"claim_source.url": {"claim_source": {"url": f"https://example.org/p?contact={EMAIL}"}},
       "writer.model": {"writer": {"vendor": "acme-writer", "model": EMAIL}},
       "writer.vendor": {"writer": {"vendor": EMAIL}}}
MODEL_IDS = ("anthropic/claude-opus-4-5-20251101", "claude-haiku-4-5-20251001", "openai/gpt-5.6-terra", "acme/writer-4-2026-11-01",
             "anthropic/claude-opus-5.5", "bytedance-seed/seed-2.0-mini-2026-11-01")


class PublicCheck(ja.Base):
    def test_an_email_in_an_option_is_refused_and_nothing_is_signed(self):
        for name, options in BAD.items():
            with self.subTest(name):
                self.script(ja.supports())
                before = self.s.log_count()
                code, out, _ = self.s.witness_call(ja.judge_request(**options))
                self.assertEqual((code, out.get("error")), (422, "personal-data"), name)
                self.assertNotIn("jane.roe", json.dumps(out))
                self.assertEqual(self.s.log_count(), before)

    def test_an_email_in_the_media_type_is_refused(self):
        code, out, _ = self.s.witness_call(request(claim("quote.in-source", {"quote": "two words"}), [
            obj_item("source", b"two words here", f"text/plain; x={EMAIL}")], "public"))
        self.assertEqual((code, out.get("error")), (422, "personal-data"), str(out)[:300])

    def test_honest_options_pass_and_are_recorded(self):
        for model in MODEL_IDS:
            with self.subTest(model):
                self.script(ja.supports())
                p, _ = self.pred(ja.judge_request(writer={"vendor": "acme-writer", "model": model}, claim_source={"url": URL}))
                self.assertEqual(p["options_used"]["writer"]["model"], model)
                self.assertEqual(p["options_used"]["claim_source"], {"url": URL})


class PrivateEnvelope(ja.Base):
    def private(self, **options):
        self.script(ja.supports())
        out = self.ok(ja.judge_request(visibility="private", allow_provider=True, **options))
        return h.payload_of(out["envelope"])["predicate"], out["disclosure"]["body"], h.payload_bytes(out["envelope"]).decode()

    def test_the_open_envelope_holds_neither_and_the_body_holds_both(self):
        p, body, raw = self.private(claim_source={"url": URL}, writer={"vendor": "acme-writer", "model": "acme/secret-model"})
        for word in (URL, "example.org", "acme-writer", "secret-model"):
            self.assertNotIn(word, raw)
        self.assertEqual(sorted(p["options_used"]), ["accept_untrusted", "allow_provider", "models"])
        self.assertEqual(body["options_used"]["claim_source"], {"url": URL})
        self.assertEqual(body["options_used"]["writer"]["model"], "acme/secret-model")

    def test_the_hash_of_the_private_document_is_not_open(self):
        sha = h.sha(ja.PAGE)
        _, body, raw = self.private(claim_source={"sha256": sha})
        self.assertNotIn(sha, raw)
        self.assertEqual(body["options_used"]["claim_source"], {"sha256": sha})

    def test_a_private_check_is_not_screened(self):
        for name, options in BAD.items():
            with self.subTest(name):
                _, _, raw = self.private(**options)  # asserts 200
                self.assertNotIn("jane.roe", raw)


class Disclose(rm.Base, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.fake = ja.fm.FakeModels()
        self.addCleanup(self.fake.close)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-opts-"))
        (d / "key").write_text(self.fake.api_key)
        (d / "models.json").write_text(json.dumps(ja.MODELS))
        self.s.witness.cfg.judge = judge.from_env({"WITNESS_JUDGE_BASE_URL": self.fake.base_url,
                                                   "WITNESS_JUDGE_API_KEY_FILE": str(d / "key"),
                                                   "WITNESS_JUDGE_MODELS_FILE": str(d / "models.json")})
        self.fake.script(ja.MODELS[0]["id"], ja.supports())

    def publish(self, body):
        code, out, _ = self.s.witness_call(body)
        self.assertEqual(code, 200, str(out)[:300])
        self.keep(out)
        self.seal_all()
        return self.run_disclose(out["record_id"], out["disclosure"])

    def test_an_email_in_an_option_or_a_media_type_is_refused(self):
        cases = {n: ja.judge_request(visibility="private", allow_provider=True, **o) for n, o in BAD.items()}
        cases["media_type"] = request(claim("quote.in-source", {"quote": "two words"}), [
            obj_item("source", b"two words here", f"text/plain; x={EMAIL}")], "private")
        for name, body in cases.items():
            with self.subTest(name):
                code, out = self.publish(body)
                self.assertEqual((code, out.get("error")), (422, "personal-data"), name)
                self.assertNotIn("jane.roe", json.dumps(out))

    def test_honest_options_are_published(self):
        code, out = self.publish(ja.judge_request(visibility="private", allow_provider=True, claim_source={"url": URL},
                                                  writer={"vendor": "acme-writer", "model": MODEL_IDS[0]}))
        self.assertEqual(code, 200, str(out)[:300])
        self.assertEqual(rm.predicate(out)["evidence"][1]["content"]["body"]["options_used"]["claim_source"], {"url": URL})

    def test_the_refusal_speaks_of_the_record_to_publish(self):
        """It used to advise "Submit it as private", but the record is private already (trilix's gate of #97)."""
        code, out = self.publish(ja.judge_request(visibility="private", allow_provider=True, **BAD["writer.model"]))
        self.assertEqual(code, 422)
        self.assertNotIn("Submit it as private", out["detail"])
        self.assertIn("stays private", out["detail"])
        self.assertIn("rules: email", out["detail"])


class OptionTexts(unittest.TestCase):
    def test_a_release_date_in_a_model_id_is_no_phone_but_a_phone_is(self):
        for m in MODEL_IDS:
            self.assertEqual([x for t in screen.option_texts({"writer": {"vendor": "v", "model": m}}) for x in screen.personal_data_hits(t)], [], m)
        for m in ("601-234-567", "acme/601234567", "acme/+48 601 234 567"):
            hits = [x for t in screen.option_texts({"writer": {"vendor": "v", "model": m}}) for x in screen.personal_data_hits(t)]
            self.assertIn("phone", hits, m)

    def test_odd_shapes_do_not_fail(self):
        for o in (None, [], {}, {"writer": None, "claim_source": None}, {"writer": "x", "claim_source": 7}, {"claim_source": {"sha256": "ab"}}):
            self.assertEqual(screen.option_texts(o), [], o)


if __name__ == "__main__":
    unittest.main()
