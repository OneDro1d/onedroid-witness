"""record.disclose screens the transcription of an image check (31 Dec 2026).

match.image-text keeps the full text the model read from the image in the private record's body (judgment.transcription).
record.disclose publishes that body in the clear, but its screening (W-18, screen.caller_texts) read only the strings the
caller wrote, so personal data that stood in the image and nowhere in the claim was published unscreened. README_CLAIM
promises a 422 `personal-data` for such a body. Only the local fake answers as a model here; nothing is sent."""
import json
import pathlib
import tempfile
import unittest

from claim_witness import screen, transcribe
from tests_claim import fake_models as fm
from tests_claim import helpers as h
from tests_claim import test_match_image_text as mi
from tests_claim import test_record_methods as rm
from tests_claim.helpers import claim, obj_item, request

CLAIMED = "Acme Roofing holds public liability insurance"
CLEAN = CLAIMED + "\nIssued by Example Insurance"
EMAIL = "jane.roe@example.org"
PHONE = "+48 601 234 567"


class DiscloseTranscription(rm.Base, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.fake = fm.FakeModels()
        self.addCleanup(self.fake.close)
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-disc-tr-"))
        (d / "key").write_text(self.fake.api_key)
        (d / "models.json").write_text(json.dumps(mi.MODELS))
        self.s.witness.cfg.image_text = transcribe.from_env({
            "WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(d / "key"),
            "WITNESS_IMAGE_TEXT_MODELS_FILE": str(d / "models.json")})
        self.fake.script(mi.SEED, mi.thinker)

    def sealed_image_check(self, shown):
        """A kept and sealed private check that an image showing `shown` holds CLAIMED."""
        code, out, _ = self.s.witness_call(request(claim("match.image-text", {"text": CLAIMED}), [
            obj_item("image", mi.png(shown), "image/png", "scan.png")], "private", allow_provider=True))
        self.assertEqual(code, 200, out)
        self.assertEqual(out["disclosure"]["body"]["judgment"]["transcription"], shown)
        self.keep(out)
        self.seal_all()
        return out

    def assert_refused(self, shown, rule, value):
        rec = self.sealed_image_check(shown)
        before = self.s.log_count()
        code, out = self.run_disclose(rec["record_id"], rec["disclosure"])
        self.assertEqual((code, out.get("error")), (422, "personal-data"), out)
        self.assertIn(rule, out["detail"])
        self.assertNotIn(value, json.dumps(out))  # the answer names the rule, never the value
        self.assertEqual(self.s.log_count(), before, "nothing is signed")

    def test_an_email_only_the_image_shows_is_refused(self):
        self.assert_refused(f"{CLEAN}\nContact {EMAIL}", "email", EMAIL)

    def test_a_phone_number_only_the_image_shows_is_refused(self):
        self.assert_refused(f"{CLEAN}\nPhone {PHONE}", "phone", PHONE)

    def test_a_clean_transcription_is_still_published(self):
        rec = self.sealed_image_check(CLEAN)
        code, out = self.run_disclose(rec["record_id"], rec["disclosure"])
        self.assertEqual(code, 200, out)
        p = rm.predicate(out)
        self.assertEqual(p["finding"], "disclosed")
        self.assertEqual(p["evidence"][1]["content"]["body"]["judgment"]["transcription"], CLEAN)

    def test_the_private_check_itself_is_not_refused(self):
        self.sealed_image_check(f"{CLEAN}\nContact {EMAIL}")  # asserts 200: only publishing is screened


class CallerTexts(unittest.TestCase):
    def test_the_transcription_is_read_and_the_witness_own_fields_are_not(self):
        body = {"claim": {"params": {"text": "a"}}, "judgment": {"kind": "transcription", "transcription": "shown",
                                                               "prompt_sha256": "own", "served": {"id": "own"}}}
        self.assertEqual(sorted(screen.caller_texts(body)), ["a", "shown", "text"])

    def test_a_body_without_a_readable_transcription_does_not_fail(self):
        for j in (None, [], "x", {}, {"transcription": None}, {"transcription": ""}, {"transcription": 7}):
            self.assertEqual(screen.caller_texts({"judgment": j}), [], j)


if __name__ == "__main__":
    unittest.main()
