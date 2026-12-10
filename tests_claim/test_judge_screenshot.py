"""Give the judge the screenshot (brief witness-render-video-2026-12-04, part 3; judge.supports 1.8.0).

With options.screenshot: true, judge.supports sends each observation's screenshot.png (its top SCREENSHOT_MAX_ROWS rows, cut
without re-encoding the pixels: judge_supports.screenshot_for_model) beside the text to every chat model the models file marks
"images": true, under the same consent rule as the text (a private claim needs options.allow_provider). Quotes are still
verified against the visible text only (VR-7). The record says what was sent and which models saw it:
judgment.screenshot {items: [{source, sha256, rows}], models: [ids]}, and options_used.screenshot: true. Without the option the
request and the record are exactly 1.7.0's.
"""
import base64
import hashlib
import json
import pathlib
import struct
import tempfile
import unittest
import zlib

from claim_witness import judge
from claim_witness import methods
from claim_witness.methods import judge_supports as js
from tests_claim import fake_models as fm
from tests_claim.fakefetch import page, stack
from tests_claim.helpers import claim, obj_item, payload_of, request


def _chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def make_png(width, height, interlace=0, color=6):
    """An RGBA (color 6) or RGB (color 2) 8-bit PNG whose rows use every filter type in turn (0..4), row y filled with y."""
    bpp = 4 if color == 6 else 3
    raw = b"".join(bytes([y % 5]) + bytes([y % 256]) * (width * bpp) for y in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color, 0, 0, interlace)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def png_of(width, height, depth, color, raw_rows):
    """A PNG whose IHDR says width x height at `depth` and `color`, holding `raw_rows` RGB-sized rows (trilix's review of #33):
    the shapes screenshot_for_model must refuse to cut."""
    raw = b"".join(bytes([0]) + bytes([y % 256]) * (width * 3) for y in range(raw_rows))
    ihdr = struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def png_rows(png):
    """(width, height, decompressed scanlines) of a PNG made by make_png or cut by screenshot_for_model."""
    pos, idat, w, h = 8, b"", None, None
    while pos < len(png):
        n = struct.unpack(">I", png[pos:pos + 4])[0]
        kind, data = png[pos + 4:pos + 8], png[pos + 8:pos + 8 + n]
        crc = struct.unpack(">I", png[pos + 8 + n:pos + 12 + n])[0]
        assert crc == zlib.crc32(kind + data) & 0xFFFFFFFF, kind
        if kind == b"IHDR":
            w, h = struct.unpack(">II", data[:8])
        elif kind == b"IDAT":
            idat += data
        pos += 12 + n
    return w, h, zlib.decompress(idat)


# unit -----------------------------------------------------------------------------------------------------------------

class Crop(unittest.TestCase):
    def test_a_short_screenshot_is_sent_whole(self):
        png = make_png(8, 20)
        out, rows = js.screenshot_for_model(png)
        self.assertEqual((out, rows), (png, 20))

    def test_a_tall_screenshot_is_cut_to_its_top_rows_exactly(self):
        png = make_png(8, js.SCREENSHOT_MAX_ROWS + 37)
        out, rows = js.screenshot_for_model(png)
        self.assertEqual(rows, js.SCREENSHOT_MAX_ROWS)
        w, h, data = png_rows(out)
        _, _, full = png_rows(png)
        self.assertEqual((w, h), (8, js.SCREENSHOT_MAX_ROWS))
        self.assertEqual(data, full[:js.SCREENSHOT_MAX_ROWS * (1 + 8 * 4)])  # the same scanlines, filters and all

    def test_rgb_too(self):
        out, rows = js.screenshot_for_model(make_png(5, js.SCREENSHOT_MAX_ROWS + 1, color=2))
        self.assertEqual(png_rows(out)[1], js.SCREENSHOT_MAX_ROWS)

    def test_what_cannot_be_cut_safely_is_not_sent(self):
        self.assertIsNone(js.screenshot_for_model(make_png(8, js.SCREENSHOT_MAX_ROWS + 5, interlace=1)))
        self.assertIsNone(js.screenshot_for_model(b"\x89PNG\r\n\x1a\nOCR:not a real png"))
        self.assertIsNone(js.screenshot_for_model(b""))
        self.assertIsNone(js.screenshot_for_model(None))

    def test_max_rows(self):
        self.assertEqual(js.SCREENSHOT_MAX_ROWS, 2000)

    # trilix's review of #33: mutants S4, S5, S7 and S8 survived the tests above

    def test_a_tall_palette_or_grey_screenshot_is_not_cut(self):
        # S4: without the colour-type check a palette or greyscale stream would be cut with an RGB stride
        for color in (0, 3, 4):
            self.assertIsNone(js.screenshot_for_model(png_of(8, js.SCREENSHOT_MAX_ROWS + 5, 8, color,
                                                             js.SCREENSHOT_MAX_ROWS + 5)), color)

    def test_a_tall_16_bit_screenshot_is_not_cut(self):
        # S5: without the depth check a 16-bit stream (twice the bytes per row) would be cut at the wrong row
        self.assertIsNone(js.screenshot_for_model(png_of(8, js.SCREENSHOT_MAX_ROWS + 5, 16, 2, 2 * js.SCREENSHOT_MAX_ROWS + 10)))

    def test_a_chunk_whose_crc_does_not_match_is_not_sent(self):
        # S7: a damaged file is not sent, even when its data would decode
        png = bytearray(make_png(8, js.SCREENSHOT_MAX_ROWS + 5))
        png[8 + 8 + 13] ^= 0xFF  # the first byte of IHDR's CRC; the data is untouched
        self.assertIsNone(js.screenshot_for_model(bytes(png)))

    def test_a_stream_shorter_than_its_header_says_is_not_cut(self):
        # S8: a stream with fewer rows than its IHDR says would give a PNG that claims SCREENSHOT_MAX_ROWS rows
        self.assertIsNone(js.screenshot_for_model(png_of(8, js.SCREENSHOT_MAX_ROWS + 5, 8, 2, 10)))


class ModelsFile(unittest.TestCase):
    def _load(self, entries):
        d = pathlib.Path(tempfile.mkdtemp(prefix="cw-img-"))
        (d / "m.json").write_text(json.dumps(entries))
        return judge.load_models(str(d / "m.json"))

    def test_images_flag(self):
        ms = self._load([{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3, "images": True},
                         {"id": "beta/judge-2", "vendor": "beta", "price_factor": 1, "timeout": 3}])
        self.assertEqual([m.images for m in ms], [True, False])
        self.assertTrue(ms[0].for_run().images)

    def test_images_must_be_true_and_chat(self):
        with self.assertRaises(ValueError):
            self._load([{"id": "a/b", "vendor": "a", "price_factor": 1, "timeout": 3, "images": "yes"}])
        with self.assertRaises(ValueError):
            self._load([{"id": "a/b", "vendor": "a", "price_factor": 1, "timeout": 3, "kind": "decision", "images": True}])


class Request(unittest.TestCase):
    def test_images_become_image_parts_after_the_text(self):
        be = judge.Backend.__new__(judge.Backend)
        body = be.chat_body(judge.ModelSpec("a/b", "a", 1, 3), "SYS", "USER", 100, images=[b"\x89PNGabc"])
        self.assertEqual(body["messages"][1]["content"], [
            {"type": "text", "text": "USER"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(b"\x89PNGabc").decode()}}])

    def test_without_images_the_body_is_as_before(self):
        be = judge.Backend.__new__(judge.Backend)
        body = be.chat_body(judge.ModelSpec("a/b", "a", 1, 3), "SYS", "USER", 100)
        self.assertEqual(body, {"model": "a/b", "messages": [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}],
                                "temperature": 0, "max_tokens": 100})


# integration ------------------------------------------------------------------------------------------------------------

U = "https://stats.example/widget"
STATEMENT = "The widget has 48213 downloads."
HTML = b"<html><body><h1>Downloads</h1><p>Total downloads: 48213</p></body></html>"
VISIBLE = "Downloads\nTotal downloads: 48213"
LOADED = {"settled_by": "network-idle", "settle_ms": 900}
KEY = "dev-key-a-0123456789abcdef"


class _Witness(unittest.TestCase):
    """A witness over the fake fetcher and fake models, with `models` as its models file (no tests of its own)."""
    models = [{"id": "acme/judge-1", "vendor": "acme", "price_factor": 1, "timeout": 3, "images": True},
              {"id": "beta/judge-2", "vendor": "beta", "price_factor": 1, "timeout": 3}]

    def setUp(self):
        self.fake = fm.FakeModels()
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-shot-"))
        (self.dir / "key").write_text(self.fake.api_key)
        (self.dir / "models.json").write_text(json.dumps(self.models))
        env = {"WITNESS_JUDGE_BASE_URL": self.fake.base_url, "WITNESS_JUDGE_API_KEY_FILE": str(self.dir / "key"),
               "WITNESS_JUDGE_MODELS_FILE": str(self.dir / "models.json")}
        self.s, self.ff, _ = stack(judge=judge.from_env(env))
        self.png = make_png(16, js.SCREENSHOT_MAX_ROWS + 300)
        self.ff.set(U, page(HTML, render=LOADED, screenshot=self.png))
        for mid in ("acme/judge-1", "beta/judge-2"):
            self.fake.script(mid, fm.answer("judged-supports", [fm.quote(0, VISIBLE, "Total downloads: 48213")]))

    def tearDown(self):
        self.s.close()
        self.ff.close()
        self.fake.close()

    def observe(self):
        code, obs, _ = self.s.call("POST", "/v1/observe", {"url": U, "visibility": "public"}, key=KEY)
        self.assertEqual(code, 200, obs)
        return {"slot": "evidence", "kind": "observation", "id": obs["observation_id"]}

    def call(self, items, visibility="public", **opts):
        return self.s.witness_call(request(claim("judge.supports", {}, True, STATEMENT), items, visibility, **opts), key=KEY)

    @staticmethod
    def images_in(req):
        content = req["body"]["messages"][1]["content"]
        return [] if isinstance(content, str) else [p["image_url"]["url"] for p in content if p["type"] == "image_url"]


class RecordNoImageModel(_Witness):
    """trilix's review of #33 (mutant S3): a witness whose models file marks no model "images" (the likely first state on dev
    and prod) sends no screenshot, and the record says nothing was sent: no items, no models."""
    models = [{"id": "beta/judge-2", "vendor": "beta", "price_factor": 1, "timeout": 3}]

    def test_no_model_marked_images_sends_nothing_and_the_record_says_nothing_was_sent(self):
        code, out, _ = self.call([self.observe()], screenshot=True)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["judgment"]["screenshot"], {"items": [], "models": []})
        self.assertEqual(self.images_in(self.fake.chat_requests()[0]), [])


class Record(_Witness):
    def test_the_image_model_sees_the_screenshot_and_the_record_says_so(self):
        code, out, _ = self.call([self.observe()], screenshot=True, models={"count": 2})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        crop, rows = js.screenshot_for_model(self.png)
        by_model = {r["body"]["model"]: r for r in self.fake.chat_requests()}
        self.assertEqual(self.images_in(by_model["acme/judge-1"]), ["data:image/png;base64," + base64.b64encode(crop).decode()])
        self.assertEqual(self.images_in(by_model["beta/judge-2"]), [], "a model not marked images gets the text only")
        self.assertEqual(p["judgment"]["screenshot"], {"items": [{"source": 0, "sha256": hashlib.sha256(crop).hexdigest(),
                                                                  "rows": rows}], "models": ["acme/judge-1"]})
        self.assertIs(p["options_used"]["screenshot"], True)
        self.assertEqual(p["method"]["version"], "1.16.0")
        self.assertEqual(p["outcome"], "SUPPORTED")  # quotes are still verified against the text

    def test_without_the_option_nothing_changes(self):
        code, out, _ = self.call([self.observe()], models={"count": 2})
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertTrue(all(isinstance(r["body"]["messages"][1]["content"], str) for r in self.fake.chat_requests()))
        self.assertNotIn("screenshot", p["judgment"])
        self.assertNotIn("screenshot", p["options_used"])

    def test_a_screenshot_that_is_not_a_png_is_not_sent(self):
        self.ff.set(U, page(HTML, render=LOADED))  # fakefetch's default screenshot is not a real PNG
        code, out, _ = self.call([self.observe()], screenshot=True)
        self.assertEqual(code, 200, out)
        p = payload_of(out["envelope"])["predicate"]
        self.assertEqual(p["judgment"]["screenshot"], {"items": [], "models": []})
        self.assertEqual(self.images_in(self.fake.chat_requests()[0]), [])

    def test_object_evidence_has_no_screenshot(self):
        code, out, _ = self.call([obj_item("evidence", HTML, "text/html", "page.html")], screenshot=True)
        self.assertEqual(code, 200, out)
        self.assertEqual(payload_of(out["envelope"])["predicate"]["judgment"]["screenshot"], {"items": [], "models": []})

    def test_private_claim_needs_allow_provider_as_before(self):
        code, out, _ = self.call([self.observe()], visibility="private", screenshot=True)
        self.assertEqual((code, out["error"]), (422, "provider-not-allowed"))

    def test_option_shape_and_the_cascade(self):
        code, out, _ = self.call([self.observe()], screenshot="yes")
        self.assertEqual((code, out["error"]), (422, "invalid-options"))
        code, out, _ = self.call([self.observe()], screenshot=True, cascade=True)
        self.assertEqual((code, out["error"]), (422, "invalid-options"))
        self.assertIn("screenshot", out["detail"])

    def test_versions(self):
        self.assertEqual(js.VERSION, "1.16.0")
        self.assertEqual(methods.LIBRARY_VERSION, "1.30.0")


if __name__ == "__main__":
    unittest.main()
