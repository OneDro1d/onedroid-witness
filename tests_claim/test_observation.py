"""B2b (b): a capture becomes an observation (SPEC §2.3): text.canonical.txt from rendered.html with canon/1 at the rendered
layer, EXCLUDING every element marked data-witness-hidden; hidden-nodes.json kept; the subject digest is H(canonical
manifest); signed as observation/v1. A private observation's payload follows §2.6."""
import base64
import hashlib
import json
import unittest

from claim_witness import ids, jcs, observation, schemas, signer, storage
from tests_claim import helpers as h
from tests_claim.fakefetch import build_capture, iso, page

U = "https://news.example/story"
RENDERED = ('<html><body><nav data-witness-hidden="1"><a>Menu Home</a><a>Menu Login</a></nav>'
            '<h1>Story</h1><p>First visible paragraph.</p><div data-witness-hidden="1">secret promo</div>'
            '<p>Second paragraph.</p></body></html>')
HIDDEN = [{"xpath": "/html/body/nav", "excerpt": "Menu Home Menu Login", "sha256": "d" * 64, "reason": "display"}]


def capture(clock, **kw):
    kw.setdefault("rendered", RENDERED)
    kw.setdefault("hidden", HIDDEN)
    return build_capture(U, page(b"<html><body><p>server</p></body></html>", **kw), iso(clock()))


class FromCapture(unittest.TestCase):
    def setUp(self):
        self.clock = h.Clock()

    def test_text_canonical_excludes_hidden_nodes(self):
        manifest, files = capture(self.clock)
        pred, out = observation.from_capture(manifest, files, "public")
        self.assertEqual(out["text.canonical.txt"].decode(), "Story\nFirst visible paragraph.\nSecond paragraph.")
        self.assertNotIn(b"Menu", out["text.canonical.txt"])
        self.assertNotIn(b"secret promo", out["text.canonical.txt"])
        self.assertEqual(out["hidden-nodes.json"], files["hidden-nodes.json"])
        self.assertEqual(json.loads(out["hidden-nodes.json"]), HIDDEN)

    def test_manifest_is_the_spec_shape(self):
        manifest, files = capture(self.clock)
        pred, out = observation.from_capture(manifest, files, "public")
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS))
        self.assertEqual(pred["canonicaliser"], "canon/1")
        self.assertIsNone(pred["platform"])
        self.assertEqual(pred["visibility"], "public")
        self.assertEqual(set(pred["fetcher"]), {"id", "version", "browser", "viewport"})
        names = [f["name"] for f in pred["files"]]
        for n in ("capture.wacz", "response.body", "screenshot.png", "rendered.html", "hidden-nodes.json", "text.canonical.txt"):
            self.assertIn(n, names)
        for f in pred["files"]:
            self.assertEqual(f["sha256"], hashlib.sha256(out[f["name"]]).hexdigest(), f["name"])
        for k in ("requested_url", "final_url", "redirects", "fetched_at", "fetch_ms", "status", "resolved_ips", "tls", "robots"):
            self.assertEqual(pred[k], manifest[k], k)
        jcs.canonical(pred)  # integers only

    def test_plain_text_page_takes_its_text_from_the_body(self):
        manifest, files = build_capture(U, page(b"plain  words\nhere", media_type="text/plain"), iso(self.clock()))
        pred, out = observation.from_capture(manifest, files, "public")
        self.assertEqual(out["text.canonical.txt"], b"plain words\nhere")

    def test_public_statement_subject_is_the_manifest_digest(self):
        manifest, files = capture(self.clock)
        pred, _ = observation.from_capture(manifest, files, "public")
        stmt, disclosure = observation.statement(pred)
        self.assertIsNone(disclosure)
        self.assertEqual(stmt["predicateType"], schemas.OBSERVATION_TYPE)
        self.assertEqual(stmt["subject"], [{"name": U, "digest": {"sha256": hashlib.sha256(jcs.canonical(pred)).hexdigest()}}])
        self.assertEqual(stmt["predicate"], pred)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_private_statement_holds_only_commitments(self):
        manifest, files = capture(self.clock)
        pred, _ = observation.from_capture(manifest, files, "private")
        salt = bytes(range(16))
        stmt, disclosure = observation.statement(pred, salt=salt)
        p = stmt["predicate"]
        self.assertEqual(set(p), {"visibility", "body_commitment", "fetched_at", "fetcher"})
        self.assertEqual(p["fetcher"], {"id": "onedroid-fetcher", "version": "1.0.0"})
        self.assertEqual(stmt["subject"], [{"name": "observation", "digest": {"sha256": p["body_commitment"]}}])
        self.assertEqual(p["body_commitment"], ids.body_commitment(salt, disclosure["body"]))
        self.assertEqual(disclosure["body"]["visibility"], "private")
        self.assertEqual(disclosure["body"]["requested_url"], U)
        raw = jcs.canonical(stmt).decode()
        for secret in (U, "93.184.215.14", "news.example"):
            self.assertNotIn(secret, raw)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_signer_signs_it_and_refuses_a_wrong_subject_digest(self):
        st = storage.MemoryStorage()
        signer.keylist_init(st, h.seed(1), "w:k", "w", clock=self.clock)
        core = signer.SignerCore(h.seed(1), "w:k", "w", st, clock=self.clock)
        manifest, files = capture(self.clock)
        pred, _ = observation.from_capture(manifest, files, "public")
        stmt, _ = observation.statement(pred)
        out = core.sign(schemas.OBSERVATION_TYPE, stmt)
        self.assertEqual(out["payload_id"], ids.record_id(base64.b64decode(out["envelope"]["payload"])))
        self.assertEqual(st.signing_log()[-1]["predicate_type"], schemas.OBSERVATION_TYPE)
        bad = json.loads(json.dumps(stmt))
        bad["subject"][0]["digest"]["sha256"] = "0" * 64
        with self.assertRaises(signer.Refused):
            core.sign(schemas.OBSERVATION_TYPE, bad)


class Render(unittest.TestCase):
    """Brief witness-render-video-2026-12-04 part 1: the fetcher's manifest.render {settled_by, settle_ms} is signed into the
    observation; an observation from an older fetcher (no render) keeps exactly the old shape and stays valid."""

    def setUp(self):
        self.clock = h.Clock()

    def _pred(self, render):
        manifest, files = capture(self.clock, render=render)
        return observation.from_capture(manifest, files, "public")[0]

    def test_render_is_copied_into_the_predicate(self):
        pred = self._pred({"settled_by": "network-idle", "settle_ms": 812})
        self.assertEqual(pred["render"], {"settled_by": "network-idle", "settle_ms": 812})
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS) | {"render"})
        stmt, _ = observation.statement(pred)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_every_settled_by_value_is_valid(self):
        for by in ("network-idle", "text-stable", "deadline"):
            pred = self._pred({"settled_by": by, "settle_ms": 10})
            self.assertEqual(pred["render"]["settled_by"], by)
            stmt, _ = observation.statement(pred)
            schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_no_render_keeps_the_old_shape(self):
        pred = self._pred(None)
        self.assertNotIn("render", pred)
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS))

    def test_a_malformed_render_from_the_fetcher_is_dropped_not_signed(self):
        for bad in ({"settled_by": "whenever", "settle_ms": 5}, {"settled_by": "deadline", "settle_ms": -1},
                    {"settled_by": "deadline", "settle_ms": 1.5}, {"settled_by": "deadline"}, "deadline"):
            self.assertNotIn("render", self._pred(bad), bad)

    def test_schema_refuses_a_bad_render(self):
        pred = self._pred({"settled_by": "deadline", "settle_ms": 10})
        for bad in ({"settled_by": "soon", "settle_ms": 10}, {"settled_by": "deadline", "settle_ms": -3},
                    {"settled_by": "deadline", "settle_ms": 10, "extra": 1}, None):
            stmt, _ = observation.statement(dict(pred, render=bad))  # a correct subject digest over the bad predicate
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_private_body_carries_render(self):
        manifest, files = capture(self.clock, render={"settled_by": "text-stable", "settle_ms": 3100})
        pred, _ = observation.from_capture(manifest, files, "private")
        stmt, disclosure = observation.statement(pred, salt=bytes(16))
        self.assertEqual(disclosure["body"]["render"], {"settled_by": "text-stable", "settle_ms": 3100})
        self.assertNotIn("render", stmt["predicate"])


class ShownAs(unittest.TestCase):
    """D143: a capture whose page the fetcher built from a downloaded text body carries manifest.shown_as "text-download";
    it is signed into the observation so a verifier does not take rendered.html != response.body for tampering. Every
    other observation keeps exactly the old shape."""

    def setUp(self):
        self.clock = h.Clock()

    def _pred(self, shown_as, visibility="public"):
        manifest, files = capture(self.clock)
        if shown_as is not None:
            manifest["shown_as"] = shown_as
        return observation.from_capture(manifest, files, visibility)[0]

    def test_text_download_is_signed_into_the_predicate(self):
        pred = self._pred("text-download")
        self.assertEqual(pred["shown_as"], "text-download")
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS) | {"shown_as"})
        stmt, _ = observation.statement(pred)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_no_shown_as_keeps_the_old_shape(self):
        pred = self._pred(None)
        self.assertNotIn("shown_as", pred)
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS))

    def test_an_unknown_shown_as_from_the_fetcher_is_dropped_not_signed(self):
        for bad in ("page", "TEXT-DOWNLOAD", "", 1, ["text-download"], {"as": "text-download"}):
            self.assertNotIn("shown_as", self._pred(bad), bad)

    def test_schema_refuses_a_bad_shown_as(self):
        pred = self._pred("text-download")
        for bad in ("page", None, 1):
            stmt, _ = observation.statement(dict(pred, shown_as=bad))
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_private_body_carries_shown_as(self):
        pred = self._pred("text-download", "private")
        stmt, disclosure = observation.statement(pred, salt=bytes(16))
        self.assertEqual(disclosure["body"]["shown_as"], "text-download")
        self.assertNotIn("shown_as", stmt["predicate"])


IMAGE = "sha256:" + "7d37e01ad116cbcb8fb405fb1204c0f2b097fddefe67de9d5ee9cec7517e08ef"
BAD_IMAGES = ("sha256:" + "7D" * 32, "sha256:" + "7d" * 31, "7d" * 32, "sha512:" + "7d" * 32, "IMAGE_DIGEST_PLACEHOLDER",
              " sha256:" + "7d" * 32, "", None, 7, ["sha256:" + "7d" * 32], {"digest": IMAGE})


class FetcherImage(unittest.TestCase):
    """Brief FBID (trilix ask 9dfc5cd3): the fetcher's manifest.fetcher.image (`sha256:<64 hex>`, FETCHER_IMAGE_DIGEST) is
    signed into the observation's fetcher block, public and private; without it the predicate keeps exactly the old shape (so
    existing observation ids and vectors do not move). A malformed one from the fetcher is dropped, never signed (as render and
    video); the signer refuses one in a predicate."""

    def setUp(self):
        self.clock = h.Clock()

    def _pred(self, image, visibility="public", absent=False):
        manifest, files = capture(self.clock)
        if not absent:
            manifest["fetcher"]["image"] = image
        return observation.from_capture(manifest, files, visibility)[0]

    def test_image_is_copied_into_the_predicate(self):
        pred = self._pred(IMAGE)
        self.assertEqual(pred["fetcher"]["image"], IMAGE)
        self.assertEqual(set(pred["fetcher"]), {"id", "version", "browser", "viewport", "image"})
        self.assertEqual(set(pred), set(schemas.OBS_PUBLIC_KEYS))
        stmt, _ = observation.statement(pred)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_no_image_keeps_the_old_shape(self):
        manifest, files = capture(self.clock)
        old = observation.from_capture(manifest, files, "public")[0]
        self.assertEqual(set(old["fetcher"]), {"id", "version", "browser", "viewport"})
        self.assertEqual(old, self._pred(None, absent=True))

    def test_a_malformed_image_from_the_fetcher_is_dropped_not_signed(self):
        manifest, files = capture(self.clock)
        old = observation.from_capture(manifest, files, "public")[0]
        for bad in BAD_IMAGES:
            pred = self._pred(bad)
            self.assertNotIn("image", pred["fetcher"], repr(bad))
            self.assertEqual(observation.manifest_digest(pred), observation.manifest_digest(old), repr(bad))

    def test_schema_refuses_a_bad_image(self):
        pred = self._pred(IMAGE)
        for bad in BAD_IMAGES:
            p = dict(pred, fetcher=dict(pred["fetcher"], image=bad))
            stmt, _ = observation.statement(p)  # a correct subject digest over the bad predicate
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_signer_signs_an_observation_with_an_image_and_refuses_a_bad_one(self):
        st = storage.MemoryStorage()
        signer.keylist_init(st, h.seed(1), "w:k", "w", clock=self.clock)
        core = signer.SignerCore(h.seed(1), "w:k", "w", st, clock=self.clock)
        pred = self._pred(IMAGE)
        stmt, _ = observation.statement(pred)
        core.sign(schemas.OBSERVATION_TYPE, stmt)
        bad, _ = observation.statement(dict(pred, fetcher=dict(pred["fetcher"], image="sha256:" + "0" * 63)))
        with self.assertRaises(signer.Refused):
            core.sign(schemas.OBSERVATION_TYPE, bad)

    def test_private_statement_carries_the_image(self):
        pred = self._pred(IMAGE, "private")
        stmt, disclosure = observation.statement(pred, salt=bytes(16))
        self.assertEqual(stmt["predicate"]["fetcher"], {"id": "onedroid-fetcher", "version": "1.0.0", "image": IMAGE})
        self.assertEqual(disclosure["body"]["fetcher"]["image"], IMAGE)
        schemas.check(schemas.OBSERVATION_TYPE, stmt)

    def test_private_statement_without_an_image_keeps_the_old_shape(self):
        stmt, _ = observation.statement(self._pred(None, "private", absent=True), salt=bytes(16))
        self.assertEqual(stmt["predicate"]["fetcher"], {"id": "onedroid-fetcher", "version": "1.0.0"})
        stmt, _ = observation.statement(self._pred("sha256:bad", "private"), salt=bytes(16))
        self.assertEqual(stmt["predicate"]["fetcher"], {"id": "onedroid-fetcher", "version": "1.0.0"})

    def test_schema_refuses_a_bad_image_in_a_private_statement(self):
        stmt, _ = observation.statement(self._pred(IMAGE, "private"), salt=bytes(16))
        for bad in BAD_IMAGES:
            s = json.loads(json.dumps(stmt))
            s["predicate"]["fetcher"]["image"] = bad
            with self.assertRaises(schemas.SchemaError, msg=repr(bad)):
                schemas.check(schemas.OBSERVATION_TYPE, s)


if __name__ == "__main__":
    unittest.main()
