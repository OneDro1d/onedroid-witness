"""witness-verify on a `capture: video` observation (trilix's review of #35): text.canonical.txt, the text the judge reads, is
recomputed from transcript.txt with the tarball's canon/1 (plain text, rendered layer), as the witness derives it
(observation.py: a video capture's text is its transcript). Before, verify.py only knew rendered.html and printed
`SKIP text-canonical: needs rendered.html`, so nothing tied the judged text to the transcript."""
import io
import json
import pathlib
import tempfile
import unittest

from claim_witness import tarball, verify
from tests_claim.fakefetch import stack, video

V = "https://videos.example/talk.webm"


class VideoTextVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s, cls.ff, _ = stack()
        cls.ff.set(V, video())
        code, cls.obs, _ = cls.s.call("POST", "/v1/observe", {"url": V, "capture": "video", "visibility": "public"})
        assert code == 200, cls.obs
        cls.dir = pathlib.Path(tempfile.mkdtemp(prefix="cw-vvid-"))
        (cls.dir / "obs.json").write_text(json.dumps(cls.obs))
        code, wk, _ = cls.s.call("GET", "/.well-known/witness.json", key=None)
        (cls.dir / "keys.json").write_text(json.dumps(wk["key_list"]))
        cls.files = cls.s.storage.get_observation_files(cls.obs["observation_id"])
        for n, b in cls.files.items():
            (cls.dir / n).write_bytes(b)
        (cls.dir / "m.tar.gz").write_bytes(tarball.build_methods_tarball())

    @classmethod
    def tearDownClass(cls):
        cls.s.close()
        cls.ff.close()

    def run_verify(self, names, methods=True):
        args = ["--envelope", self.dir / "obs.json", "--keys", self.dir / "keys.json"]
        if methods:
            args += ["--methods", self.dir / "m.tar.gz"]
        for n in names:
            args += ["--evidence", self.dir / n]
        buf = io.StringIO()
        return verify.main([str(a) for a in args], out=buf), buf.getvalue()

    def test_the_fixture_is_a_video_observation(self):
        self.assertIn("transcript.txt", self.files)
        self.assertNotIn("rendered.html", self.files)
        self.assertIn("text.canonical.txt", self.files)

    def test_text_canonical_is_recomputed_from_the_transcript(self):
        code, out = self.run_verify(self.files)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS text-canonical: canon/1 of transcript.txt is text.canonical.txt", out)
        self.assertNotIn("needs rendered.html", out)

    def test_without_the_transcript_it_says_what_it_needs(self):
        code, out = self.run_verify([n for n in self.files if n != "transcript.txt"])
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP text-canonical: needs rendered.html or transcript.txt (--evidence) and the methods tarball "
                      "(--methods)", out)

    def test_without_the_tarball_it_skips(self):
        code, out = self.run_verify(self.files, methods=False)
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP text-canonical", out)

    def test_a_derivation_that_differs_fails(self):
        """The check compares canon/1 of the transcript with the manifest's text.canonical.txt: a tarball whose canon/1
        derives other text from the same transcript fails it (here: the real canon/1 with one character appended)."""
        real = verify._load_methods

        def skewed(tar_bytes):
            lib = real(tar_bytes)
            orig = lib.canon.canon1

            class Canon:
                @staticmethod
                def canon1(data, media_type, layer="rendered"):
                    return orig(data, media_type, layer=layer) + "x"
            lib.canon = Canon
            return lib
        verify._load_methods = skewed
        try:
            code, out = self.run_verify(self.files)
        finally:
            verify._load_methods = real
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL text-canonical: canon/1 of transcript.txt is not the manifest's text.canonical.txt", out)


if __name__ == "__main__":
    unittest.main()
