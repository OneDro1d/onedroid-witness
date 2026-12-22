"""D14 contract 1 (Michal's "D14 A", Slack C0CDYK0D6KW/1797816709.669759): the witness's three canonical-JSON implementations
agree. Generated inputs, fixed seeds, standard library only.

The witness signs RFC 8785 bytes made by claim_witness.jcs; witness-verify recomputes them with claim_witness.verify, and the
methods tarball with claim_witness.methods.recordcheck (each restates the rule so it can ship alone). A difference between
them on any JSON value would make a record the witness signed fail an honest verification, or pass a forged one. Until now
only the fixed vectors compared them.

The contract, over the JSON domain (what a strict parse gives: None, bool, int, str, list, dict with str keys):
  C1  agreement: for every value, the three give the same bytes, or all three refuse it (a ValueError: a float, an integer
      outside the I-JSON range, a string with a lone surrogate).
  C2  round trip: canonical bytes parse back (jcs.loads_strict) to the same value, re-canonicalise to the same bytes, and
      jcs.is_canonical holds; the bytes are valid UTF-8.
  C3  RFC 8785's own example of key order (section 3.2.3): UTF-16 code units, so U+1F600 sorts before U+FB33.
  C4  outside the domain: a non-string key is refused by all three; a tuple is a list to jcs (the witness builds payloads in
      code), and the parsed side never sees one."""
import json
import random
import unittest

from claim_witness import jcs
from claim_witness import verify
from claim_witness.methods import recordcheck

IMPLS = (("jcs", jcs.canonical), ("verify", verify.canonical), ("recordcheck", recordcheck.canonical))
MAX_INT = 2 ** 53 - 1
SEEDS = (1, 2, 3, 20261221)
PER_SEED = 1500
CHARS = ("a", "Z", "0", " ", '"', "\\", "/", "\x00", "\x01", "\x08", "\t", "\n", "\x0c", "\r", "\x1f", "\x7f", "\u0080",
         "\u00f6", "\u2028", "\u2029", "\u20ac", "\ufb33", "\uffff", "\U0001f600", "\U0010ffff", "\u0301")
LONE = ("\ud800", "\udfff")


def gen_str(rng, lone_ok):
    s = "".join(rng.choice(CHARS) for _ in range(rng.randint(0, 6)))
    if lone_ok and rng.random() < 0.03:
        i = rng.randint(0, len(s))
        s = s[:i] + rng.choice(LONE) + s[i:]
    return s


def gen_int(rng):
    return rng.choice((0, 1, -1, MAX_INT, -MAX_INT, MAX_INT + 1, -MAX_INT - 1, 2 ** 63, rng.randint(-10 ** 6, 10 ** 6),
                       rng.randint(-MAX_INT, MAX_INT)))


def gen(rng, depth=0, lone_ok=True, floats=True):
    kinds = ["null", "true", "false", "int", "str"] + (["float"] if floats else []) + (["list", "dict"] if depth < 4 else [])
    k = rng.choice(kinds)
    if k == "null":
        return None
    if k == "true":
        return True
    if k == "false":
        return False
    if k == "int":
        return gen_int(rng)
    if k == "float":
        return rng.choice((0.0, 1.5, -2.25, 1e300))
    if k == "str":
        return gen_str(rng, lone_ok)
    if k == "list":
        return [gen(rng, depth + 1, lone_ok, floats) for _ in range(rng.randint(0, 4))]
    return {gen_str(rng, lone_ok): gen(rng, depth + 1, lone_ok, floats) for _ in range(rng.randint(0, 4))}


def outcome(f, v):
    try:
        return f(v)
    except ValueError:  # jcs.CanonicalError and UnicodeEncodeError are ValueErrors
        return "refused"


def in_range(v):
    """True when v holds no float, no integer outside the I-JSON range and no lone surrogate (what all three accept)."""
    if isinstance(v, bool) or v is None:
        return True
    if isinstance(v, int):
        return -MAX_INT <= v <= MAX_INT
    if isinstance(v, float):
        return False
    if isinstance(v, str):
        return not any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, list):
        return all(in_range(x) for x in v)
    return all(in_range(k) and in_range(x) for k, x in v.items())


class Agreement(unittest.TestCase):
    def test_c1_three_implementations_agree(self):
        seen = {"bytes": 0, "refused": 0}
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                v = gen(rng)
                got = {name: outcome(f, v) for name, f in IMPLS}
                self.assertEqual(len(set(got.values())), 1, f"seed {seed} value {n}: {got!r} for {v!r}")
                seen["refused" if got["jcs"] == "refused" else "bytes"] += 1
                self.assertEqual(got["jcs"] != "refused", in_range(v), f"seed {seed} value {n}: {v!r}")
        # the generator reaches both sides of the contract, or the test proves nothing
        self.assertGreater(seen["bytes"], 1000)
        self.assertGreater(seen["refused"], 300)

    def test_c2_round_trip(self):
        for seed in SEEDS:
            rng = random.Random(seed)
            for n in range(PER_SEED):
                v = gen(rng, lone_ok=False, floats=False)
                if not in_range(v):
                    continue
                b = jcs.canonical(v)
                b.decode("utf-8")
                back = jcs.loads_strict(b)
                self.assertEqual(back, v, f"seed {seed} value {n}")
                self.assertEqual(jcs.canonical(back), b, f"seed {seed} value {n}")
                self.assertTrue(jcs.is_canonical(b), f"seed {seed} value {n}")

    def test_c2_a_reordered_or_spaced_form_is_not_canonical(self):
        v = {"b": 1, "a": [True, None, "x"]}
        b = jcs.canonical(v)
        self.assertEqual(b, b'{"a":[true,null,"x"],"b":1}')
        self.assertFalse(jcs.is_canonical(json.dumps(v).encode()))
        self.assertFalse(jcs.is_canonical(b'{"b":1,"a":[true,null,"x"]}'))


class KnownAnswers(unittest.TestCase):
    def test_c3_rfc8785_key_order(self):
        obj = {"\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh",
               "1": "One", "\U0001f600": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis"}
        want = ('{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis",'
                '"\u20ac":"Euro Sign","\U0001f600":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}')
        for name, f in IMPLS:
            self.assertEqual(f(obj), want.encode("utf-8"), name)

    def test_c3_control_escapes(self):
        for name, f in IMPLS:
            self.assertEqual(f("\x08\t\n\x0c\r\x01\x1f\"\\/\u2028"), b'"\\b\\t\\n\\f\\r\\u0001\\u001f\\"\\\\/\xe2\x80\xa8"', name)


class OutsideTheDomain(unittest.TestCase):
    def test_c4_a_non_string_key_is_refused_by_all(self):
        for name, f in IMPLS:
            with self.assertRaises(Exception, msg=name):
                f({1: "a"})

    def test_c4_a_tuple_is_a_list_to_jcs(self):
        self.assertEqual(jcs.canonical((1, "a", [None])), jcs.canonical([1, "a", [None]]))


if __name__ == "__main__":
    unittest.main()
