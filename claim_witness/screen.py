"""Public screening at check time (SPEC §3 rules, VR-21, BD11).

The signed text fields of a public claim (every string in `params`, the rendered `statement`, each evidence `name`) are
screened two ways, and any hit refuses the claim with 422 personal-data and the hint to submit it as private:
  1. the evidence store's own credential rules, through the redact helper named by WITNESS_REDACT_BIN (tools/redact-copy,
     built into the image at /app/bin/redact-copy; the approach of onedroid-audit package_step.py redact_copy());
  2. personal-data rules the redact rules do not cover: email addresses, phone numbers, IBANs, payment card numbers and
     US-style national id numbers. A run of 7+ digits inside a URL's path (an article id) is not read as a phone number (D139),
     and neither is an arXiv identifier there (YYMM.NNNNN), a publisher's article id there (s41586-021-03819-2), a DOI
     anywhere (10.1038/...) or an ISBN after its label (D14 contract 3). Text holding a percent escape is read decoded as
     well, so a phone number written into a URL's query as +48%20820%20416%20130 is hit.
Image and PDF objects (by declared media type or by their first bytes) are refused on public claims (422 media-not-allowed).
A public claim cannot be screened without the helper: 503, nothing signed. Private claims are not screened.
"""
import json
import os
import pathlib
import re
import subprocess
import urllib.parse

REDACT_ENV = "WITNESS_REDACT_BIN"
REDACT_TIMEOUT = 60

EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
PHONE = re.compile(r"(?<![0-9A-Za-z+])\+?\(?\d[\d \t().-]{7,}\d(?![0-9A-Za-z])")
CARD = re.compile(r"(?<![0-9A-Za-z])\d(?:[ -]?\d){12,18}(?![0-9A-Za-z])")
IBAN = re.compile(r"(?<![0-9A-Za-z])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![0-9A-Za-z])")
NATIONAL_ID = re.compile(r"(?<![0-9A-Za-z])\d{3}-\d{2}-\d{4}(?![0-9A-Za-z])")
# D139 (D133): a URL's path may end in an article id (AOL and Yahoo syndication: 9 digits), which is not a phone number.
# Inside a URL's path, a run of URL_PATH_ID_DIGITS or more consecutive digits is masked before the phone rule reads the
# text. A phone number written with separators in a path, and every digit in a query string, a fragment or any text outside
# a URL, is read as before; the other personal-data rules see the text unmasked.
URL = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
URL_PATH_ID_DIGITS = 7
_PATH_ID = re.compile(r"\d{%d,}" % URL_PATH_ID_DIGITS)
# An arXiv identifier (YYMM.NNNN or YYMM.NNNNN, optional vN) in a URL's path is not a phone number either: a dot joins a 4- and
# a 4/5-digit run, so the run mask above misses it and the phone pattern (which allows "." between digits) read 9 digits
# (https://arxiv.org/abs/2604.22069 was refused 422 personal-data, 18 Dec 2026). A phone number never has the 4.4/4.5 shape.
_PATH_ARXIV_ID = re.compile(r"(?<![\d.])\d{4}\.\d{4,5}(?:v\d+)?(?![\d.])")
# D14 contract 3 (21 Dec 2026), for the phone rule only: identifiers whose digit groups have a phone number's shape.
# A DOI (10.<registrant>/<suffix>), anywhere: "doi:10.1038/s41586-021-03819-2" read 9 digits as a phone (P2).
_DOI = re.compile(r"(?<![\w.])10\.\d{4,9}/[^\s\"'<>]+")
# A publisher's article id in a URL's path, letters glued to digits then hyphenated digit groups (the DOI suffix:
# nature.com/articles/s41586-021-03819-2, P1). A phone number in a path starts with a digit, "+" or a word and a hyphen.
_PATH_ARTICLE_ID = re.compile(r"(?<![\w-])[A-Za-z]+\d+(?:-\d+)+(?![\w-])")
# An ISBN after its label ("ISBN 978-3-16-148410-0", "isbn=9783161484100", P3). A bare digit run without the label stays
# screened: it is indistinguishable from a phone number.
_ISBN = re.compile(r"(?i)\bisbn(?:-1[03])?\s*[:=]?\s*([\dX][\dX -]{8,20}[\dX])")
MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-", b"BM", b"II*\x00", b"MM\x00*")


class ScreenRefused(Exception):
    def __init__(self, code, detail):
        super().__init__(code)
        self.code, self.detail = code, detail


class ScreenUnavailable(Exception):
    pass


def _luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _iban_ok(s):
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def caller_texts(body):
    """W-18: the strings of a private record's body that its caller wrote, which a record.disclose publishes and so screens:
    the claim's params and statement, the rendered statement, evidence names and URLs, and the label; the same fields a public
    check screens (screen_public). The witness's own fields (method and its code_sha256, the witness key id, ids, hashes,
    times, attempt, submitter, detail) are not the caller's words and are not screened."""
    body = body if isinstance(body, dict) else {}
    claim = body.get("claim") if isinstance(body.get("claim"), dict) else {}
    out = list(_strings(claim.get("params")))
    for t in (claim.get("statement"), body.get("statement"), body.get("label")):
        if isinstance(t, str) and t:
            out.append(t)
    for e in body.get("evidence") or []:
        if isinstance(e, dict):
            out += [e[k] for k in ("name", "url") if isinstance(e.get(k), str)]
    return out


def _mask_url_path_ids(text):
    """text with every run of URL_PATH_ID_DIGITS+ digits inside a URL's path (after the host, before any ? or #) replaced by
    the same number of "x", for the phone rule only. Host, query string and fragment are left as they are."""
    def mask(m):
        u = m.group(0)
        host_end = u.find("/", u.find("://") + 3)
        if host_end < 0:
            return u
        ends = [i for i in (u.find("?", host_end), u.find("#", host_end)) if i >= 0]
        path_end = min(ends) if ends else len(u)
        path = _PATH_ID.sub(lambda d: "x" * len(d.group(0)), u[host_end:path_end])
        path = _PATH_ARXIV_ID.sub(lambda d: "x" * len(d.group(0)), path)
        path = _PATH_ARTICLE_ID.sub(lambda d: "x" * len(d.group(0)), path)
        return u[:host_end] + path + u[path_end:]
    text = URL.sub(mask, text)
    text = _DOI.sub(lambda d: "x" * len(d.group(0)), text)
    return _ISBN.sub(lambda d: d.group(0)[:d.start(1) - d.start(0)] + "x" * len(d.group(1)), text)


def personal_data_hits(text):
    """The personal-data rule ids that match text (no values). Text holding a percent escape is also read decoded (D14
    contract 3, P4: "+48%20820%20416%20130" in a URL's query was not hit), and the two readings' hits are joined."""
    hits = _hits(text)
    if "%" in text:
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            hits += [h for h in _hits(decoded) if h not in hits]
    return hits


def _hits(text):
    hits = []
    if EMAIL.search(text):
        hits.append("email")
    for m in PHONE.finditer(_mask_url_path_ids(text)):
        n = sum(c.isdigit() for c in m.group(0))
        if 9 <= n <= 15:
            hits.append("phone")
            break
    for m in IBAN.finditer(text):
        if _iban_ok(m.group(0)):
            hits.append("iban")
            break
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            hits.append("payment-card")
            break
    if NATIONAL_ID.search(text):
        hits.append("national-id")
    return hits


def is_image_or_pdf(media_type, data):
    mt = (media_type or "").split(";")[0].strip().lower()
    if mt.startswith("image/") or mt == "application/pdf":
        return True
    head = bytes(data[:16]) if data else b""
    if any(head.startswith(m) for m in MAGIC):
        return True
    return head[:4] == b"RIFF" and head[8:12] == b"WEBP" or head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"avif", b"mif1")


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def _env():
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"}


class Screener:
    def __init__(self, redact_bin):
        self.redact_bin = redact_bin

    def fault(self):
        p = self.redact_bin
        if not p:
            return f"{REDACT_ENV} is not set"
        if not pathlib.Path(p).is_file():
            return f"{REDACT_ENV}: no such file"
        if not os.access(p, os.X_OK):
            return f"{REDACT_ENV}: not executable"
        return None

    def credential_rules(self, text):
        """The redact helper's rule ids for text (never the matched values)."""
        fault = self.fault()
        if fault:
            raise ScreenUnavailable(fault)
        try:
            done = subprocess.run([str(self.redact_bin)], input=text.encode("utf-8"), capture_output=True, timeout=REDACT_TIMEOUT,
                                  check=False, env=_env())
        except (OSError, subprocess.SubprocessError) as e:
            raise ScreenUnavailable(f"the redact helper did not run: {type(e).__name__}") from None
        if done.returncode == 3:
            return ["credential"]  # still matching after every replacement round: certainly a hit
        if done.returncode != 0:
            raise ScreenUnavailable(f"the redact helper exited {done.returncode}")
        try:
            out = json.loads(done.stdout.decode("utf-8"))
            return sorted({m["rule"] for m in out["matches"]})
        except (ValueError, KeyError, TypeError):
            raise ScreenUnavailable("the redact helper's answer is not {text, matches}") from None

    def screen_public(self, claim, statement, evidence, extra_texts=()):
        """Raise ScreenRefused or ScreenUnavailable; return None when the public claim may be signed. `extra_texts` are more
        signed strings to screen the same way (B5b: the body a record.disclose publishes in the clear)."""
        for e in evidence:
            if e.get("kind") == "object" and is_image_or_pdf(e.get("media_type"), e.get("data") or b""):
                raise ScreenRefused("media-not-allowed", "Image and PDF objects are not accepted on a public claim in v1. "
                                                         "Submit it as private (options.visibility = \"private\").")
        texts = list(_strings(claim.get("params")))
        if claim.get("statement"):
            texts.append(claim["statement"])
        if statement:
            texts.append(statement)
        texts += [e["name"] for e in evidence if isinstance(e.get("name"), str)]
        texts += [e["url"] for e in evidence if e.get("kind") == "url" and isinstance(e.get("url"), str)]
        texts += [t for t in extra_texts if isinstance(t, str)]
        rules = set()
        for t in texts:
            rules.update(personal_data_hits(t))
        rules.update(self.credential_rules("\n".join(texts)))
        if rules:
            raise ScreenRefused("personal-data", f"A signed field of this public claim holds personal data or a credential "
                                                 f"(rules: {', '.join(sorted(rules))}). Submit it as private "
                                                 "(options.visibility = \"private\").")
