"""Public screening at check time (SPEC §3 rules, VR-21, BD11).

The signed text fields of a public claim (every string in `params`, the rendered `statement`, each evidence `name`) are
screened two ways, and any hit refuses the claim with 422 personal-data and the hint to submit it as private:
  1. the evidence store's own credential rules, through the redact helper named by WITNESS_REDACT_BIN (tools/redact-copy,
     built into the image at /app/bin/redact-copy; the approach of onedroid-audit package_step.py redact_copy());
  2. personal-data rules the redact rules do not cover: email addresses, phone numbers, IBANs, payment card numbers and
     US-style national id numbers. A run of 7+ digits inside a URL's path (an article id) is not read as a phone number (D139),
     and neither is an arXiv identifier there (YYMM.NNNNN), a publisher's article id there (s41586-021-03819-2), a DOI
     anywhere (10.1038/...) or an ISBN after its label (D14 contract 3). Text holding a percent escape is read decoded as
     well, so a phone number written into a URL's query as +48%20820%20416%20130 is hit. trilix's gate of #88: only a
     valid ISBN-10/13 is masked; a DOI or article id whose digits have a phone's shape (9+ in a run, or 9+ in hyphen- or
     space-joined groups of 2-4) is not masked, and an article id needs 4+ digits after its letters; percent and form
     ("+") decoding repeat up to 3 rounds, all readings' hits joined. Known miss: a phone written with dots inside a DOI.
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
_DOI = re.compile(r"(?<![\w.])10\.\d{4,9}/([^\s\"'<>]+)")
# A publisher's article id in a URL's path, letters glued to 4+ digits then hyphenated digit groups (the DOI suffix:
# nature.com/articles/s41586-021-03819-2, P1). trilix's gate of #88 (F2): "tel48-820-416-130" is a word glued to a phone,
# so 2 digits after the letters are no article id.
_PATH_ARTICLE_ID = re.compile(r"(?<![\w-])[A-Za-z]+\d{4,}(?:-\d+)+(?![\w-])")
# An ISBN after its label ("ISBN 978-3-16-148410-0", "isbn=9783161484100", P3). A bare digit run without the label stays
# screened: it is indistinguishable from a phone number. trilix's gate of #88 (F1): only a valid ISBN-10 or ISBN-13 (10 or
# 13 digits once hyphens and spaces are dropped, check digit right) is masked, and only its own digits, so "ISBN: 820 416
# 130 0" and a phone written right after a real ISBN are still read.
_ISBN_LABEL = re.compile(r"(?i)\bisbn(?:-1[03])?\s*[:=]?\s*")
# F2: digits with a phone number's shape inside an identifier: an unbroken run of 9+, or 9+ digits in groups of 2 to 4
# joined by a hyphen or a space ("48-820-416-130"). Such an identifier is not masked; groups joined by "." are not this
# shape (a DOI such as 10.1016/j.cell.2020.01.001), so a phone written with dots inside a DOI is a known miss.
_PHONE_RUN = re.compile(r"\d{9,}")
DECODE_ROUNDS = 3  # F3: percent and form decoding, repeated while the text changes
_PHONE_GROUPS = re.compile(r"(?<!\d)\d{2,4}(?:[- ]\d{2,4})+(?!\d)")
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


# A release date inside a model id ("claude-opus-4-5-20251101", "seed-2.0-mini-2026-11-01"): with the version digits before it
# the phone rule read a phone number. Masked in options.writer.model only, and only a real calendar shape of this century.
_MODEL_DATE = re.compile(r"(?<!\d)20\d{2}(-?)(?:0[1-9]|1[0-2])\1(?:0[1-9]|[12]\d|3[01])(?!\d)")


def option_texts(options):
    """The strings a caller wrote in options.writer {vendor, model} and options.claim_source {url} (from the request's options or
    a record's options_used): signed fields, so screened wherever they become public."""
    options = options if isinstance(options, dict) else {}
    writer, source = options.get("writer"), options.get("claim_source")
    writer = writer if isinstance(writer, dict) else {}
    source = source if isinstance(source, dict) else {}
    model = writer.get("model")
    out = [writer.get("vendor"), _MODEL_DATE.sub("x", model) if isinstance(model, str) else None, source.get("url")]
    return [t for t in out if isinstance(t, str) and t]


# compute.figure ends its statement with the number it recomputed, which the caller did not write: "0.66666667" has a phone
# number's shape. Only that ending is left out, so the same words in a url or a name are still read.
_RECOMPUTED = re.compile(r" \(recomputed: -?[0-9,]+(?:\.[0-9]+)?%?\)(?=\.\Z)", re.ASCII)


def _said(claim, statement):
    """The rendered statement as it is screened: without the number compute.figure recomputed."""
    if isinstance(statement, str) and claim.get("method") == "compute.figure":
        return _RECOMPUTED.sub("", statement)
    return statement


def caller_texts(body):
    """W-18: the strings of a private record's body that come from its caller, which a record.disclose publishes and so screens:
    the claim's params and statement, the rendered statement, evidence names, media types and URLs, the options' words
    (option_texts) and the label; the same fields a public check screens (screen_public). Also the transcription of an image check (match.image-text, judgment.transcription): the
    words are the caller's image's, no public check can carry one, and nothing screened them before. The witness's own fields
    (method and its code_sha256, the witness key id, ids, hashes, times, attempt, submitter, detail) are not the caller's words
    and are not screened."""
    body = body if isinstance(body, dict) else {}
    claim = body.get("claim") if isinstance(body.get("claim"), dict) else {}
    out = list(_strings(claim.get("params")))
    for t in (claim.get("statement"), _said(claim, body.get("statement")), body.get("label")):
        if isinstance(t, str) and t:
            out.append(t)
    for e in body.get("evidence") or []:
        if isinstance(e, dict):
            out += [e[k] for k in ("name", "url", "media_type") if isinstance(e.get(k), str)]
    out += option_texts(body.get("options_used"))
    judgment = body.get("judgment")
    shown = judgment.get("transcription") if isinstance(judgment, dict) else None
    if isinstance(shown, str) and shown:
        out.append(shown)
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
        path = _PATH_ARTICLE_ID.sub(lambda d: d.group(0) if _phone_shaped(d.group(0)) else "x" * len(d.group(0)), path)
        return u[:host_end] + path + u[path_end:]
    text = URL.sub(mask, text)
    text = _DOI.sub(lambda d: d.group(0) if _phone_shaped(d.group(1)) else "x" * len(d.group(0)), text)
    return _mask_isbns(text)


def _phone_shaped(ident):
    """F2: True when the identifier's digits could be a phone number (an unbroken run of 9+, or 9+ digits in groups of 2-4
    joined by hyphens or spaces); such an identifier is left for the phone rule."""
    if _PHONE_RUN.search(ident):
        return True
    return any(len(re.sub(r"\D", "", m.group(0))) >= 9 for m in _PHONE_GROUPS.finditer(ident))


def _isbn_valid(digits):
    if len(digits) == 10:
        if not digits[:9].isdigit() or not (digits[9].isdigit() or digits[9] in "Xx"):
            return False
        total = sum((10 - i) * int(d) for i, d in enumerate(digits[:9])) + (10 if digits[9] in "Xx" else int(digits[9]))
        return total % 11 == 0
    if len(digits) == 13 and digits.isdigit():
        return sum((1 if i % 2 == 0 else 3) * int(d) for i, d in enumerate(digits)) % 10 == 0
    return False


def _mask_isbns(text):
    """F1: after each ISBN label, mask the shortest run of digits (hyphens and spaces allowed between) that is a valid
    ISBN-13, else a valid ISBN-10; nothing when neither is there."""
    out, last = [], 0
    for m in _ISBN_LABEL.finditer(text):
        i, digits, ends = m.end(), "", {}
        while i < len(text) and text[i] in "0123456789Xx -" and len(digits) < 13:
            if text[i] not in " -":
                digits += text[i]
                ends[len(digits)] = i + 1
            i += 1
        n = 13 if _isbn_valid(digits[:13]) and len(digits) >= 13 else 10 if _isbn_valid(digits[:10]) else 0
        if n and m.end() >= last:
            out.append(text[last:m.end()] + "x" * (ends[n] - m.end()))
            last = ends[n]
    return "".join(out) + text[last:]


def personal_data_hits(text):
    """The personal-data rule ids that match text (no values). Text holding a percent escape is also read decoded (D14
    contract 3, P4: "+48%20820%20416%20130" in a URL's query was not hit), and the two readings' hits are joined."""
    hits = _hits(text)
    # trilix's gate of #88 (F3): form encoding ("+" for a space) and double encoding too: decode again while the text still
    # changes, up to 3 rounds, both ways. Readings' hits only ever join, so decoding cannot loosen the screen.
    for decode in (urllib.parse.unquote, urllib.parse.unquote_plus):
        current = text
        for _ in range(DECODE_ROUNDS):
            decoded = decode(current)
            if decoded == current:
                break
            hits += [h for h in _hits(decoded) if h not in hits]
            current = decoded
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

    def screen_public(self, claim, statement, evidence, extra_texts=(), disclosing=False):
        """Raise ScreenRefused or ScreenUnavailable; return None when the public claim may be signed. `extra_texts` are more
        signed strings to screen the same way (B5b: the body a record.disclose publishes in the clear; the options' words).
        `disclosing` only words the refusal: the record to publish is private already."""
        for e in evidence:
            if e.get("kind") == "object" and is_image_or_pdf(e.get("media_type"), e.get("data") or b""):
                raise ScreenRefused("media-not-allowed", "Image and PDF objects are not accepted on a public claim in v1. "
                                                         "Submit it as private (options.visibility = \"private\").")
        texts = list(_strings(claim.get("params")))
        if claim.get("statement"):
            texts.append(claim["statement"])
        if statement:
            texts.append(_said(claim, statement))
        texts += [e[k] for e in evidence for k in ("name", "media_type") if isinstance(e.get(k), str)]
        texts += [e["url"] for e in evidence if e.get("kind") == "url" and isinstance(e.get("url"), str)]
        texts += [t for t in extra_texts if isinstance(t, str)]
        rules = set()
        for t in texts:
            rules.update(personal_data_hits(t))
        rules.update(self.credential_rules("\n".join(texts)))
        if rules and disclosing:
            raise ScreenRefused("personal-data", f"The record to publish holds personal data or a credential in its caller's "
                                                 f"fields or in the text read from its image (rules: {', '.join(sorted(rules))}). "
                                                 "Nothing was signed and the record stays private. The phone rule can also hit "
                                                 "another long number.")
        if rules:
            raise ScreenRefused("personal-data", f"A signed field of this public claim holds personal data or a credential "
                                                 f"(rules: {', '.join(sorted(rules))}). Submit it as private "
                                                 "(options.visibility = \"private\").")
