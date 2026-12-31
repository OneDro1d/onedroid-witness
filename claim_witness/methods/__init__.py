"""The witness method library (SPEC §4): match.exact, quote.in-source, tests.pass (B1); judge.supports (B6: its pure part
here, its model calls in claim_witness/judge.py); page.live, match.text, match.screenshot (B2b); post.by-author (B5a, Bluesky:
it reads the platform fields of a `capture: post` observation, post_by_author.py); record.valid and record.disclose (B5b:
they read kept records: record_valid.py, record_disclose.py, recordcheck.py); match.image-text (NS-11: rule R1 over the
transcription a vision model made of the image, match_image_text.py; the model call is in claim_witness/transcribe.py).

Pure functions over bytes, standard library only, relative imports only: this package is published as the reproducible
tarball witness-methods-<LIBRARY_VERSION>.tar.gz whose sha256 is every method's `code_sha256` (SPEC §9.4), and
witness-verify imports it from that tarball to re-run a method offline.

Evidence passed to run(): {slot: {"slot", "kind", "sha256", "media_type", "name", "data": bytes}} for objects; an observation
is {"slot", "kind": "observation", "id", "manifest", "files": {name: bytes}} (observed.py); page.live gets its attempts
(page_live.py). match.screenshot is the one method that is not pure: the witness runs OCR first (match_screenshot.py).
A slot takes slot_counts[slot] = (min, max) items; every mechanical slot takes exactly one, judge.supports' `evidence` 1 to 5.
"""
import re
import urllib.parse
import unicodedata

from . import (canon, claim_matches_quote, compute_figure, judge_supports, match_exact, match_image_text, match_screenshot, match_text, page_live,  # noqa: F401
               post_by_author, quote_in_source, record_disclose, record_valid, recordcheck, tests_pass)
from .result import Result

# 1.8.0: judge.supports decision models (WM-2), 1.9.0: judge.supports 1.1.0 reliance rule (W2), 1.10.0: match.image-text (NS-11),
# 1.11.0: judge.supports 1.2.0 second question (brief-gaps W1), 1.12.0: record.valid and record.disclose 1.1.0 public time (P5),
# 1.13.0: record.valid and record.disclose 1.2.0, a landed public anchor without a block time fails the seal (P5 note 2),
# 1.14.0: compute.figure 1.0.0 (brief-gaps W2), 1.15.0: record.valid and record.disclose 1.3.0, a seal naming a public chain is
# never own-chain-only (trilix H8/H9), 1.16.0: judge.supports 1.3.0, the claim's own text masked (self-reference), the
# same-document note and the exception check after a supports (D122, option A), 1.17.0: judge.supports 1.4.0, the cascade
# option (D122 PR 2: run_cascade, decide(cascade_outputs=...), the -stage, -others and -shows prompts), 1.18.0: judge.supports
# 1.5.0, a plain call's exception check is skipped when its model's maker is the writer's (D122 option 2: exception-check-skipped),
# 1.19.0: judge.supports 1.6.0, one time limit for a whole call (not-run-deadline, judge-deadline, CHECK_DEADLINE, DEADLINE),
# 1.20.0: judge.supports 1.7.0, a page that did not load is not judged (page-not-loaded: settle deadline, unfilled template,
# loading placeholder), 1.21.0: judge.supports 1.8.0, options.screenshot sends the observation's screenshot (its top 2000
# rows, screenshot_for_model) to a chat model marked images, 1.22.0: judge.supports 1.9.0, options.screenshot also sends a
# capture: video observation's frames (at most 8, evenly spaced, JPEG up to 1,000,000 bytes, frames_for_model) as image/jpeg,
# 1.23.0: judge.supports 1.10.0, a frame is sent only whole (ends FF D9) and of at least 1000 bytes (whole_frame), and each
# image sent is preceded by a text label, "evidence N, video frame at M:SS" or "evidence N, screenshot" (image_label)
# 1.25.0: record.valid and record.disclose 1.4.0, Base mainnet ("base", 8453) is a public chain beside base-sepolia (D6)
# 1.27.0: judge.supports 1.13.0, a verified exception must narrow the claim (exception_narrows: menu, provenance, no mark)
# 1.28.0: judge.supports 1.14.0, a GitHub Actions ${{ expression }} is not an unfilled template (page_not_loaded), only an
# HTML response body can be one, and the limits text is true for decision models (no quotes, 80% confidence)
# 1.29.0: judge.supports 1.15.0, a plain call's judged-contradicted with no verified quote (decision votes only) stands only
# when the check model, asked with the stage prompt, quotes the contradicting passage (contradicted_check, contra_output)
# 1.30.0: judge.supports 1.16.0 (D135), an exception narrows a claim only with the claim words it limits (verbatim in the
# statement) and only when the agree model keeps the same passage for the same words (exception_agreement, agree_output)
# 1.31.0: judge.supports 1.17.0, the contradicted check (1.15.0) runs only when turned on (WITNESS_JUDGE_CONTRADICTED_CHECK,
# decide(contradicted_check_on=True)); off by default, so an unquoted judged-contradicted stands as until 1.14.0
# 1.32.0: compute.figure 1.1.0, operation percent-change: (b - a) / a * 100, a trailing % allowed (verification-tools scan);
#         a negative base a is unreadable (trilix's gate of #79)
# 1.33.0: claim.matches-quote 1.0.0 (D13 W1): the claim's numbers, dates, names, negation and listed conditions against the
#         sentence that holds its quote, by code (claim_matches_quote.py)
# 1.34.0: judge.supports 1.18.0 (D13 W3): under the second question a support also needs every condition of the quoted
#         sentences kept and every claim number found in them or derived from them (condition_check); else partly-supported
# 1.36.0: tests.pass 1.2.0 (a report must agree with itself, every format), compute.figure 1.3.0 and claim.matches-quote 1.1.0
#         (an exact half: half-up or half-even only), an outside tester's second round, decision 279
# 1.37.0: compute.figure 1.4.0, nothing about a value and no column name in detail (open in a private record), decision 282
LIBRARY_VERSION = "1.37.0"
POSITIVE, NEGATIVE, NEUTRAL = "positive", "negative", "neutral"
HEX_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
MAX_QUOTE = 4000


class ParamsError(ValueError):
    pass


class Method:
    def __init__(self, id, major, version, params_schema, slots, templates, findings, limits, run, check_params, mechanical=True,
                 determinism="pure", slot_counts=None, thresholds=None, pure=True):
        self.id, self.major, self.version = id, major, version
        self.params_schema, self.slots, self.templates = params_schema, slots, templates
        self.findings, self.limits, self._run, self.check_params = findings, limits, run, check_params
        self.mechanical, self.determinism = mechanical, determinism
        self.slot_counts = {s: tuple((slot_counts or {}).get(s, (1, 1))) for s in slots}
        self.thresholds, self.pure = thresholds, pure

    def render(self, assertion, vars_):
        return render_template(self.templates[bool(assertion)], vars_)


def render_template(template, vars_):
    """Fill {name} fields; an optional part `{ ...{name}...}` (a brace group starting with a space) is kept only when its
    inner field has a value."""
    def optional(m):
        inner = m.group(1)
        names = re.findall(r"\{(\w+)\}", inner)
        if all(vars_.get(n) not in (None, "") for n in names):
            return re.sub(r"\{(\w+)\}", lambda x: str(vars_[x.group(1)]), inner)
        return ""
    out = re.sub(r"\{( [^{}]*\{\w+\}[^{}]*)\}", optional, template)
    return re.sub(r"\{(\w+)\}", lambda x: str(vars_.get(x.group(1), "")), out)


def _no_params(params):
    if params != {}:
        raise ParamsError("this method takes no params: {}")


def _text_param(value, name, max_len=MAX_QUOTE):
    if not isinstance(value, str) or not value.strip():
        raise ParamsError(f"{name}: a non-empty string")
    if len(value) > max_len:
        raise ParamsError(f"{name}: at most {max_len} characters")
    if unicodedata.normalize("NFC", value) != value:
        raise ParamsError(f"{name}: must be NFC-normalised Unicode")
    if any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in value):
        raise ParamsError(f"{name}: control characters are not allowed")


def _quote_params(params):
    if set(params) != {"quote"}:
        raise ParamsError("params: exactly {quote}")
    _text_param(params["quote"], "quote")


def _claim_quote_params(params):
    """claim.matches-quote: exactly {claim, quote}, each 1 to 4000 characters of NFC text."""
    if not isinstance(params, dict) or set(params) != {"claim", "quote"}:
        raise ParamsError("params: exactly {claim, quote}")
    _text_param(params["claim"], "claim")
    _text_param(params["quote"], "quote")


def _image_text_params(params):
    """match.image-text: exactly {text}, the claimed block: 1 to 20,000 characters of NFC text (newlines and tabs allowed)."""
    if not isinstance(params, dict) or set(params) != {"text"}:
        raise ParamsError("params: exactly {text}")
    _text_param(params["text"], "text", match_image_text.MAX_TEXT)


def _tests_params(params):
    if not set(params) <= {"expect_commit"}:
        raise ParamsError("params: {expect_commit?}")
    if "expect_commit" in params and not (isinstance(params["expect_commit"], str) and HEX_COMMIT.match(params["expect_commit"])):
        raise ParamsError("expect_commit: 7 to 40 lowercase hex characters")


MAX_URL = 4096


def check_url(value, name="url"):
    """An absolute http(s) URL with a host, at most 4096 characters, NFC, no spaces or control characters. Ports, credentials
    and addresses are the fetcher's to refuse (a refusal is a signed `blocked`, not a 422)."""
    if not isinstance(value, str) or not value or len(value) > MAX_URL:
        raise ParamsError(f"{name}: an http(s) URL of at most {MAX_URL} characters")
    if unicodedata.normalize("NFC", value) != value or any(c.isspace() or unicodedata.category(c) == "Cc" for c in value):
        raise ParamsError(f"{name}: no spaces or control characters, NFC")
    try:
        u = urllib.parse.urlsplit(value)
        host = u.hostname
    except ValueError:
        raise ParamsError(f"{name}: not a URL") from None
    if u.scheme not in ("http", "https") or not host:
        raise ParamsError(f"{name}: an absolute http or https URL with a host")


def _url_params(params):
    if set(params) != {"url"}:
        raise ParamsError("params: exactly {url}")
    check_url(params["url"])


HANDLE_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _figure_params(params):
    """compute.figure: {operation, stated, columns, rows?, decimals? | significant?} (compute_figure.py)."""
    allowed = {"operation", "stated", "columns", "rows", "decimals", "significant"}
    if not isinstance(params, dict) or not {"operation", "stated", "columns"} <= set(params) or set(params) - allowed:
        raise ParamsError("params: {operation, stated, columns, rows?, decimals? | significant?}")
    op = params["operation"]
    if op not in compute_figure.OPERATIONS:
        raise ParamsError(f"operation: one of {', '.join(compute_figure.OPERATIONS)}")
    _text_param(params["stated"], "stated", max_len=64)
    if compute_figure.parse_number(params["stated"], percent=op in compute_figure.PERCENT) is None:
        raise ParamsError("stated: a number as written, e.g. 1,234.5 (a trailing % for percentage and percent-change only)")
    cols = params["columns"]
    if (not isinstance(cols, list) or not 1 <= len(cols) <= compute_figure.MAX_COLUMNS
            or not all(isinstance(c, str) and c.strip() for c in cols)):
        raise ParamsError(f"columns: 1 to {compute_figure.MAX_COLUMNS} header names")
    rows = params.get("rows")
    if rows is not None and (not isinstance(rows, list) or not 1 <= len(rows) <= compute_figure.MAX_ROWS
                             or not all(type(r) is int and r >= 1 for r in rows)):
        raise ParamsError(f"rows: 1 to {compute_figure.MAX_ROWS} data row numbers, from 1 (the header is not counted)")
    if rows is not None and len(set(rows)) != len(rows):
        raise ParamsError("rows: each row number at most once")  # holdout F3: [1, 1] would count a cell twice
    if "decimals" in params and "significant" in params:
        raise ParamsError("decimals or significant, not both")
    d = params.get("decimals")
    if d is not None and not (type(d) is int and 0 <= d <= compute_figure.MAX_DECIMALS):
        raise ParamsError(f"decimals: 0 to {compute_figure.MAX_DECIMALS}")
    s = params.get("significant")
    if s is not None and not (type(s) is int and 1 <= s <= compute_figure.MAX_SIGNIFICANT):
        raise ParamsError(f"significant: 1 to {compute_figure.MAX_SIGNIFICANT}")


FIGURE_SCHEMA = {
    "type": "object",
    "properties": {"operation": {"enum": list(compute_figure.OPERATIONS)}, "stated": {"type": "string", "maxLength": 64},
                   "columns": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                               "maxItems": compute_figure.MAX_COLUMNS},
                   "rows": {"type": "array", "items": {"type": "integer", "minimum": 1}, "minItems": 1,
                            "maxItems": compute_figure.MAX_ROWS},
                   "decimals": {"type": "integer", "minimum": 0, "maximum": compute_figure.MAX_DECIMALS},
                   "significant": {"type": "integer", "minimum": 1, "maximum": compute_figure.MAX_SIGNIFICANT}},
    "required": ["operation", "stated", "columns"], "additionalProperties": False}


def _handle_params(params):
    """post.by-author: exactly {handle}, an AT Protocol handle (a DNS name of two or more labels whose last label does not
    start with a digit), at most 253 characters. Compared case-insensitively; the template keeps it as written."""
    if not isinstance(params, dict) or set(params) != {"handle"}:
        raise ParamsError("params: exactly {handle}")
    h = params["handle"]
    if not isinstance(h, str) or not 3 <= len(h) <= 253 or not h.isascii():
        raise ParamsError("handle: an AT Protocol handle such as bsky.app")
    labels = h.split(".")
    if len(labels) < 2 or not all(HANDLE_LABEL.match(x) for x in labels) or labels[-1][0].isdigit():
        raise ParamsError("handle: an AT Protocol handle such as bsky.app (no @, no spaces)")


HANDLE_SCHEMA = {"type": "object", "properties": {"handle": {"type": "string", "minLength": 3, "maxLength": 253}},
                 "required": ["handle"], "additionalProperties": False}

URL_SCHEMA = {"type": "object", "properties": {"url": {"type": "string", "format": "uri", "maxLength": MAX_URL}},
              "required": ["url"], "additionalProperties": False}
NO_PARAMS = {"type": "object", "properties": {}, "additionalProperties": False}

METHODS = {
    "match.exact": Method(
        "match.exact", 1, "1.0.0", {"type": "object", "properties": {}, "additionalProperties": False},
        {"submitted": ("object",), "target": ("object",)},
        {True: "The submitted file {sha} is byte-identical to {target}.",
         False: "The submitted file {sha} is not byte-identical to {target}."},
        {"match": POSITIVE, "differs": NEGATIVE}, "Bytes only.", match_exact.run, _no_params),
    "quote.in-source": Method(
        "quote.in-source", 1, "1.0.0",
        {"type": "object", "properties": {"quote": {"type": "string", "minLength": 1, "maxLength": MAX_QUOTE}},
         "required": ["quote"], "additionalProperties": False},
        {"source": ("object",)},
        {True: "{source} contains the passage: “{quote}”.",
         False: "{source} does not contain the passage: “{quote}”."},
        {"quote-found": POSITIVE, "quote-absent": NEGATIVE},
        "Exact passage after canon/1 (whitespace, quotes and dashes unified; case kept).", quote_in_source.run, _quote_params),
    # D13 W1: does the claim keep what its quote says? Numbers, dates, names, negation and listed conditions; no model
    "claim.matches-quote": Method(
        "claim.matches-quote", 1, claim_matches_quote.VERSION,
        {"type": "object", "properties": {"claim": {"type": "string", "minLength": 1, "maxLength": MAX_QUOTE},
                                          "quote": {"type": "string", "minLength": 1, "maxLength": MAX_QUOTE}},
         "required": ["claim", "quote"], "additionalProperties": False},
        {"source": ("object",)},
        {True: "{source} contains the passage “{quote}”, and the claim “{claim}” keeps its numbers, dates, names, negation "
               "and listed conditions.",
         False: "It is not so that {source} contains the passage “{quote}” and the claim “{claim}” keeps its numbers, dates, "
                "names, negation and listed conditions."},
        {"claim-matches": POSITIVE, "claim-rounded": POSITIVE, "quote-absent": NEGATIVE, "number-absent": NEGATIVE,
         "negation-differs": NEGATIVE, "condition-dropped": NEGATIVE, "subject-missing": NEUTRAL},
        "Compared by code with the sentence that holds the passage: numbers and their units, in digits or in words (a rounded "
        "number within half a unit of its last written place counts; a quantity word with no value, such as hundreds or "
        "several, counts only when the passage has the same words with the same multipliers, so hundreds is not hundreds of "
        "thousands, and a scale the passage gives the quoted quantity must be kept; a range is read with each end's unit and "
        "scale, and a range's scale or unit after its high end holds for its low end too), month names, capitalised names, negation words and a fixed list of "
        "conditions (bounds before a number, hedges, if, unless, only, beta and others). Common words are not compared, "
        "and whether the claim is true was not judged.",
        claim_matches_quote.run, _claim_quote_params),
    "tests.pass": Method(
        "tests.pass", 1, "1.2.0",
        {"type": "object", "properties": {"expect_commit": {"type": "string", "pattern": "^[0-9a-f]{7,40}$"}},
         "additionalProperties": False},
        {"log": ("object",)},
        {True: "The test output {sha} reports at least one test run and no failures{ for commit {expect_commit}}.",
         False: "The test output {sha} does not report at least one test run and no failures{ for commit {expect_commit}}."},
        {"tests-passed": POSITIVE, "tests-failed": NEGATIVE, "commit-mismatch": NEUTRAL, "commit-absent": NEUTRAL},
        "The log's origin was not verified.", tests_pass.run, _tests_params),
    "judge.supports": Method(
        "judge.supports", 1, judge_supports.VERSION, {"type": "object", "properties": {}, "additionalProperties": False},
        {"evidence": ("object", "observation")},
        {True: "{statement}", False: "Asserted false: {statement}"},
        {"judged-supports": POSITIVE, "judged-contradicted": NEGATIVE, "judged-silent": NEUTRAL,
         "judged-partly-supported": NEGATIVE},  # 1.2.0: the second question, assertion true only (so NOT_SUPPORTED)
        # 1.17.0: 1.14.0's text again: the contradicted check (1.15.0's sentence) is off by default, so it does not hold
        "A language model's reading of the visible text of the evidence. A chat model's reading is kept only with exact "
        "quotes the witness verified; a decision model gives no quotes, and its choice counts only at 80% confidence or "
        "more. It is not proof that the statement is true, and another model may read the evidence differently.",
        judge_supports.run, _no_params, mechanical=False, determinism="model", slot_counts={"evidence": (1, 5)}),
    "page.live": Method(
        "page.live", 1, "1.0.0", URL_SCHEMA, {"page": ("url",)},
        {True: "{url} was live when observed at {fetched_at}.", False: "{url} was not live when observed at {fetched_at}."},
        {"live": POSITIVE, "not-live": NEGATIVE},
        "Live means a 2xx answer with visible text from the witness's network at that time.", page_live.run, _url_params,
        determinism="observed"),
    "match.text": Method(
        "match.text", 1, "1.0.0", NO_PARAMS, {"submitted": ("object",), "page": ("url", "observation")},
        {True: "The submitted text {sha} matches the content of {url} observed at {fetched_at}.",
         False: "The submitted text {sha} does not match the content of {url} observed at {fetched_at}."},
        {"match": POSITIVE, "differs": NEGATIVE},
        "Compared visible text after canon/1 at the stated layer. Images, scripts and hidden text were not compared.",
        match_text.run, _no_params, thresholds={"T_bp": match_text.T_BP, "F_bp": match_text.F_BP}),
    "match.screenshot": Method(
        "match.screenshot", 1, "1.0.0", NO_PARAMS, {"submitted": ("object",), "page": ("url", "observation")},
        {True: "The submitted image {sha} shows text consistent with {url} observed at {fetched_at}.",
         False: "The submitted image {sha} shows text not consistent with {url} observed at {fetched_at}."},
        {"consistent": POSITIVE, "differs": NEGATIVE},
        "Compared the text read from the image. The pixels were not proven; an image can be edited.", match_screenshot.run,
        _no_params, determinism="ocr", thresholds={"T_bp": match_screenshot.T_BP, "F_bp": match_screenshot.F_BP}, pure=False),
    "post.by-author": Method(
        "post.by-author", 1, "1.0.0", HANDLE_SCHEMA, {"post": ("url", "observation")},
        {True: "The post at {url} was published by the account {handle}.",
         False: "The post at {url} was not published by the account {handle}."},
        {"author-verified": POSITIVE, "author-platform": POSITIVE, "author-differs": NEGATIVE,
         "signature-unverifiable": NEUTRAL, "handle-unresolved": NEUTRAL},
        "Proves which account key or platform account published the post, not who controls the account. The post time is the "
        "author's own claim.", post_by_author.run, _handle_params, determinism="observed"),
    "record.valid": Method(
        "record.valid", 1, "1.4.0", NO_PARAMS, {"record": ("record",), "key_list": ("object",)},
        {True: "Record {id} is validly signed under key list {key_list_sha} and sealed.",
         False: "Record {id} is not validly signed under key list {key_list_sha} and sealed."},
        {"record-valid": POSITIVE, "record-invalid": NEGATIVE},
        "Checks signature, key validity and seal under the given key list only, not the record's content.",
        record_valid.run, _no_params),
    "record.disclose": Method(
        "record.disclose", 1, "1.4.0", NO_PARAMS, {"record": ("record",), "disclosure": ("object",)},
        {True: "Record {id}, {sealed}, had the content shown here.", False: None},
        {"disclosed": POSITIVE},
        "Publishes an earlier private record unchanged. No new check was made.", record_disclose.run, _no_params),
    # brief-gaps W2 (R16a): a stated figure recomputed by code from the selected cells of a table; no model
    "compute.figure": Method(
        "compute.figure", 1, compute_figure.VERSION, FIGURE_SCHEMA, {"table": ("object", "observation")},
        {True: "The {operation} of {cells} selected cells of {table} is {stated} at the stated rounding{ (recomputed: {recomputed})}"
               "{ (not computed: {why})}.",
         False: "The {operation} of {cells} selected cells of {table} is not {stated} at the stated rounding{ (recomputed: {recomputed})}"
               "{ (not computed: {why})}."},
        {"computed-matches": POSITIVE, "computed-differs": NEGATIVE},
        "Recomputes the figure from the selected cells only. Whether the table's numbers are right, and whether these are "
        "the cells the claim means, were not checked.", compute_figure.run, _figure_params),
    # NS-11: R1 is pure (this package); the transcription it reads is made by the witness (claim_witness/transcribe.py) and
    # kept in the record's body, so witness-verify re-runs R1 from this tarball. code_sha256 is the tarball's.
    "match.image-text": Method(
        "match.image-text", 1, "1.0.0",
        {"type": "object", "properties": {"text": {"type": "string", "minLength": 1, "maxLength": match_image_text.MAX_TEXT}},
         "required": ["text"], "additionalProperties": False},
        {"image": ("object",)},
        {True: "The submitted image {sha} shows the text with sha256 {text_sha256}.",
         False: "The submitted image {sha} does not show the text with sha256 {text_sha256}."},
        {"consistent": POSITIVE, "differs": NEGATIVE},
        "A vision model only transcribed the image; the witness compared that transcription with the text by rule R1 (a "
        "missing number or date, or three missing words, differs). The pixels were not proven: an image can be edited, and a "
        "model can misread one.", match_image_text.run, _image_text_params, determinism="model"),
}


def get(method_id):
    return METHODS.get(method_id)


def finding_class(method_id, finding):
    """positive, negative or neutral for a finding; neutral for None (no finding)."""
    if finding is None:
        return NEUTRAL
    return METHODS[method_id].findings[finding]


def run(method_id, params, evidence):
    """Run a method over evidence by slot: a Result."""
    return METHODS[method_id]._run(params, evidence)


def render_statement(method_id, assertion, vars_):
    return METHODS[method_id].render(assertion, vars_)
