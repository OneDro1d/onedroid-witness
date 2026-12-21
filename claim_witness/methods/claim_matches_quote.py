"""claim.matches-quote 1.0.0 (D13 W1, README decision 274): does the claim keep what its quote says? Code only, no model.

The quote must be in the source, as quote.in-source finds it (canon/1 on both, case kept, a line break counts as a space).
The claim is then compared with the CONTEXT, the sentence or sentences that hold the quote: a sentence ends at a line break,
or at . ! ? followed by a space or the end of the text.
- Numbers and dates: each number in the claim, with its unit (%, x, or a scale: k K thousand, M million mn, B billion bn,
  T trillion tn), is in the context with the same value and unit (equal: 52% for 52.0%, 4000 for 4,000), or within half a
  unit of the claim's last written place (rounded: 422B for 422.1B). Each month name in the claim is in the context.
- Names: each run of capitalised words in the claim, with the version numbers between or after them (Gemini 3 Pro, GPT-5), is
  in the context, case ignored. A word that starts a sentence of the claim is not a name when it is a common opening word
  (OPENERS). Month names are dates, not names. Numbers inside a name are the name's, not numbers.
- Negation (NEGATION) in the claim and in the quote with the three words before it must agree: both or neither. The bounds
  "no more than", "no less than" and "no fewer than" are not negation.
- Conditions, a closed list over the context: a bound before a number is kept by any bound of its class in the claim (BOUNDS);
  a hedge by any hedge (HEDGES); any other listed word (EXACT) only by itself.
- trilix's gate of 968be41: a sign before the digits is part of the value (-12.5% is neither 12.5% nor +12.5%; a hyphen after
  a word or a digit is no sign); a currency sign or code (CODES, CURRENCY_SIGNS) is part of the unit, and a number with none
  matches either; "times" is x; a range in the context (a-b, a to b, between a and b; never inside an ISO date) is a
  condition "range", kept only when the claim has both ends; currency codes and sentence-opening bound words are no names.
Finding, the first that applies: quote-absent, number-absent, negation-differs, condition-dropped, subject-missing,
claim-rounded, claim-matches. A quote found more than once is compared at each occurrence and the most favourable finding
is kept (FAVOUR; ties: the earliest), with detail.occurrences. detail is scalars only, as the signer requires (schemas._detail): counts, offsets into the source
text and into the claim (after canon/1's character step, as the claim was compared), booleans, and the first dropped condition in
the closed list's own words; never text of the source. Exact decimals, never floats."""
import re
from decimal import Decimal

from . import canon
from .result import Result

VERSION = "1.0.0"

MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November",
          "December")
OPENERS = frozenset(w.lower() for w in (
    "The A An This That These Those It Its In On At For Our We Each Every All Some Most Many They Their He She His Her "
    "Your You I If When With By From As After Before Since Today Last Next Both Only Also There Here Of To And But Or So "
    "Then Now Yet What Which Who How Why Where Not No "
    # a sentence may open with a bound or a range word; it is no name, so the number after it stays a number (gate F3)
    "Between About Around Over Under Up Nearly Almost Roughly Approximately More Less Fewer Just").split())
SCALES = {"k": 3, "K": 3, "thousand": 3, "M": 6, "million": 6, "mn": 6, "B": 9, "billion": 9, "bn": 9, "T": 12,
          "trillion": 12, "tn": 12}
# trilix's gate of 968be41: F1 a sign before the digits is part of the value (canon/1 reads U+2212 as -; a hyphen after a word
# or a digit is no sign, so "5-10%" and "COVID-19" read 10 and 19); F2 a currency sign or code before (or a code after) is
# part of the unit; "times" is x.
CODES = ("USD", "EUR", "GBP", "JPY", "CHF", "PLN", "CAD", "AUD")
CURRENCY_SIGNS = {"US$": "USD", "C$": "CAD", "A$": "AUD", "$": "USD", "\u20ac": "EUR", "\u00a3": "GBP", "\u00a5": "JPY"}
_CODES = "|".join(CODES)
NUMBER = re.compile(r"(?<![\w.])([-\u2212+])?(?:(US\$|C\$|A\$|[$\u20ac\u00a3\u00a5])|(" + _CODES + r")\s?)?"
                    r"(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?"
                    r"(?:(%|[kKMBTx])(?!\w)|\s?(percent|per cent|thousand|million|billion|trillion|bn|mn|tn|times)\b)?"
                    r"(?:\s?(" + _CODES + r")\b)?")
# F3: a range in the context is a condition, kept only when the claim keeps both ends. "a-b" / "a to b" between two numbers,
# or "between a and b"; never inside an ISO date (2026-12-21) or a longer hyphenated run.
RANGE = re.compile(r"(?<![\w.\-])(\d+(?:\.\d+)?)%?\s?(?:-|to)\s?(\d+(?:\.\d+)?)(?![\d.]|-\d)"
                   r"|\bbetween\s(\d+(?:\.\d+)?)%?\s(?:and|-|to)\s(\d+(?:\.\d+)?)(?![\d.])", re.IGNORECASE)
RANGE_WORDS = frozenset(("range", "ranges", "ranged", "ranging", "vary", "varies", "varied", "varying"))
FAVOUR = ("claim-matches", "claim-rounded", "subject-missing", "condition-dropped", "negation-differs", "number-absent")
MONTH = re.compile(r"\b(" + "|".join(MONTHS) + r")\b")
WORD = re.compile(r"(?<![\w.])(?:[A-Za-z][A-Za-z0-9&'-]*|\d+(?:\.\d+)*)")  # 422B is one number, never the name "B"
NEGATION = re.compile(r"\b(?:not|no|never|none|nothing|neither|nor|without|cannot)\b|n't\b", re.IGNORECASE)
NOT_NEGATION = re.compile(r"\bno (?:more|less|fewer) than\b", re.IGNORECASE)
BOUNDS = {
    "upper": ("up to", "at most", "as much as", "as many as", "no more than", "under", "less than", "fewer than", "below"),
    "lower": ("at least", "no less than", "no fewer than", "more than", "over", "above"),
    "approx": ("about", "around", "roughly", "approximately", "nearly", "almost", "~"),
}
BOUND_CLASS = {p: c for c, ps in BOUNDS.items() for p in ps}
BOUND = re.compile(r"(?<!\w)(" + "|".join(re.escape(p) for p in sorted(BOUND_CLASS, key=len, reverse=True))
                   + r")\s*[$€£]?\d", re.IGNORECASE)
HEDGES = ("might", "could", "expected to", "estimated", "projected", "plans to")
HEDGE = re.compile(r"\b(" + "|".join(HEDGES) + r")\b|\b(may)\b", re.IGNORECASE)
EXACT = ("if", "unless", "except", "excluding", "provided that", "as long as", "subject to", "only", "beta", "preview", "pilot")
EXACT_RE = re.compile(r"\b(" + "|".join(re.escape(p) for p in EXACT) + r")\b", re.IGNORECASE)
SENTENCE_END = re.compile(r"[.!?](?=\s|$)")


def _numbers(text, skip=()):
    """[(start, as written, value, half unit, unit)] for each number of text outside the skip spans."""
    out = []
    for m in NUMBER.finditer(text):
        if any(a <= m.start() < b for a, b in skip):
            continue
        sign, csign, cpre, whole, dec, mark, word, cpost = m.groups()
        whole, dec = whole.replace(",", ""), dec or ""
        suffix = mark or word or ""
        currency = CURRENCY_SIGNS.get(csign) if csign else (cpre or cpost or "")
        unit = "%" if suffix in ("%", "percent", "per cent") else "x" if suffix in ("x", "times") else currency
        scale = Decimal(10) ** SCALES.get(suffix, 0)
        value = Decimal(whole + ("." + dec if dec else "")) * scale
        if sign in ("-", "\u2212"):
            value = -value
        half = Decimal(5) * Decimal(10) ** -(len(dec) + 1) * scale
        out.append((m.start(), m.group(0).strip(), value, half, unit))
    return out


def units_agree(a, b):
    """The same unit, or a currency on one side and none on the other (F2: "5" matches "$5", "$5" never matches "EUR 5")."""
    return a == b or (a == "" and b in CODES) or (b == "" and a in CODES)


def _ranges(text):
    """[(start, low, high)] of the ranges in text (F3), as Decimals. F3b: a range is written low to high, and "from a to b"
    is a change ("rose from 100 to 300"), a range only after a range word ("range from 10 to 12", "varies from 2 to 5")."""
    out = []
    for m in RANGE.finditer(text):
        a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        lo, hi = Decimal(a), Decimal(b)
        if not lo < hi:
            continue
        before = text[:m.start()].split()[-2:]
        if (m.group(1) and "to" in m.group(0).lower() and before and before[-1].lower() == "from"
                and not (len(before) == 2 and before[0].lower().strip(",;:") in RANGE_WORDS)):
            continue
        out.append((m.start(), lo, hi))
    return out


def _sentence_start(text, pos):
    before = text[:pos].rstrip()
    return not before or before[-1] in ".!?:"


def _names(claim):
    """[(start, end, text)]: runs of capitalised words, with the numbers inside or after them."""
    runs, words = [], list(WORD.finditer(claim))
    i = 0
    while i < len(words):
        w = words[i]
        t = w.group(0)
        starts = (t[0].isupper() and t not in MONTHS and t != "I" and t not in CODES
                  and not (_sentence_start(claim, w.start()) and t.lower() in OPENERS))
        if not starts:
            i += 1
            continue
        end = w.end()
        j = i + 1
        while j < len(words) and claim[end:words[j].start()] == " ":
            n = words[j].group(0)
            if not (n[0].isdigit() or (n[0].isupper() and n not in MONTHS and n not in CODES)):
                break
            end = words[j].end()
            j += 1
        runs.append((w.start(), end, claim[w.start():end]))
        i = j
    return runs


def _has(text, phrase):
    return re.search(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", text, re.IGNORECASE) is not None


def _negated(text):
    return NEGATION.search(NOT_NEGATION.sub(" ", text)) is not None


def _conditions(text):
    """[(start, phrase, kind)] in the order they appear; phrase is the closed list's own form."""
    found = [(m.start(), m.group(1).lower(), "bound") for m in BOUND.finditer(text)]
    found += [(m.start(), (m.group(1) or m.group(2)).lower(), "hedge") for m in HEDGE.finditer(text)
              if m.group(1) or m.group(2) == "may"]
    found += [(m.start(), m.group(1).lower(), "exact") for m in EXACT_RE.finditer(text)]
    return sorted(found)


def _context(text, i, j):
    start = max(text.rfind("\n", 0, i) + 1, max((m.end() for m in SENTENCE_END.finditer(text, 0, i)), default=0))
    while start < i and text[start].isspace():
        start += 1
    nl = text.find("\n", j)
    m = SENTENCE_END.search(text, max(i, j - 1))
    end = min(nl if nl >= 0 else len(text), m.end() if m else len(text))
    return start, max(end, j)


def _compare(text, flat, quote, claim_text, i):
    """(finding, detail) for the occurrence of the quote at offset i of the flat text."""
    j = i + len(quote)
    cs, ce = _context(text, i, j)
    ctx = flat[cs:ce]

    names = _names(claim_text)
    spans = [(a, b) for a, b, _ in names]
    have = _numbers(ctx)
    claim_numbers = _numbers(claim_text, spans)
    missing, rounded = [], []
    for pos, written, value, half, unit in claim_numbers:
        same = [v for _, _, v, _, u in have if units_agree(unit, u)]
        if value in same:
            continue
        if any(abs(v - value) <= half for v in same):
            rounded.append(written)
        else:
            missing.append((pos, written))
    missing += [(m.start(), m.group(1)) for m in MONTH.finditer(claim_text) if not _has(ctx, m.group(1))]
    names_missing = [(a, b) for a, b, t in names if not _has(ctx, t)]

    window = " ".join(ctx[:i - cs].split()[-3:] + [quote])
    neg_claim, neg_source = _negated(claim_text), _negated(window)

    claim_bounds = {BOUND_CLASS[p] for _, p, k in _conditions(claim_text) if k == "bound"}
    claim_hedged = any(k == "hedge" for _, _, k in _conditions(claim_text))
    drops = []
    for pos, phrase, kind in _conditions(ctx):
        kept = (BOUND_CLASS[phrase] in claim_bounds if kind == "bound" else claim_hedged if kind == "hedge"
                else _has(claim_text, phrase))
        if not kept:
            drops.append((pos, phrase))
    values = {v for _, _, v, _, _ in claim_numbers}
    drops += [(pos, "range") for pos, lo, hi in _ranges(ctx) if not (lo in values and hi in values)]  # F3
    dropped = []
    for _, phrase in sorted(drops):
        if phrase not in dropped:
            dropped.append(phrase)

    first_number = min(missing) if missing else None
    first_name = names_missing[0] if names_missing else None
    detail = dict(start=i, end=j, context_start=cs, context_end=ce,
                  numbers_missing=len(missing), numbers_rounded=len(rounded), names_missing=len(names_missing),
                  conditions_dropped=len(dropped),
                  number_missing_at=first_number[0] if first_number else None,
                  number_missing_end=first_number[0] + len(first_number[1]) if first_number else None,
                  name_missing_at=first_name[0] if first_name else None,
                  name_missing_end=first_name[1] if first_name else None,
                  condition_dropped=dropped[0] if dropped else None,
                  negation_claim=neg_claim, negation_source=neg_source)
    if missing:
        finding = "number-absent"
    elif neg_claim != neg_source:
        finding = "negation-differs"
    elif dropped:
        finding = "condition-dropped"
    elif names_missing:
        finding = "subject-missing"
    elif rounded:
        finding = "claim-rounded"
    else:
        finding = "claim-matches"
    return finding, detail


def run(params, evidence):
    src = evidence["source"]
    vars_ = {"source": src["sha256"], "quote": params["quote"], "claim": params["claim"]}
    try:
        text = canon.canon1(src["data"], src.get("media_type"), layer="response")
    except ValueError:
        return Result(None, {}, vars_, reason="unreadable")
    quote = canon.normalise(params["quote"]).replace("\n", " ")
    claim_text = canon.normalise(params["claim"]).replace("\n", " ")
    flat = text.replace("\n", " ")
    detail = {"source_chars": len(text)}
    if not quote or not claim_text:
        return Result(None, detail, vars_, reason="unreadable")
    found = []  # F4: every occurrence, the most favourable finding kept (ties: the earliest)
    i = flat.find(quote)
    while i >= 0:
        found.append(_compare(text, flat, quote, claim_text, i))
        i = flat.find(quote, i + 1)
    if not found:
        return Result("quote-absent", detail, vars_)
    finding, best = min(found, key=lambda fd: FAVOUR.index(fd[0]))
    detail.update(best, occurrences=len(found))
    return Result(finding, detail, vars_)
