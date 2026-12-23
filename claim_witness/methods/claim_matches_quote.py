"""claim.matches-quote 1.1.0 (D13 W1, README decision 274; 1.1.0 ties, 279): does the claim keep what its quote says? Code only, no model.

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
- trilix's gate of 68e7c14: F6 number words are numbers on both sides (SMALL, TENS, MULTIPLIERS, dozen, TIMES_WORDS, half;
  "percent" after one is %, "times" x); a quantity word with no value (VAGUE) is kept only by the same word; F5 a range's or
  change's second unit carries to a first number written without one ("5-10%" holds 5%).
- trilix's gate of 781af29: F7 a quantity word with no value is the whole phrase, with every multiplier attached to it
  ("hundreds of thousands", "several thousand"), compared whole (_vague_key); "half a dozen" is 6, "half a million" 500,000.
  F8 a range's scale after its high end scales the range ("5-10 million"), in the context and in the claim (whose ranges'
  carries replace the low end's reading). F9 that scale carries to a bare low end and replaces its reading.
- trilix's gate of ca86c14: F10 a pair (range or change) is read on the numbers already read (_pairs), so each end has its
  own unit, scale and currency, words included ("5 million to 10 million", "$5 to $10", "5k-10k", "ten to twenty"); a bare
  year or a bare number before a currency written in front of the next is no pair; a carried scale may not reach the high
  end. F11 "scores of" is vague, and a floor: a quantity phrase with a scale at or right before the quote must keep its
  scale in the claim, else the condition "scale" is dropped (_scale_drops).
- trilix's gate of 3ef3983: F12 "from a to b" is a change only after a change verb (CHANGE_VERBS), else a range; F13 letters
  the reader left after the low end do not break a pair when the high end carries the same; F14 a year is a 1900-2099 after
  a year word (YEAR_BEFORE); F15 no front-currency guard; F16 "a few to several thousand" is one vague phrase.
- trilix's gate of ce8479b: F17 m/b/t after digits is a scale with a currency or in a pair beside a currency or scale
  (_letter_scales); F18 the change verb may be six words back in the same clause; F19 many/some end a vague range, and a
  vague range the claim does not hold whole drops "range" (_vague_range_drops).
- trilix's gate of 3e1a1b8: F20 a CHANGE_VERBS word after a determiner (DETERMINERS), or with a finite verb (FINITE_VERBS)
  between it and "from", is a noun ("the rose garden has", "drop zones hold"), so "from a to b" stays a range (_noun_use).
Finding, the first that applies: quote-absent, number-absent, negation-differs, condition-dropped, subject-missing,
claim-rounded, claim-matches. A quote found more than once is compared at each occurrence and the most favourable finding
is kept (FAVOUR; ties: the earliest), with detail.occurrences. detail is scalars only, as the signer requires (schemas._detail): counts, offsets into the source
text and into the claim (after canon/1's character step, as the claim was compared), booleans, and the first dropped condition in
the closed list's own words; never text of the source. Exact decimals, never floats."""
import bisect
import re
from decimal import Decimal, localcontext

from . import canon
from .compute_figure import rounds_to
from .result import Result

VERSION = "1.1.0"  # 1.1.0 (library 1.36.0): an exact half keeps only half-up and half-even (external round 2 c)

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
# F3: a range in the context is a condition, kept only when the claim keeps both ends: "a-b" / "a to b" between two numbers,
# or "between a and b"; never inside an ISO date (2026-12-21) or a longer hyphenated run. F10: read by _pairs on the numbers
# already read, so "5 million to 10 million", "$5 to $10", "5k-10k" and "ten to twenty" are ranges too.
# F10 (trilix's gate of ca86c14): the pair reader runs on numbers already read, so each end has its unit, scale and currency
PAIR_SEP = re.compile(r"\s?[-\u2013]\s?|\s+to\s+", re.IGNORECASE)
BETWEEN_SEP = re.compile(r"\s?[-\u2013]\s?|\s+(?:to|and)\s+", re.IGNORECASE)
BETWEEN_BEFORE = re.compile(r"\bbetween\s+$", re.IGNORECASE)
SCALE_WORDS = ("thousand", "million", "billion", "trillion")  # F11 floor
# F14: a 1900-2099 number is a year after one of these words
LETTER_SCALES = {"m": 6, "b": 9, "t": 12}  # F17, read only as _letter_scales allows
CLAUSE_SPLIT = re.compile(r"[;:!?]|[.,](?!\d)")  # F18
CLAUSE_STOP = frozenset(("and", "but", "while", "which", "that"))  # F18
YEAR_BEFORE = frozenset(("in", "since", "from", "by", "until", "till", "during", "through", "before", "after"))
# F12: "from a to b" is a change after one of these, within the three words before "from"
CHANGE_VERBS = frozenset((
    "rose rise rises rising risen fell fall falls falling fallen grew grow grows growing grown went go goes going gone "
    "increased increase increases increasing decreased decrease decreases decreasing climbed climb climbs climbing "
    "dropped drop drops dropping jumped jump jumps jumping cut cuts cutting declined decline declines declining "
    "moved move moves moving shrank shrink shrinks shrinking shrunk surged surge surges surging soared soar soars soaring "
    "slipped slip slips slipping slid slide slides sliding expanded expand expands expanding improved improve improves "
    "improving changed change changes changing raised raise raises raising lowered lower lowers lowering reduced reduce "
    "reduces reducing boosted boost boosts boosting doubled tripled halved plunged plunge plunges plunging tumbled "
    "tumble tumbles tumbling spiked spike spikes spiking").split())
# F20: a CHANGE_VERBS word after a determiner, or with a finite verb between it and "from", is a noun
DETERMINERS = frozenset("the a an this that these those its our their his her my your each every".split())
FINITE_VERBS = frozenset((
    "has have had is are was were holds hold held contains contain contained offers offer offered spans span spanned "
    "includes include included covers cover covered serves serve served employs employ employed seats seated takes "
    "took carries carry carried supports support supported counts lasts lasted weighs weighed measures measured "
    "sells sold costs runs ran").split())
MAX_CONTEXT = 50000  # characters of one sentence; a longer one (a data file on one line) is no sentence: too-large
MAX_WORK = 200000000  # over every occurrence of the quote, characters of context times characters of claim, each with a
CONTEXT_COST, CLAIM_COST = 200, 100  # fixed part for the comparison itself: too-large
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
LINE_END = re.compile("\n")
SENTENCE_END = re.compile(r"[.!?](?=\s|$)")
# trilix's gate of 68e7c14: F6 number words are numbers, read in the claim and in the context alike.
SMALL = {w: i for i, w in enumerate((
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen "
    "eighteen nineteen").split())}
TENS = {w: 10 * (i + 2) for i, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split())}
MULTIPLIERS = {"hundred": 2, "thousand": 3, "million": 6, "billion": 9, "trillion": 12}
TIMES_WORDS = {"twice": 2, "double": 2, "triple": 3, "thrice": 3}  # 2x, 3x
NUMBER_WORDS = frozenset(SMALL) | frozenset(TENS) | frozenset(MULTIPLIERS) | frozenset(TIMES_WORDS) | {"dozen", "half"}
# F6 floor: a quantity word with no value is kept only by the same word in the context, never by a number
VAGUE = ("dozens", "hundreds", "thousands", "millions", "billions", "trillions", "several", "a few", "a couple",
         "a handful", "tens of")
# a fraction is not valued either: "a third", "two-thirds", "one and a half" (its numerator is no number of its own)
FRACTION = (r"(?:a|an|one|two|three|four|five|six|seven|eight|nine|ten)[\s-](?:thirds?|quarters?|fifths?|sixths?|sevenths?"
            r"|eighths?|ninths?|tenths?)|(?:(?:zero|one|two|three|four|five|six|seven|eight|nine|ten)\s)?and a half")
# trilix's gate of 781af29: F7 a vague quantity is the whole phrase, the vague word with every multiplier attached to it
# ("hundreds of thousands", "a few hundred", "several thousand"); claim and context agree only on the same phrase (_vague_key)
VAGUE_MULT = r"(?:hundreds?|thousands?|millions?|billions?|trillions?|dozens?)"
VAGUE_CORE = ("|".join(re.escape(p) for p in VAGUE if p != "tens of")
              + r"|tens(?=\s(?:of|to)\s)|scores(?=\s(?:of|to)\s)")  # F11; F16: "tens to hundreds"
# F16: a vague range ("a few to several thousand", "tens to hundreds of thousands") is one phrase
# F19: "many" and "some" count only as an end of such a range ("some to many users"), never alone
RANGE_CORE = VAGUE_CORE + "|many|some"
VAGUE_RE = re.compile(r"(?<![\w-])(" + FRACTION + "|(?:(?:" + RANGE_CORE + r")\sto\s(?:" + RANGE_CORE + r")|(?:"
                      + VAGUE_CORE + r"))(?:\s(?:of\s)?" + VAGUE_MULT + r")*)(?![\w-])", re.IGNORECASE)
SINGULAR = {w + "s": w for w in ("hundred", "thousand", "million", "billion", "trillion", "dozen")}
VAGUE_WORDS = frozenset(w for p in VAGUE for w in p.split() if w not in ("a", "of")) | {"scores"}
LETTERS = re.compile(r"[A-Za-z]+")
WORD_UNIT = re.compile(r"\s?(percent|per cent)\b|\s(times)\b", re.IGNORECASE)
ONE_NOT_A_NUMBER_AFTER = frozenset(("no", "any", "each", "every", "which", "this", "that", "the", "someone"))
ONE_NOT_A_NUMBER_BEFORE = frozenset(("of", "another", "by"))


def _word_value(words):
    """The value of a run of number words (each lower case, "and" already left out), or None when it is no number: a run may
    not open with a multiplier or dozen unless "a"/"an" comes before it (the caller passes "a" as one)."""
    total, current, seen, largest = 0, 0, False, 0
    for w in words:
        if w in ("a", "an"):
            if seen:
                return None
            current, seen = 1, True
        elif w in SMALL:
            current, seen = current + SMALL[w], True
        elif w in TENS:
            current, seen = current + TENS[w], True
        elif w == "dozen":
            if not seen:
                return None
            current *= 12
        elif w == "hundred":
            if not seen:
                return None
            current *= 100
        elif w in MULTIPLIERS:
            if not seen:
                return None
            total, current = total + current * 10 ** MULTIPLIERS[w], 0
            largest = max(largest, MULTIPLIERS[w])
        else:
            return None
    return Decimal(total + current), largest


def _covered(spans):
    """A test: is a position inside one of the spans? (the spans merged once, so each question is a binary search)"""
    merged = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    starts = [a for a, _ in merged]

    def inside(pos):
        k = bisect.bisect_right(starts, pos) - 1
        return k >= 0 and pos < merged[k][1]
    return inside


def _between_before(text, pos):
    """Whether "between" and spaces end text[:pos]; only the text just before pos is read."""
    return BETWEEN_BEFORE.search(text[max(0, pos - 80):pos]) is not None


def _word_numbers(text, skip=()):
    """[(start, as written, value, half unit, unit)] for each number written in words outside the skip spans (F6)."""
    out, toks, skipped = [], list(LETTERS.finditer(text)), _covered(skip)
    i = 0
    while i < len(toks):
        t = toks[i]
        w = t.group(0).lower()
        if skipped(t.start()) or (t.start() and (text[t.start() - 1].isalnum()
                                                                       or text[t.start() - 1] in ".-")):
            i += 1
            continue
        prev = toks[i - 1].group(0).lower() if i else ""
        if w in TIMES_WORDS or w == "half":
            after = text[t.end():t.end() + 7].lower()
            if w == "half" and prev in ("first", "second"):
                i += 1
                continue
            if w == "double" and re.match(r"[\s-]digit", after):
                i += 1
                continue
            # F7: "half a dozen" is 6, "half a million" 500,000: a number, half a unit of its last written place either way
            if w == "half" and i + 2 < len(toks) and toks[i + 1].group(0).lower() in ("a", "an") \
                    and toks[i + 2].group(0).lower() in ("dozen", "hundred", *MULTIPLIERS) \
                    and text[t.end():toks[i + 1].start()].isspace() \
                    and text[toks[i + 1].end():toks[i + 2].start()].isspace():
                m = toks[i + 2].group(0).lower()
                k = 0 if m == "dozen" else MULTIPLIERS.get(m, 2)
                value = Decimal(6) if m == "dozen" else Decimal("0.5") * Decimal(10) ** k
                half = Decimal("0.25") * Decimal(10) ** k if k >= 3 else Decimal("0.5")
                out.append((t.start(), text[t.start():toks[i + 2].end()], value, half, ""))
                i += 3
                continue
            value = Decimal(TIMES_WORDS[w]) if w in TIMES_WORDS else Decimal("0.5")
            out.append((t.start(), t.group(0), value, Decimal("0.5"), "x" if w in TIMES_WORDS else ""))
            i += 1
            continue
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        joined = nxt is not None and text[t.end():nxt.start()].isspace()
        opens = w in SMALL or w in TENS or (w in ("a", "an") and joined
                                             and nxt.group(0).lower() in ("dozen", "hundred", *MULTIPLIERS))
        if not opens:
            i += 1
            continue
        words, j, end = [w], i + 1, t.end()
        while j < len(toks):
            gap, n = text[end:toks[j].start()], toks[j].group(0).lower()
            if not (gap.isspace() or gap == "-"):
                break
            if n == "and" and words[-1] in MULTIPLIERS and j + 1 < len(toks) \
                    and text[toks[j].end():toks[j + 1].start()].isspace() \
                    and toks[j + 1].group(0).lower() in (*SMALL, *TENS):
                end = toks[j].end()  # the number word after "and" is always taken next
                j += 1
                continue
            if n not in SMALL and n not in TENS and n not in MULTIPLIERS and n != "dozen":
                break
            words.append(n)
            end = toks[j].end()
            j += 1
        parsed = _word_value(words)
        if parsed is None:
            i = j
            continue
        value, largest = parsed
        nxt_word = toks[j].group(0).lower() if j < len(toks) else ""
        if words == ["one"] and (prev in ONE_NOT_A_NUMBER_AFTER or nxt_word in ONE_NOT_A_NUMBER_BEFORE):
            i = j
            continue
        unit = ""
        m = WORD_UNIT.match(text, end)
        if m:
            unit, end = ("%" if m.group(1) else "x"), m.end()
        half = Decimal("0.5") * Decimal(10) ** (largest if largest >= 3 else 0)
        out.append((t.start(), text[t.start():end], value, half, unit))
        i = j
    return out


def _vague(text, skip=()):
    """[(start, as written)] for each quantity word with no value outside the skip spans (F6 floor)."""
    skipped = _covered(skip)
    return [(m.start(), m.group(1)) for m in VAGUE_RE.finditer(text) if not skipped(m.start())]


def _vague_key(phrase):
    """F7: what a vague phrase says, compared whole: case, hyphens, "of" and a multiplier's plural left out ("a couple of
    hundred" is "a couple hundred", "several thousands" is "several thousand"), every other word kept in order."""
    return tuple(SINGULAR.get(w, w) for w in phrase.lower().replace("-", " ").split() if w != "of")


def _all_numbers(text, skip=()):
    """Digits and words together, in the order they appear (F6); the words of a fraction or quantity word are not read."""
    vague = [(a, a + len(w)) for a, w in _vague(text, skip)]
    return _letter_scales(text, sorted(_numbers(text, skip) + _word_numbers(text, list(skip) + vague)))  # F17


def _scale_at(text, pos):
    """The power of ten of the scale written after the number whose digits start at pos (6 for "10 million"), else 0."""
    m = NUMBER.match(text, pos)
    return SCALES.get((m.group(6) or m.group(7) or "") if m else "", 0)


def _entry_scale(text, entry):
    """The power of ten of the scale an already read number carries: k/thousand ... for digits, hundred/thousand ... for words."""
    digit = re.search(r"\d", entry[1])
    if digit:
        lettered = re.search(r"\d([mbt])$", entry[1])  # F17: a letter _letter_scales joined
        return LETTER_SCALES[lettered.group(1)] if lettered else _scale_at(text, entry[0] + digit.start())
    return max((MULTIPLIERS.get(w, 0) for w in entry[1].lower().replace("-", " ").split()), default=0)


def _year(entry, text=None):
    """A bare four-digit number from 1900 to 2099, as written (no unit, scale, comma or decimals). F14: with text, only one
    written after a year word (YEAR_BEFORE: in, since, from, by ...) counts, so a count such as "1999 users" is no year."""
    if re.fullmatch(r"(?:19|20)\d\d", entry[1]) is None:
        return False
    if text is None:
        return True
    before = text[max(0, entry[0] - 200):entry[0]].split()[-1:]
    return bool(before) and before[0].lower() in YEAR_BEFORE


def _change_verb_before(text, pos):
    """F12, F18: a change verb (CHANGE_VERBS) among the six words before "from" at the end of text[:pos], in the same
    clause: the clause stops at , ; : . ! ? (not a decimal point or a digit group's comma) and at CLAUSE_STOP words."""
    words = [w.lower() for w in CLAUSE_SPLIT.split(text[max(0, pos - 500):pos])[-1].split()]
    if not words or words[-1] != "from":
        return False
    n = len(words)
    for i in range(n - 2, max(n - 8, -1), -1):
        w = words[i]
        if w in CLAUSE_STOP:
            return False
        if w in CHANGE_VERBS and not _noun_use(words, i):
            return True
    return False


def _noun_use(words, i):
    """F20: words[i], spelled like a change verb, is a noun ("the rose garden has", "the cut has", "drop zones hold") when
    the word before it is a determiner (DETERMINERS) or a finite verb (FINITE_VERBS) stands between it and "from"."""
    return (i > 0 and words[i - 1] in DETERMINERS) or any(w in FINITE_VERBS for w in words[i + 1:-1])


def _letter_scales(text, have):
    """F17: a scale letter right after a number written in digits (m, b, t: "EUR 500m"), which NUMBER does not take, is read
    as million, billion, trillion when the number has a currency, or when it is one end of a pair (PAIR_SEP / BETWEEN_SEP)
    whose other end has a currency or a scale NUMBER read (k, M, bn ...). The letter joins the number as written."""
    def letter(e):
        end = e[0] + len(e[1])
        m = re.match(r"([mbt])(?![A-Za-z0-9])", text[end:end + 2]) if re.search(r"\d$", e[1]) else None
        return m.group(1) if m else None

    def strong(e):
        digit = re.search(r"\d", e[1])
        return e[4] in CODES or (digit is not None and _scale_at(text, e[0] + digit.start()) > 0)

    def joined(a, b):
        gap = text[a[0] + len(a[1]) + (1 if letter(a) else 0):b[0]]
        between = _between_before(text, a[0])
        return (BETWEEN_SEP if between else PAIR_SEP).fullmatch(gap) is not None

    ordered = sorted(have, key=lambda e: e[0])
    out = []
    for k, e in enumerate(ordered):
        ch = letter(e)
        near = [(ordered[k - 1], e) if k else None, (e, ordered[k + 1]) if k + 1 < len(ordered) else None]
        if ch and (e[4] in CODES or any(p and strong(p[0] if p[1] is e else p[1]) and joined(*p) for p in near)):
            f = Decimal(10) ** LETTER_SCALES[ch]
            e = (e[0], e[1] + ch, e[2] * f, e[3] * f, e[4])
        out.append(e)
    return out


def _pairs(text, have):
    """F10: [(low, high, is_range)] for each two numbers already read (have: digits or words, each with its own unit, scale
    and currency) written next to each other as a-b or a - b (hyphen or en dash), a to b, or between a and b (and, -, to).
    Never inside an ISO date or a longer hyphenated run. F12: "from a to b" after a change verb is a change, not a range
    (is_range False); its units carry all the same."""
    out = []
    ordered = sorted(have, key=lambda e: e[0])
    for lo, hi in zip(ordered, ordered[1:]):
        lo_end, hi_end = lo[0] + len(lo[1]), hi[0] + len(hi[1])
        between = _between_before(text, lo[0])
        gap = text[lo_end:hi[0]]
        # F13: letters the reader left after the low end ("m" of "EUR 5m") are skipped when the high end carries the same
        left = re.match(r"[A-Za-z]{1,2}(?![A-Za-z])", gap)
        if left and text[hi_end:hi_end + len(left.group(0))] == left.group(0) \
                and not text[hi_end + len(left.group(0)):hi_end + len(left.group(0)) + 1].isalnum():
            gap = gap[len(left.group(0)):]
        if not (BETWEEN_SEP if between else PAIR_SEP).fullmatch(gap):
            continue
        if lo[0] and (text[lo[0] - 1].isalnum() or text[lo[0] - 1] in ".-\u2013"):
            continue
        if re.match(r"[-\u2013.]?\d", text[hi_end:hi_end + 2]):
            continue
        # no pair: a year (after in, since, by ... F14) before anything but a year ("in 2025 to $4,000 million")
        if _year(lo, text) and not _year(hi):
            continue
        # F12: "from a to b" is a change only after a change verb ("rose from", "went up from"); else it is a range
        change = not between and "to" in gap.lower() and _change_verb_before(text, lo[0])
        out.append((lo, hi, not change))
    return out


def _pair_carry(text, lo, hi):
    """(the low end's carried reading, whether its value changed) or None. F5: the high end's unit carries to a low end
    written without one; F9: so does its scale, unless the low end then reaches the high end ("twenty to two hundred"
    keeps 20, "1 to 1 million" keeps 1)."""
    scale = _entry_scale(text, hi) if not _entry_scale(text, lo) else 0
    if scale and not lo[2] * Decimal(10) ** scale < hi[2]:
        scale = 0
    unit = hi[4] if lo[4] == "" and hi[4] != "" else lo[4]
    if unit == lo[4] and not scale:
        return None
    f = Decimal(10) ** scale
    return (lo[0], lo[1], lo[2] * f, lo[3] * f, unit), bool(scale)


def _carry_range_units(text, have, replace=False):
    """F5: in a pair (_pairs), the second number's unit carries to a first one written without one ("5-10%" holds 5%). F9:
    so does its scale ("5-10 million" holds 5 million, "$5-10 billion" $5 billion). A carried unit alone is added and the
    first number keeps its own reading too; a carried scale changes the first number's value, so it replaces that reading,
    and so does any carry when replace is set (the claim's own ranges: F8)."""
    out, at = list(have), {}
    for k, e in enumerate(have):
        at.setdefault(e, k)
    for lo, hi, _ in _pairs(text, have):
        carry = _pair_carry(text, lo, hi)
        if carry is None:
            continue
        carried, scaled = carry
        if replace or scaled:
            out[at[lo]] = carried
        else:
            out.append(carried)
    return out


def _numbers(text, skip=()):
    """[(start, as written, value, half unit, unit)] for each number of text outside the skip spans."""
    out, skipped = [], _covered(skip)
    for m in NUMBER.finditer(text):
        if skipped(m.start()):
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
    """[(start, low, high)] of the ranges in text (F3), as Decimals, each end at its own scale and the low end at the high
    end's when it has none (F8, F10). F3b: a range is written low to high. F12: "from a to b" is a change only after a
    change verb ("rose from 100 to 300"), and a range after any other word ("has from 5 to 10", "range from 10 to 12")."""
    out = []
    for lo, hi, is_range in _pairs(text, _all_numbers(text)):
        carry = _pair_carry(text, lo, hi)
        low = carry[0][2] if carry else lo[2]
        if is_range and low < hi[2]:
            out.append((lo[0], low, hi[2]))
    return out


def _vague_range_drops(ctx, claim_text, spans=()):
    """F19: [(start, "range")] for each vague range of the context ("some to many", "a few to several thousand") the claim
    does not hold whole (the same _vague_key), as a range of numbers the claim does not keep is dropped (F3)."""
    claim_keys = {_vague_key(w) for _, w in _vague(claim_text, spans)}
    return [(pos, "range") for pos, w in _vague(ctx) if "to" in _vague_key(w) and _vague_key(w) not in claim_keys]


def _scale_drops(ctx, qa, qb, claim_text, claim_numbers):
    """F11 floor: [(start, "scale")] for each quantity phrase of the context (_vague) that carries a scale (thousand, million,
    billion, trillion) and sits inside the quote (ctx[qa:qb]) or right before it (only spaces and "of" between), when the
    claim has neither that scale word nor a number at that scale. It does not depend on the vague list: in "Oodles of
    thousands of users" the scale is still read."""
    claim_scales = {_entry_scale(claim_text, e) for e in claim_numbers}
    out = []
    for pos, written in _vague(ctx):
        end = pos + len(written)
        touches = (pos < qb and end > qa) or (end <= qa and re.fullmatch(r"\s+(?:of\s+)?", ctx[end:qa]) is not None)
        scales = [w for w in _vague_key(written) if w in SCALE_WORDS]
        if touches and any(not (_has(claim_text, w) or _has(claim_text, w + "s") or MULTIPLIERS[w] in claim_scales)
                           for w in scales):
            out.append((pos, "scale"))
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
                  and t.lower() not in NUMBER_WORDS and t.lower() not in VAGUE_WORDS  # F6: "Ten users" is a number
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


def _nearest(values, value, half):
    """Of sorted different values, those that decide whether one is value or rounds to it: value itself, and the first two and
    the last within half (three within half hold one strictly inside)."""
    a, b = bisect.bisect_left(values, value - half), bisect.bisect_right(values, value + half)
    k = bisect.bisect_left(values, value)
    return values[a:b][:2] + values[a:b][-1:] + values[k:k + 1]


class _Marks:
    """The places of a pattern in text, walked once from left to right: around(pos), for a pos that never goes back, is
    (the last place before pos or None, the first place at or after pos or None). Nothing else is kept."""

    def __init__(self, pattern, text):
        self.places, self.last = pattern.finditer(text), None
        self.next = self._step()

    def _step(self):
        m = next(self.places, None)
        return None if m is None else m.start()

    def around(self, pos):
        while self.next is not None and self.next < pos:
            self.last, self.next = self.next, self._step()
        return self.last, self.next


def _contexts(text):
    """A function (i, j) -> (start, end) of the sentence or sentences that hold text[i:j], for places in rising order."""
    line_before, line_after = _Marks(LINE_END, text), _Marks(LINE_END, text)
    stop_before, stop_after = _Marks(SENTENCE_END, text), _Marks(SENTENCE_END, text)

    def context(i, j):
        line, stop = line_before.around(i)[0], stop_before.around(i)[0]
        start = max(0 if line is None else line + 1, 0 if stop is None else stop + 1, i if i and text[i - 1] in ".!?" else 0)
        while start < i and text[start].isspace():
            start += 1
        line, stop = line_after.around(j)[1], stop_after.around(max(i, j - 1))[1]
        end = min(len(text) if line is None else line, len(text) if stop is None else stop + 1)
        return start, max(end, j)
    return context


def _context(text, i, j):
    """_contexts for one place (judge_supports reads the sentences around its quotes with it)."""
    return _contexts(text)(i, j)


def _compare(flat, quote, claim_text, i, cs, ce):
    """(finding, detail) for the occurrence of the quote at offset i of the flat text, read in the context cs to ce."""
    j = i + len(quote)
    ctx = flat[cs:ce]

    names = _names(claim_text)
    spans = [(a, b) for a, b, _ in names]
    have = _carry_range_units(ctx, _all_numbers(ctx))  # F6 words, F5 carried units
    claim_numbers = _carry_range_units(claim_text, _all_numbers(claim_text, spans), replace=True)  # F8
    missing, rounded = [], []
    by_unit = {}
    for _, _, v, _, u in have:
        by_unit.setdefault(u, set()).add(v)
    by_unit = {u: sorted(vs) for u, vs in by_unit.items()}
    for pos, written, value, half, unit in claim_numbers:
        same = [vs for u, vs in by_unit.items() if units_agree(unit, u)]
        near = [v for vs in same for v in _nearest(vs, value, half)]
        if value in near:
            continue
        if any(rounds_to(v, value, half * 2) for v in near):
            rounded.append(written)
        else:
            missing.append((pos, written))
    missing += [(m.start(), m.group(1)) for m in MONTH.finditer(claim_text) if not _has(ctx, m.group(1))]
    ctx_vague = {_vague_key(written) for _, written in _vague(ctx)}  # F6 floor, F7 the whole phrase
    missing += [(pos, written) for pos, written in _vague(claim_text, spans) if _vague_key(written) not in ctx_vague]
    names_missing = [(a, b) for a, b, t in names if not _has(ctx, t)]

    window = " ".join(ctx[:i - cs].split()[-3:] + [quote])
    neg_claim, neg_source = _negated(claim_text), _negated(window)

    claim_bounds = {BOUND_CLASS[p] for _, p, k in _conditions(claim_text) if k == "bound"}
    claim_hedged = any(k == "hedge" for _, _, k in _conditions(claim_text))
    drops, seen = [], set()
    for pos, phrase, kind in _conditions(ctx):
        if (phrase, kind) in seen:  # the first place of each is the one kept
            continue
        seen.add((phrase, kind))
        kept = (BOUND_CLASS[phrase] in claim_bounds if kind == "bound" else claim_hedged if kind == "hedge"
                else _has(claim_text, phrase))
        if not kept:
            drops.append((pos, phrase))
    values = {v for _, _, v, _, _ in claim_numbers}
    drops += [(pos, "range") for pos, lo, hi in _ranges(ctx) if not (lo in values and hi in values)]  # F3
    drops += _scale_drops(ctx, i - cs, j - cs, claim_text, claim_numbers)  # F11 floor
    drops += _vague_range_drops(ctx, claim_text, spans)  # F19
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
    i, places = flat.find(quote), 0
    if i < 0:
        return Result("quote-absent", detail, vars_)
    found, work, context = [], 0, _contexts(text)  # F4: every occurrence, the most favourable finding kept (ties: the earliest)
    with localcontext() as ctx:
        ctx.prec = 5000  # exact: a claim holds at most 4000 characters (at the default 28 digits two long numbers were one)
        while i >= 0:
            places += 1
            cs, ce = context(i, i + len(quote))
            work += (ce - cs + CONTEXT_COST) * (len(claim_text) + CLAIM_COST)
            if ce - cs > MAX_CONTEXT or work > MAX_WORK:
                return Result(None, detail, vars_, reason="too-large")
            found.append(_compare(flat, quote, claim_text, i, cs, ce))
            i = flat.find(quote, i + 1)
            if found[-1][0] == FAVOUR[0]:  # nothing later can be more favourable: the other places are only counted
                break
    while i >= 0:
        places += 1
        i = flat.find(quote, i + 1)
    finding, best = min(found, key=lambda fd: FAVOUR.index(fd[0]))
    detail.update(best, occurrences=places)
    return Result(finding, detail, vars_)
