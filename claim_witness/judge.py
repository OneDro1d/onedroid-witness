"""The judge's model backend (SPEC §5.9, DECISIONS BD2, BD3), slice B6: any OpenAI-compatible endpoint (POST
<base>/chat/completions), configured by env only, and the price of each answer.

    WITNESS_JUDGE_BASE_URL      e.g. https://openrouter.ai/api/v1 (hosted dev), the host's vLLM in standalone
    WITNESS_JUDGE_API_KEY_FILE  a file holding the API key (mounted from a Secret; never an env value, never logged)
    WITNESS_JUDGE_MODELS_FILE   the ranked model list, JSON: [{"id", "vendor", "kind"?, "price_factor", "timeout",
                                "rank_note"?}] (at most 5, rank 1 first) or {"models": [...]}
    WITNESS_JUDGE_MAX_TOKENS    max_tokens per call (default 1024)
    WITNESS_JUDGE_DECISIONS_URL optional; default <base without /v1>/alpha/decisions (OpenRouter's Decisions API)
    WITNESS_JUDGE_CATALOGUE_URL optional; default <base>/models (OpenRouter's public model list, for unlisted ids)
    WITNESS_PRICE_LIST_FILE     optional JSON overriding the BD3 price list (integers)
    WITNESS_JUDGE_CHECK_MODEL   optional (judge.supports 1.3.0, D122): the exception check's model, a plain OpenRouter id
                                (no default; unset = no check, every supports record says exception_check not-configured)
    WITNESS_JUDGE_AGREE_MODEL   optional (judge.supports 1.16.0, D135): the model that must agree before an exception
                                narrows, a plain OpenRouter id other than the check model's. Without an agree model,
                                exceptions never narrow: a kept passage fails open (exception_check.agreement
                                agree-not-configured) and a check model set without it logs a start-up WARNING
    WITNESS_JUDGE_CONTRADICTED_CHECK  optional (judge.supports 1.17.0): on (1, true, yes) turns on 1.15.0's contradicted
                                check (an unquoted judged-contradicted read again by the check model); unset, empty, off
                                (0, false, no) = off, the default: the panel's finding stands. Anything else stops the process.
                                1.18.0 (on only): one retry when the check's quotes do not verify; a disagreeing check
                                withholds the finding only with a verified quote off the lines the injection rules flag
    WITNESS_JUDGE_CASCADE_FILE  optional (judge.supports 1.4.0, D122 PR 2): the cascade's models, JSON {"stage1": [3 decision
                                ids], "stage2": chat id, "stage3": chat id}, plain OpenRouter ids. Unset or absent (an
                                optional mount) = options.cascade answers 503 cascade-not-configured (also without
                                WITNESS_JUDGE_CHECK_MODEL); present but invalid stops the process.
    WITNESS_JUDGE_DEADLINE_S    optional (judge.supports 1.6.0): the seconds one judge.supports call may take from its first
                                model call to its last answer, a number above 0 and at most 3600 (default 120); anything
                                else stops the process. Each call gets min(its timeout, the time left); no call or batch
                                starts with less than DEADLINE_MIN_START_S (10) left.

A request carries the model id, the two messages (the fixed prompt, the datamarked input), temperature 0 and max_tokens:
no tools, no functions, no user field, nothing about the account, the agent, the options or the label. A timeout, an HTTP
error, a dead endpoint or an answer of the wrong shape is a note on that run, never an exception and never a 5xx.
A model id that is a router, an alias or a variant is refused when the list is loaded: a router is never a model identity;
the record names the configured id, the provider that served and the dated model id the provider answered with.

M-20261127-WITNESS-MODELS (WM-1..WM-4):
    the model list is the RANKING, at most 5 entries {id, vendor, kind?, price_factor, timeout, rank_note?}; kind "chat"
    (default, so the old list shape still reads) or "decision". A decision model is asked through OpenRouter's Decisions API
    (WITNESS_JUDGE_DECISIONS_URL, default <base without /v1>/alpha/decisions: https://openrouter.ai/api/alpha/decisions), body
    {model, state, questions} and nothing else. options.models is {count: 1..5, require?} (the top `count` in rank order) or
    {ids: [1..5], require?, max_credits_per_run?}: listed ids, or any plain OpenRouter model id ("unlisted"), whose price
    and kind come from OpenRouter's public model catalogue (WITNESS_JUDGE_CATALOGUE_URL, default <base>/models, read without
    a key and cached 1 h). An unlisted run costs max(10, ceil(usage.cost x 1.055 x 2 / US$0.001)) + 2 credits, never more
    than max_credits_per_run (default 50, 12..1000); a model whose estimate (prompt tokens + max_tokens at its prices, same
    factors) is above the cap is refused before any model is called.

Price rule of 28 Nov 2026 (BRIEF-PRICING-WITNESS R1-R6): a run billed on the witness's key costs
max(MIN_RUN, ceil(usage.cost x (1 + PROVIDER_FEE) x MARKUP / CREDIT_USD)), MIN_RUN = model_run x price_factor rounded up
(model_run for an unlisted model); an unlisted run adds RUN_FEE. Decimal arithmetic only.
"""
import base64
import decimal
import hashlib
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request

from .methods import judge_supports as js

MODEL_KEYS = {"id", "vendor", "price_factor", "timeout"}
OPTIONAL_MODEL_KEYS = {"kind", "rank_note", "reasoning", "images"}  # images: judge.supports 1.8.0 (options.screenshot)
REASONING_OFF = {"enabled": False}  # OpenRouter's request field for a model listed with "reasoning": false (BRIEF-W3)
# judge.supports 1.9.0 (WM-4): prompt tokens an over-cap estimate counts per image sent to a model marked images (a fixed
# figure: what an image costs depends on the model and its provider; the run's usage.cost is what is charged)
IMAGE_TOKENS_ESTIMATE = 1500
KINDS = ("chat", "decision")
MAX_MODELS = 5
MAX_RANK_NOTE = 200
MAX_RESPONSE = 2 << 20
MAX_CATALOGUE = 32 << 20
PRICE_DEFAULTS = {"currency": "credits", "check": 1, "observation": 5, "model_run": 10, "kept_evidence_mb_month": 1}
VARIANTS = ("free", "beta", "nitro", "online", "extended", "floor", "exacto", "thinking")
# unlisted models (WM-3, WM-4)
UNLISTED_ID = re.compile(r"^[a-z0-9-]+/[a-z0-9._:-]+$")
UNLISTED_TIMEOUT = 60
RUN_FEE = 2
CREDIT_USD = decimal.Decimal("0.001")
MARKUP = 2  # 28 Nov 2026: twice what the call cost us
PROVIDER_FEE = decimal.Decimal("0.055")  # OpenRouter's purchase fee on the credits that paid for the call
# an unlisted run costs at least model_run (10) + the run fee (2), so a cap under 12 could never be met
CAP_DEFAULT, CAP_MIN, CAP_MAX = 50, 12, 1000
CATALOGUE_TTL = 3600
SHAPES = ("options.models is one of {count: 1..5, require?: 1..count} (the top models of GET /v1/models, in rank order) or "
          "{ids: [1 to 5 distinct model ids], require?: 1..len(ids), max_credits_per_run?: 12..1000 (default 50)} (those models, "
          "in the order given: a listed id, or any plain OpenRouter model id)")


class SelectionError(ValueError):
    """A model selection the witness refuses before anything runs: (status, error code, detail)."""

    def __init__(self, status, error, detail):
        super().__init__(detail)
        self.status, self.error, self.detail = status, error, detail


class RouterRefused(ValueError):
    pass


def refuse_routers(model_id):
    low = model_id.lower()
    variant = low.rsplit(":", 1)[1] if ":" in low else ""
    if low.startswith("~") or "router" in low or "/auto" in low or low == "auto" or low.endswith("-latest") or variant in VARIANTS:
        raise RouterRefused(f"{model_id} is a router, an alias, a variant or a free tier, not a model identity")
    return model_id


class ModelSpec:
    """One model: a listed one (from the ranked list; `rank` 1..5) or an unlisted one (any plain OpenRouter model id, made per
    request, with its catalogue `pricing`). `charged` and `cost_usd` are set on an unlisted spec by the run that used it."""
    __slots__ = ("id", "vendor", "price_factor", "timeout", "kind", "rank", "rank_note", "listed", "pricing", "charged",
                 "cost_usd", "estimate", "reasoning", "cap", "answered", "named", "images")

    def __init__(self, id, vendor, price_factor, timeout, kind="chat", rank=None, rank_note=None, listed=True, pricing=None,
                 reasoning=None, images=False):
        self.id, self.vendor, self.price_factor, self.timeout = id, vendor, price_factor, timeout
        self.kind, self.rank, self.rank_note, self.listed, self.pricing = kind, rank, rank_note, listed, pricing
        self.charged, self.cost_usd, self.estimate = None, None, None
        # judge.supports 1.3.0 (D122): an unlisted run's max_credits_per_run (its share of the claim's price is never above
        # it; None = no cap) and whether the call answered (an unlisted answer without usage.cost is priced at its estimate)
        self.cap, self.answered = None, False
        # an unlisted id the caller named in options.models.ids (resolve); the exception check and a cascade's stages are the
        # witness's choice. On an own key only a named unlisted model pays the run fee (claim_lines)
        self.named = False
        # BRIEF-W3: False = every chat call adds {"reasoning": {"enabled": false}}; None (the default, and every unlisted
        # spec) = the request as before, byte for byte
        self.reasoning = reasoning
        # judge.supports 1.8.0: the models file marks a chat model that reads images ("images": true); with
        # options.screenshot it is sent the observation's screenshot after the text. False for every unlisted spec.
        self.images = images

    def __repr__(self):
        return f"ModelSpec({self.id!r}, {self.vendor!r}, {self.price_factor!r}, {self.timeout!r}, kind={self.kind!r}, " \
               f"listed={self.listed!r})"

    def for_run(self):
        """A copy for one request, so the run can note its usage.cost without touching the shared listed spec."""
        m = ModelSpec(self.id, self.vendor, self.price_factor, self.timeout, kind=self.kind, rank=self.rank,
                      rank_note=self.rank_note, listed=self.listed,
                      pricing=dict(self.pricing) if isinstance(self.pricing, dict) else self.pricing, reasoning=self.reasoning,
                      images=self.images)
        m.charged, m.cost_usd, m.estimate = self.charged, self.cost_usd, self.estimate
        m.cap, m.answered, m.named = self.cap, self.answered, self.named
        return m


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def load_models(path):
    """The ranked model list from a JSON file (WM-1): a list (or {"models": list}) of at most 5 entries, rank 1 first, each
    {id, vendor, price_factor, timeout} plus optional kind ("chat" | "decision", default chat: the list shape before
    WM-1 still reads), rank_note (a short public sentence) and reasoning (BRIEF-W3: only `false`, chat entries only; absent
    = the request as before). ValueError when it is not a valid list."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if isinstance(doc, dict) and set(doc) == {"models"}:
        doc = doc["models"]
    if not isinstance(doc, list) or not doc:
        raise ValueError("the model list is a non-empty JSON list of {id, vendor, kind?, price_factor, timeout, rank_note?}")
    if len(doc) > MAX_MODELS:
        raise ValueError(f"the model list is the ranking: at most {MAX_MODELS} models")
    out, seen = [], set()
    for e in doc:
        if not isinstance(e, dict) or not MODEL_KEYS <= set(e) <= MODEL_KEYS | OPTIONAL_MODEL_KEYS:
            raise ValueError("each model is {id, vendor, price_factor, timeout} plus optional kind, rank_note and reasoning")
        if not isinstance(e["id"], str) or not 0 < len(e["id"]) <= 200 or e["id"] in seen:
            raise ValueError("model id: a unique non-empty string")
        refuse_routers(e["id"])
        if not isinstance(e["vendor"], str) or not e["vendor"].strip():
            raise ValueError(f"{e['id']}: vendor is a non-empty string")
        if not _number(e["price_factor"]) or e["price_factor"] <= 0:
            raise ValueError(f"{e['id']}: price_factor is a positive number")
        if not _number(e["timeout"]) or not 0 < e["timeout"] <= 600:
            raise ValueError(f"{e['id']}: timeout is seconds, above 0 and at most 600")
        kind = e.get("kind", "chat")
        if kind not in KINDS:
            raise ValueError(f"{e['id']}: kind is \"chat\" or \"decision\"")
        note = e.get("rank_note")
        if "rank_note" in e and (not isinstance(note, str) or not note.strip() or len(note) > MAX_RANK_NOTE):
            raise ValueError(f"{e['id']}: rank_note is a short sentence (1 to {MAX_RANK_NOTE} characters)")
        if "reasoning" in e:
            if e["reasoning"] is not False:
                raise ValueError(f"{e['id']}: reasoning is false or absent (false turns the model's reasoning off)")
            if kind == "decision":
                raise ValueError(f"{e['id']}: reasoning is a chat setting; a decision model refuses it (the Decisions API "
                                 "body is {model, state, questions})")
        if "images" in e:  # judge.supports 1.8.0
            if e["images"] is not True:
                raise ValueError(f"{e['id']}: images is true or absent (true: the model reads images; options.screenshot "
                                 "sends it the screenshot)")
            if kind == "decision":
                raise ValueError(f"{e['id']}: images is a chat setting; the Decisions API takes no image")
        seen.add(e["id"])
        out.append(ModelSpec(e["id"], e["vendor"], e["price_factor"], e["timeout"], kind=kind, rank=len(out) + 1,
                             rank_note=note, reasoning=e.get("reasoning"), images=e.get("images") is True))
    return out


def select_models(models, count):
    """The top `count` models in rank order (WM-3: called in that order; BD2's vendor-first reordering is dropped)."""
    if count > len(models):
        raise ValueError(f"{count} models asked, {len(models)} configured")
    return list(models[:count])


def models_option(o):
    """WM-3: options.models is exactly one of
        {count: 1..5, require?: 1..count}            -> {"shape": "count", "count", "require"}   (None: {count: 1})
        {ids: [1..5 distinct strings], require?: 1..len, max_credits_per_run?: 12..1000 (default 50)}
                                                     -> {"shape": "ids", "ids", "require", "max_credits_per_run"}
    strict integers, require defaulting to all; ValueError (naming both shapes) otherwise. Whether an id is listed or a plain
    OpenRouter id is decided by Judge.resolve, not here."""
    if o is None:
        return {"shape": "count", "count": 1, "require": 1}
    if not isinstance(o, dict):
        raise ValueError(SHAPES)
    if "count" in o and "ids" not in o and set(o) <= {"count", "require"}:
        c, r = o["count"], o.get("require", o["count"])
        if not (_int(c) and _int(r)) or not (1 <= c <= MAX_MODELS and 1 <= r <= c):
            raise ValueError(SHAPES)
        return {"shape": "count", "count": c, "require": r}
    if "ids" in o and "count" not in o and set(o) <= {"ids", "require", "max_credits_per_run"}:
        ids = o["ids"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_MODELS or \
                not all(isinstance(i, str) and 0 < len(i) <= 200 for i in ids) or len(set(ids)) != len(ids):
            raise ValueError(SHAPES)
        r = o.get("require", len(ids))
        cap = o.get("max_credits_per_run", CAP_DEFAULT)
        if not (_int(r) and _int(cap)) or not (1 <= r <= len(ids) and CAP_MIN <= cap <= CAP_MAX):
            raise ValueError(SHAPES)
        return {"shape": "ids", "ids": list(ids), "require": r, "max_credits_per_run": cap}
    raise ValueError(SHAPES)


def check_unlisted_id(model_id):
    """An unlisted id must be a plain OpenRouter model id: ^[a-z0-9-]+/[a-z0-9._:-]+$, never a router, an alias ("~..."), a
    variant or a free tier (refuse_routers), never openrouter/auto. ValueError naming the id otherwise."""
    if not isinstance(model_id, str) or not UNLISTED_ID.match(model_id):
        raise ValueError(f"{model_id!r} is not a plain OpenRouter model id (vendor/model, lower case: ^[a-z0-9-]+/[a-z0-9._:-]+$)")
    if model_id.startswith("openrouter/"):
        raise ValueError(f"{model_id} is a router, not a model identity")
    try:
        refuse_routers(model_id)
    except RouterRefused as e:
        raise ValueError(str(e)) from None
    return model_id


# ----------------------------------------------------------------------------------------------------------------- price

def price_list(overrides=None):
    pl = dict(PRICE_DEFAULTS)
    for k, v in (overrides or {}).items():
        if k in PRICE_DEFAULTS and k != "currency":
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError(f"price {k}: a non-negative integer")
            pl[k] = v
    return pl


def credits_per_run(spec, pl):
    """BD3: model_run x price_factor, rounded up to whole credits (decimal arithmetic, so 10 x 0.1 is 1). Since 28 Nov 2026
    this is a listed model's minimum per run (MIN_RUN); GET /v1/models publishes it as credits_per_run."""
    return int((decimal.Decimal(pl["model_run"]) * decimal.Decimal(str(spec.price_factor))).to_integral_value(decimal.ROUND_CEILING))


def min_run(spec, pl):
    """R1: MIN_RUN of a run, model_run x price_factor rounded up for a listed model, model_run for an unlisted one (it has no
    price_factor)."""
    if getattr(spec, "listed", True) and getattr(spec, "price_factor", None) is not None:
        return credits_per_run(spec, pl)
    return int(pl["model_run"])


def _ceil_credits(usd):
    return int((decimal.Decimal(usd) / CREDIT_USD).to_integral_value(decimal.ROUND_CEILING))


def _usd(v):
    """A US$ amount as a Decimal: a float goes through its shortest repr (0.1 -> "0.1"), never its binary value."""
    return v if isinstance(v, decimal.Decimal) else decimal.Decimal(str(v))


def _marked_up(usd):
    """R1: credits for a US$ amount, ceil(usd x (1 + PROVIDER_FEE) x MARKUP / CREDIT_USD), Decimal only."""
    return _ceil_credits(_usd(usd) * (1 + PROVIDER_FEE) * MARKUP)


def run_credits(cost_usd, floor):
    """R1: one run billed on the witness's key, max(MIN_RUN, ceil(usage.cost x 1.055 x 2 / US$0.001)) credits."""
    return max(int(floor), _marked_up(cost_usd))


def unlisted_credits(cost_usd, cap, min_run=PRICE_DEFAULTS["model_run"]):
    """WM-4 with R1-R3: one unlisted run's charge, R1 + the run fee (2), never more than `cap`."""
    return min(run_credits(cost_usd, min_run) + RUN_FEE, cap)


def _price_number(v):
    """A catalogue price (US$ per token or per request, OpenRouter writes strings) as a Decimal >= 0, or None."""
    if v is None or isinstance(v, bool):
        return None
    try:
        d = decimal.Decimal(str(v))
    except (decimal.InvalidOperation, ValueError):
        return None
    return d if d.is_finite() and d >= 0 else None


def usable_pricing(pricing):
    """True when the catalogue entry's pricing has a prompt and a completion price >= 0 (and a request price, when given)."""
    if not isinstance(pricing, dict):
        return False
    if _price_number(pricing.get("prompt")) is None or _price_number(pricing.get("completion")) is None:
        return False
    return pricing.get("request") in (None, "", "0") or _price_number(pricing.get("request")) is not None


def estimate_credits(pricing, prompt_tokens, max_tokens, min_run=PRICE_DEFAULTS["model_run"], run_fee=RUN_FEE):
    """WM-4 with R5: the most one run can cost, in credits: US$ = prompt tokens x the prompt price + max_tokens x the
    completion price (+ the per-request price, when OpenRouter lists one); credits = max(MIN_RUN, ceil(US$ x 1.055 x 2 /
    0.001)) + the run fee (2 for an unlisted model; a listed model's estimate passes run_fee=0). Without usable pricing the
    estimate is MIN_RUN + the run fee."""
    if not usable_pricing(pricing):
        return int(min_run) + run_fee
    usd = _price_number(pricing["prompt"]) * prompt_tokens + _price_number(pricing["completion"]) * max_tokens
    usd += _price_number(pricing.get("request") or "0") or 0
    return run_credits(usd, min_run) + run_fee


def price_of(model_runs, pl, base="check"):
    """The answer's price: the base for the request type plus each model run made. A listed run is R1,
    max(model_run x price_factor, ceil(usage.cost x 1.055 x 2 / 0.001)), with its usage.cost as cost_usd when the answer
    carried one, else (no usage.cost: the Decisions API without it, a timeout, a failure) model_run x price_factor (R4); an
    unlisted one is what its run charged (R1 + 2, capped), marked unlisted with its usage.cost."""
    lines = [{"item": base, "credits": pl[base]}]
    for m in model_runs:
        if getattr(m, "listed", True):
            cost = getattr(m, "cost_usd", None)
            if cost is None:
                lines.append({"item": "model-run", "model": m.id, "credits": credits_per_run(m, pl)})
            else:
                lines.append({"item": "model-run", "model": m.id, "credits": run_credits(cost, credits_per_run(m, pl)),
                              "cost_usd": cost})
        else:
            lines.append({"item": "model-run", "model": m.id, "credits": m.charged if m.charged is not None else RUN_FEE,
                          "unlisted": True, "cost_usd": m.cost_usd})
    return {"credits": sum(x["credits"] for x in lines), "lines": lines}


def _claim_share(m):
    """One call's share of a judge.supports claim's judgment line, in (exact, unrounded) credits: usage.cost x 1.055 x 2 /
    US$0.001; a call without usage.cost adds 0 (the floor covers it), except an unlisted run that answered without one, which
    adds its estimate less the run fee (R4, R5). An unlisted run of options.models keeps its own per-run cap (WM-4, R3, design
    note 2.5): its share is never above `cap` (max_credits_per_run, set by the run; None for the exception check, which the
    witness chooses)."""
    cost = getattr(m, "cost_usd", None)
    if cost is not None:
        share = _usd(cost) * (1 + PROVIDER_FEE) * MARKUP / CREDIT_USD
    elif not getattr(m, "listed", True) and getattr(m, "answered", False) and getattr(m, "estimate", None) is not None:
        share = decimal.Decimal(m.estimate - RUN_FEE)
    else:
        share = decimal.Decimal(0)
    cap = getattr(m, "cap", None)
    return share if cap is None else min(share, decimal.Decimal(cap))


def claim_lines(model_runs, pl, own_key=False):
    """D116/D122 (Q1, Q2): the price lines of one judge.supports claim. When at least one model call was made: a `judgment`
    line, max(model_run, ceil(the sum of every call's share (_claim_share: usage.cost x 1.055 x 2 / US$0.001, the exception
    check's too; an unlisted run's share capped at its max_credits_per_run))) credits, with cost_usd = the sum of the calls'
    usage.cost (left out when no call reported one, R4), and the run fee (2). No call made (a stop before any model): the run
    fee only. Calls made but none answered (D122 PR 1b: every run ended model-unavailable or timeout, ModelSpec.answered
    False, and none reported usage.cost; R4's failed unlisted run likewise): the judgment line is 0 credits, so the claim
    costs the run fee only. Own key (C1): the judgment line is 0 credits, paid_by own-key, no cost_usd, and the run fee
    is charged only when the caller named an unlisted model (ModelSpec.named) - listed models only, or only the witness's
    own choices (the exception check, a cascade), cost 0 credits, as the BFF bills them (trilix ruling 3 Dec, onedroid-bus
    modelkeys.go:476-502). Decimal arithmetic."""
    runs = list(model_runs)
    lines = []
    if own_key:
        if runs:
            lines.append({"item": "judgment", "credits": 0, "paid_by": "own-key"})
        if any(getattr(m, "named", False) and not getattr(m, "listed", True) for m in runs):
            lines.append({"item": "run-fee", "credits": RUN_FEE})
        return lines
    if runs:
        costs = [_usd(m.cost_usd) for m in runs if getattr(m, "cost_usd", None) is not None]
        # D122 PR 1b: a run that never answered (model-unavailable or timeout, no usage.cost) adds no judgment, listed or not
        billable = costs or any(getattr(m, "answered", False) for m in runs)
        shares = sum((_claim_share(m) for m in runs), decimal.Decimal(0))
        credits = max(int(pl["model_run"]), int(shares.to_integral_value(decimal.ROUND_CEILING))) if billable else 0
        line = {"item": "judgment", "credits": credits}
        if costs:
            line["cost_usd"] = float(sum(costs, decimal.Decimal(0)))
        lines.append(line)
    lines.append({"item": "run-fee", "credits": RUN_FEE})
    return lines


def public_models(models, pl):
    """GET /v1/models (WM-1): the ranked list, rank 1 first. An entry listed with "reasoning": false says so (BRIEF-W3);
    the others carry no reasoning key, as before."""
    out = []
    for i, m in enumerate(models):
        e = {"rank": m.rank if m.rank is not None else i + 1, "id": m.id, "vendor": m.vendor, "kind": m.kind,
             "price_factor": m.price_factor, "credits_per_run": credits_per_run(m, pl), "timeout_s": m.timeout,
             "rank_note": m.rank_note}
        if getattr(m, "reasoning", None) is False:
            e["reasoning"] = False
        out.append(e)
    return out


LISTED_RULE = ("A check that calls a model is priced per claim (D122): twice what its model calls cost us, with OpenRouter's 5.5% "
               "fee, at least 10 credits, plus the run fee 2: max(10, ceil(sum of usage.cost x 1.055 x 2 / US$0.001)) + 2 "
               "credits. The sum covers every model call made for the claim (each run of options.models and the exception "
               "check, or every call options.cascade made) and usage.cost is the US$ OpenRouter reports for that call; an "
               "answer that carries no usage.cost is "
               "covered by the minimum 10, and a call that timed out or failed adds nothing. When a model of options.models "
               "{count} (the default) times out or fails, the next ranked model is asked instead, until count models have "
               "answered or the ranking runs out; the models named in options.models.ids are never replaced. A claim on which "
               "no model answered, or that stopped before any model was called, costs the run fee only (2). Examples: one call that cost US$0.00005 costs 10 + 2 = 12 credits (0.1055 "
               "is under the minimum 10); one call at US$0.006 costs ceil(12.66) = 13, so 13 + 2 = 15 credits; two calls at "
               "US$0.001 and US$0.006 (US$0.007) cost ceil(14.77) = 15, so 15 + 2 = 17 credits.")
LISTED_PRICING = ("per claim: max(10, ceil(sum of the claim's usage.cost x 1.055 x 2 / US$0.001)) + the run fee 2; "
                  "credits_per_run on GET /v1/models is kept for older callers and is not charged per run")
UNLISTED_RULE = ("Any other plain OpenRouter model id may be named in options.models.ids. Its calls count in the claim's price "
                 "like a listed model's, max(10, ceil(sum of usage.cost x 1.055 x 2 / US$0.001)) + the run fee 2 (usage.cost: "
                 "the US$ OpenRouter reports for that call; 1.055: OpenRouter's 5.5% fee), with one limit: an unlisted run's "
                 "share of that sum is never more than options.models.max_credits_per_run (default 50, 12 to 1000). Example: "
                 "a claim whose one unlisted call cost US$0.001 costs 10 + 2 = 12 credits. Before any model is called the "
                 "witness estimates the most a run can cost (prompt tokens + max_tokens at the model's OpenRouter prices, "
                 "cached 1 h, with the same 1.055 x 2, the minimum 10 and the run fee); a model whose estimate is above the cap "
                 "is refused (422 model-over-cap, no charge). An unlisted answer without usage.cost adds that estimate less the "
                 "run fee, never more than the cap. A model OpenRouter does not list is 422 unknown-model. A failed unlisted "
                 "run adds nothing; a claim whose only calls were failed unlisted runs costs the run fee only.")
OWN_KEY_RULE = ("With your own key (billing own-key) every model call goes on your OpenRouter key and the judgment costs 0 "
                "credits: a claim with listed models only costs 0 credits, and a claim pays the run fee (2 credits) when you name "
                "models that are not on the list in options.models.ids (one run fee per claim, however many you name).")
# The price list's seal sentence follows WITNESS_SEAL_CHARGE (decisions 257-259, README_CLAIM decision 262): GET /v1/price and
# GET /v1/models serve seal_rule(cfg.seal_charge). The off sentence names no chain the records are on (dev anchors on Base
# Sepolia, prod on Base mainnet); the on sentence says what service.py charges (every public-tier record of a batch with a
# landed Base mainnet anchor) and what it does not. There is no free allowance to name (decision 265).
SEAL_RULE_OFF = ("Sealing costs 0 credits: the seal charge is not switched on. Once it is, a public record sealed in a batch "
                 "anchored on Base mainnet will cost 3x its exact share of the anchor's gas fee, at least 1 credit, and this "
                 "line will say so.")
SEAL_RULE_ON = ("A public record sealed in a batch anchored on Base mainnet costs 3x its exact share of the anchor's gas fee, at "
                "least 1 credit. Records sealed only on Base Sepolia or on "
                "OneDroid's own chain, and own-tier records (your own model key), cost 0 for sealing.")


def seal_rule(charge_on):
    """The seal sentence GET /v1/price and GET /v1/models serve: SEAL_RULE_ON with WITNESS_SEAL_CHARGE=1, else SEAL_RULE_OFF."""
    return SEAL_RULE_ON if charge_on else SEAL_RULE_OFF


def listed_terms():
    """The listed-model rule as GET /v1/price (listed_models) and GET /v1/models (listed) state it."""
    return {"rule": LISTED_RULE, "pricing": LISTED_PRICING, "markup": MARKUP, "provider_fee": str(PROVIDER_FEE),
            "credit_usd": str(CREDIT_USD)}


def unlisted_terms():
    """The unlisted-model rule as GET /v1/price and GET /v1/models state it."""
    return {"rule": UNLISTED_RULE, "run_fee": RUN_FEE, "credit_usd": str(CREDIT_USD), "markup": MARKUP,
            "provider_fee": str(PROVIDER_FEE), "min_per_run": PRICE_DEFAULTS["model_run"],
            "max_credits_per_run": {"default": CAP_DEFAULT, "min": CAP_MIN, "max": CAP_MAX}, "own_key": OWN_KEY_RULE,
            "id_pattern": UNLISTED_ID.pattern,
            "refused": "routers, aliases (~...), variants and free tiers (:free, -latest, ...), openrouter/auto"}


# ----------------------------------------------------------------------------------------------------------------- backend

# Own model key (C1): the statuses with which a router refuses the user's key itself. When every run of an own-key check
# answers one of them there is no record (422 model-key-rejected).
KEY_REJECTED = {401: "the key is not valid", 402: "the key's OpenRouter account is out of credit",
                403: "the key is disabled or not allowed to use this model"}
SCRUBBED = "[model-key]"


def _scrub(value, key):
    """value with every occurrence of key replaced (strings, and strings inside lists and dicts, keys included)."""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, SCRUBBED)
    if isinstance(value, list):
        return [_scrub(v, key) for v in value]
    if isinstance(value, dict):
        return {_scrub(k, key): _scrub(v, key) for k, v in value.items()}
    return value


FALL_NOTES = ("model-unavailable", "timeout")  # D122 PR 1b: the run notes after which the next ranked model is asked


def _fell(res, api_key=None):
    """True when a run's result never answered (model-unavailable or timeout), so a count-shaped selection asks the next
    ranked model. On an own key a status that refuses the key itself (401/402/403) does not fall through: that key would be
    refused by the next model too, and model-key-rejected is decided over the runs made."""
    if res.get("note") not in FALL_NOTES:
        return False
    return not (api_key is not None and res.get("status") in KEY_REJECTED)


def key_rejected_detail(status):
    return f"OpenRouter answered {status}: {KEY_REJECTED[status]}"


class CatalogueUnavailable(Exception):
    pass


def _cost_of(ans):
    """usage.cost of an answer (the US$ OpenRouter charged for the call), or None when it is absent or not a number >= 0."""
    usage = ans.get("usage") if isinstance(ans, dict) else None
    c = usage.get("cost") if isinstance(usage, dict) else None
    return c if _number(c) and c >= 0 else None


def default_decisions_url(base_url):
    """https://openrouter.ai/api/v1 -> https://openrouter.ai/api/alpha/decisions (the Decisions API sits beside /v1)."""
    b = base_url.rstrip("/")
    return (b[:-3] if b.endswith("/v1") else b) + "/alpha/decisions"


class Backend:
    def __init__(self, base_url, api_key, max_tokens=1024, opener=None, decisions_url=None, catalogue_url=None):
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValueError("WITNESS_JUDGE_BASE_URL: an http(s) URL")
        for name, u in (("WITNESS_JUDGE_DECISIONS_URL", decisions_url), ("WITNESS_JUDGE_CATALOGUE_URL", catalogue_url)):
            if u is not None and (not isinstance(u, str) or not u.startswith(("http://", "https://"))):
                raise ValueError(f"{name}: an http(s) URL")
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.decisions_url = decisions_url or default_decisions_url(base_url)
        self.catalogue_url = catalogue_url or base_url.rstrip("/") + "/models"
        self._key = api_key
        self.max_tokens = int(max_tokens)
        self.opener = opener or urllib.request.build_opener()
        self._cat, self._cat_at, self._cat_lock = None, None, threading.Lock()
        self.clock = time.monotonic

    def __repr__(self):
        return f"Backend({self.url!r}, max_tokens={self.max_tokens})"

    def _post(self, url, body, timeout, api_key):
        """(answer object or None, out with note/status set on failure). The body of an error answer is never read."""
        req = urllib.request.Request(url, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Bearer {api_key if api_key is not None else self._key}")
        out = {"note": None, "status": None}
        try:
            with self.opener.open(req, timeout=timeout) as r:
                data = r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            out["status"] = e.code if isinstance(e.code, int) else None  # the status only: the body is never read
            e.close()
            out["note"] = "model-unavailable"
            return None, out
        except (TimeoutError, socket.timeout):
            out["note"] = "timeout"
            return None, out
        except urllib.error.URLError as e:
            out["note"] = "timeout" if isinstance(e.reason, (TimeoutError, socket.timeout)) else "model-unavailable"
            return None, out
        except Exception:  # noqa: BLE001 - a backend failure is a note, never an exception
            out["note"] = "model-unavailable"
            return None, out
        try:
            if len(data) > MAX_RESPONSE:
                raise ValueError("too large")
            ans = json.loads(data)
            if not isinstance(ans, dict):
                raise ValueError("not an object")
        except ValueError:
            out["note"] = "wrong-shape"
            return None, out
        if api_key is not None:  # own model key: nothing the provider sends back may carry the key on
            ans = _scrub(ans, api_key)
        return ans, out

    def chat_body(self, spec, system, user, max_tokens, images=None):
        """The chat request body. `images` (judge.supports 1.8.0, options.screenshot): image bytes, each an image_url part (a
        data URL) after the text part of the user message; without images the user content is the string, as before. 1.9.0:
        each data URL carries the image's own media type, detected from its bytes (js.image_media_type: image/jpeg for a
        video frame, image/png for a screenshot). 1.10.0: an image given as a (label, bytes) pair (what the witness sends:
        js.image_label) has its label as a text part immediately before its image_url part."""
        content = user
        if images:
            content = [{"type": "text", "text": user}]
            for img in images:
                if isinstance(img, tuple):  # 1.10.0: (label, bytes)
                    label, img = img
                    content.append({"type": "text", "text": label})
                content.append({"type": "image_url", "image_url": {"url": "data:" + js.image_media_type(img) + ";base64," +
                                                                          base64.b64encode(img).decode("ascii")}})
        body = {"model": spec.id, "messages": [{"role": "system", "content": system}, {"role": "user", "content": content}],
                "temperature": 0, "max_tokens": max_tokens}
        if getattr(spec, "reasoning", None) is False:  # BRIEF-W3: listed with "reasoning": false; added last, nothing else
            body["reasoning"] = dict(REASONING_OFF)
        return body

    def _call(self, spec, system, user, api_key=None, max_tokens=None, timeout=None, images=None):
        """One chat call. `api_key` (own model key, C1) replaces the configured key for this call only; it goes into the
        Authorization header and nowhere else, and every string taken from the provider's answer is scrubbed of it.
        `max_tokens` replaces the configured max_tokens for this call (the second question, judge.supports 1.2.0).
        `timeout` (judge.supports 1.6.0: min(spec.timeout, the time left before the call's deadline)) replaces spec.timeout.
        `images` (1.8.0): chat_body."""
        body = self.chat_body(spec, system, user, max_tokens or self.max_tokens, images)
        ans, st = self._post(self.url, body, spec.timeout if timeout is None else timeout, api_key)
        out = {"text": None, "served_model": None, "provider": None, "note": st["note"], "status": st["status"], "cost": None}
        if ans is None:
            return out
        try:
            content = ans["choices"][0]["message"].get("content")
        except (KeyError, IndexError, TypeError, AttributeError):
            out["note"] = "wrong-shape"
            return out
        if isinstance(ans.get("model"), str):
            out["served_model"] = ans["model"][:200]
        if isinstance(ans.get("provider"), str):
            out["provider"] = ans["provider"][:200]
        out["cost"] = _cost_of(ans)
        if content is None or (isinstance(content, str) and not content.strip()):
            out["note"] = "no-content"
        elif not isinstance(content, str):
            out["note"] = "wrong-shape"
        else:
            out["text"] = content
        return out

    def _decide_call(self, spec, state, questions, api_key=None, timeout=None):
        """One Decisions API call (WM-2), the shape trilix's decision_probe.py used: body {model, state, questions} and
        nothing else; read answers, model (the dated id that answered), provider and usage.cost. `timeout` as _call's."""
        body = {"model": spec.id, "state": state, "questions": questions}
        ans, st = self._post(self.decisions_url, body, spec.timeout if timeout is None else timeout, api_key)
        out = {"answer": None, "served_model": None, "provider": None, "note": st["note"], "status": st["status"], "cost": None}
        if ans is None:
            return out
        if isinstance(ans.get("model"), str):
            out["served_model"] = ans["model"][:200]
        if isinstance(ans.get("provider"), str):
            out["provider"] = ans["provider"][:200]
        out["cost"] = _cost_of(ans)
        if not isinstance(ans.get("answers"), dict):
            out["note"] = "wrong-shape"
            return out
        out["answer"] = ans["answers"]
        return out

    def _timed(self, spec, fn, empty, timeout=None):
        box = {}
        t0 = time.monotonic()

        def work():
            box["out"] = fn()

        th = threading.Thread(target=work, daemon=True, name=f"judge-{spec.id[:24]}")
        th.start()
        th.join((spec.timeout if timeout is None else timeout) + 0.5)
        out = box.get("out") or dict(empty, note="timeout", status=None)
        out["ms"] = int((time.monotonic() - t0) * 1000)
        return out

    def chat(self, spec, system, user, api_key=None, max_tokens=None, timeout=None, images=None):
        """{text, served_model, provider, note, status, cost, ms}: note is None, timeout, model-unavailable, wrong-shape or
        no-content; status is the HTTP status of an error answer (else None); cost is usage.cost (US$) when the answer
        carries it. The whole call, connect to last byte, is held to spec.timeout (or `timeout`, judge.supports 1.6.0: the
        call's share of the deadline). `api_key`: the own model key for this call (C1), else the configured key.
        `max_tokens`: this call's, else the configured one. `images` (1.8.0): images after the text (chat_body)."""
        return self._timed(spec, lambda: self._call(spec, system, user, api_key, max_tokens, timeout, images),
                           {"text": None, "served_model": None, "provider": None, "cost": None}, timeout)

    def decide(self, spec, state, questions, api_key=None, timeout=None):
        """A decision model's answer (WM-2): {answer (the `answers` object), served_model, provider, note, status, cost, ms},
        notes and `timeout` as chat()."""
        return self._timed(spec, lambda: self._decide_call(spec, state, questions, api_key, timeout),
                           {"answer": None, "served_model": None, "provider": None, "cost": None}, timeout)

    def catalogue(self):
        """OpenRouter's public model catalogue (GET <base>/models, no key sent), as {id: {"pricing", "decisions"}}, cached
        CATALOGUE_TTL seconds. CatalogueUnavailable when it cannot be read."""
        with self._cat_lock:
            if self._cat is not None and self.clock() - self._cat_at < CATALOGUE_TTL:
                return self._cat
            req = urllib.request.Request(self.catalogue_url, method="GET")
            try:
                with self.opener.open(req, timeout=30) as r:
                    data = r.read(MAX_CATALOGUE + 1)
                if len(data) > MAX_CATALOGUE:
                    raise ValueError("too large")
                doc = json.loads(data)
                entries = doc["data"]
                if not isinstance(entries, list):
                    raise ValueError("data is not a list")
            except Exception as e:  # noqa: BLE001 - any failure: the catalogue is unavailable
                if isinstance(e, urllib.error.HTTPError):
                    e.close()  # its body is an open response: closed here, never left to the garbage collector
                raise CatalogueUnavailable("the OpenRouter model catalogue could not be read") from None
            cat = {}
            for e in entries:
                if isinstance(e, dict) and isinstance(e.get("id"), str):
                    mods = (e.get("architecture") or {}).get("output_modalities") if isinstance(e.get("architecture"), dict) else None
                    cat[e["id"]] = {"pricing": e.get("pricing"), "decisions": isinstance(mods, list) and "decisions" in mods}
            self._cat, self._cat_at = cat, self.clock()
            return cat


# judge.supports 1.6.0 (D122 follow-up, trilix's option A): one time limit for a whole judge.supports call
DEADLINE_DEFAULT_S = 120  # WITNESS_JUDGE_DEADLINE_S unset
DEADLINE_MAX_S = 3600
DEADLINE_MIN_START_S = 10  # no call or batch starts with less left; read at call time (module global)


class Deadline:
    """One call's deadline: `seconds` from its first model call (start()). left() is the time left (the whole limit before
    start()); can_start() is True while at least DEADLINE_MIN_START_S is left; cap(t) is min(t, the time left), the HTTP
    timeout and thread join of one model call."""

    def __init__(self, seconds):
        self.seconds, self.t0 = seconds, None

    def start(self):
        if self.t0 is None:
            self.t0 = time.monotonic()

    def left(self):
        return float(self.seconds) if self.t0 is None else self.seconds - (time.monotonic() - self.t0)

    def can_start(self):
        return self.left() >= DEADLINE_MIN_START_S

    def cap(self, timeout):
        return max(0.001, min(float(timeout), self.left()))


def deadline_from_env(env):
    """WITNESS_JUDGE_DEADLINE_S (judge.supports 1.6.0): seconds, a number above 0 and at most DEADLINE_MAX_S; unset = the
    default (120). Anything else (empty, not a number, out of range) stops the process, as an invalid models file does."""
    raw = env.get("WITNESS_JUDGE_DEADLINE_S")
    if raw is None:
        return DEADLINE_DEFAULT_S
    try:
        v = float(str(raw).strip())
    except ValueError:
        v = None
    if v is None or not math.isfinite(v) or not 0 < v <= DEADLINE_MAX_S:
        raise SystemExit(f"WITNESS_JUDGE_DEADLINE_S: seconds, a number above 0 and at most {DEADLINE_MAX_S} (got {raw!r})")
    return int(v) if v == int(v) else v


def item_of(entry):
    """{"visible", "hidden"} of one evidence entry: an object (bytes, media_type), or an observation as the witness hands it
    to a method ({"kind": "observation", "files": {name: bytes}, "manifest": {...}}). ValueError when the text is not UTF-8.
    judge.supports 1.7.0: the observation's manifest (its render) goes to page_not_loaded."""
    if isinstance(entry, dict) and entry.get("kind") == "observation":
        files = entry.get("files") or {}
        return js.item_from_observation(files.get("text.canonical.txt", b""), files.get("hidden-nodes.json"),
                                        manifest=entry.get("manifest"))
    data, media_type = entry
    return js.item_from_object(data, media_type)


class Judge:
    def __init__(self, backend, models, check_model=None, cascade=None, deadline_s=DEADLINE_DEFAULT_S, agree_model=None,
                 contradicted_check_on=False):
        self.backend, self.models = backend, list(models)
        # judge.supports 1.17.0: the contradicted check (1.15.0) runs only when True (WITNESS_JUDGE_CONTRADICTED_CHECK);
        # False, the default: an unquoted judged-contradicted stands, no second model is asked
        self.contradicted_check_on = bool(contradicted_check_on)
        # judge.supports 1.16.0 (D135): the agree model, an unlisted chat ModelSpec (another model than the check model), or
        # None: a passage the check model keeps then never narrows (exception_check.agreement
        # {"state": "agree-not-configured"}, and from_env logs a start-up WARNING: agree_warning_line)
        self.agree_model = agree_model
        # judge.supports 1.6.0: the seconds one judge.supports call may take from its first model call (Deadline)
        self.deadline_s = deadline_s
        # judge.supports 1.3.0 (D122, option A): the exception check's model, an unlisted chat ModelSpec, or None (no check:
        # every supports record says exception_check {"state": "not-configured"})
        self.check_model = check_model
        # judge.supports 1.4.0 (D122 PR 2): {"stage1": [3 decision ModelSpecs], "stage2": chat spec, "stage3": chat spec}, or
        # None (options.cascade answers 503 cascade-not-configured)
        self.cascade = cascade

    def cascade_ready(self):
        """True when options.cascade can run: a cascade file and the check model (the Stage 1 check) are both configured."""
        return self.cascade is not None and self.check_model is not None

    def cascade_ids(self):
        """{"stage1": [ids], "stage2": id, "stage3": id} as GET /v1/methods lists it, or None when not configured."""
        if self.cascade is None:
            return None
        return {"stage1": [m.id for m in self.cascade["stage1"]], "stage2": self.cascade["stage2"].id,
                "stage3": self.cascade["stage3"].id}

    def cascade_specs(self):
        """Every cascade model with its place: [(stage, index, spec)]."""
        c = self.cascade
        return [("stage1", i, m) for i, m in enumerate(c["stage1"])] + [("stage2", 0, c["stage2"]), ("stage3", 0, c["stage3"])]

    def run_cascade(self, statement, assertion, objects, api_key=None, skip=()):
        """options.cascade (judge.supports 1.4.0): the measured D119/D120 cascade (js.run_cascade) over evidence entries, as
        run() takes them. Stage 1's three decision models are asked in parallel, then the check (the check model), then
        Stage 2 and Stage 3 only when the cascade reaches them. `skip` holds model ids never asked (the writer's maker, Q5).
        {finding, reason, detail, vars, judgment, raw, model_runs, key_rejected, over_cap}: `raw` is always empty (Q4: no
        cascade or check output is kept in the 24 h judge-output store; the record keeps their sha256 only), `model_runs` is
        every call made (each spec carries its usage.cost for the per-claim price), judgment.cascade the stages, the check
        and the prompt hashes: offsets and hashes only, never a model's prose. 1.6.0: one Deadline (self.deadline_s) from
        Stage 1's start across every stage; each call is capped at the time left, and a check or stage with less than
        DEADLINE_MIN_START_S left is never sent (`ask` answers (None, "deadline") to js.run_cascade, nothing is charged)."""
        vars_ = {"statement": statement}
        skip = set(skip)
        try:
            items = [item_of(o) for o in objects]
        except ValueError:
            j = self.no_run(statement, "unreadable", len(objects), 0, 1)
            j["judgment"] = self._cascade_judgment([], [], None, None)
            return j
        prep = js.prepare(statement, assertion, items)
        names = self.cascade_ids()
        skipped = {(st, i) for st, i, m in self.cascade_specs() if m.id in skip}
        if self.check_model.id in skip:  # trilix on #14: a check model of the writer's maker is skipped too
            skipped.add(("check", 0))
        calls = []  # (stage, spec, result) in call order
        kw = {"api_key": api_key} if api_key is not None else {}
        stage1 = {}
        dl = Deadline(self.deadline_s)  # 1.6.0: one limit across Stage 1, the check, Stage 2 and Stage 3
        if prep["stop"] is None:
            questions = js.decision_questions()

            def one(i, spec, to):
                stage1[i] = self.backend.decide(spec, prep["input"], questions, timeout=to, **kw)

            todo = [(i, m.for_run()) for i, m in enumerate(self.cascade["stage1"]) if ("stage1", i) not in skipped]
            dl.start()
            caps = [dl.cap(m.timeout) for _, m in todo]
            threads = [threading.Thread(target=one, args=(i, m, to), daemon=True) for (i, m), to in zip(todo, caps)]
            for t in threads:
                t.start()
            for t, to in zip(threads, caps):
                t.join(to + 2)
            for (i, m), to in zip(todo, caps):
                stage1[i] = stage1.get(i) or {"answer": None, "served_model": None, "provider": None, "note": "timeout",
                                              "status": None, "cost": None}
                calls.append(("stage1", m, stage1[i]))

        def ask(stage, i, system):
            if stage == "stage1":
                res = stage1[i]
                return res.get("answer"), res["note"]
            if not dl.can_start():  # 1.6.0: too little time left: never sent, nothing charged
                return None, "deadline"
            if stage == "check":
                spec, mt = self.check_model.for_run(), None
            else:
                spec, mt = self.cascade[stage].for_run(), max(self.backend.max_tokens, js.CASCADE_MAX_TOKENS)
            to = dl.cap(spec.timeout)
            res = self.backend.chat(spec, system, prep["input"], timeout=to, **kw, **({"max_tokens": mt} if mt else {}))
            calls.append((stage, spec, res))
            return res.get("text"), res["note"]

        if prep["stop"] is None:
            c = js.run_cascade(prep, ask, names=names, skipped=skipped)
            finding, reason, cascade = c["finding"], c["reason"], c["cascade"]
        else:
            finding, reason, cascade = None, prep["stop"], None
        model_runs, models_rec, served = [], [], {}
        for stage, spec, res in calls:
            spec.cost_usd = res.get("cost") if api_key is None else None  # own key: 0 credits, no cost shown
            # D122 PR 1b (decision 242) applies to the cascade too: a call that ended model-unavailable or timeout never
            # answered and adds no judgment; any answer, whatever it said, keeps the claim's floor. No caller cap, no estimate.
            spec.answered = res.get("note") not in ("model-unavailable", "timeout")
            # a call the deadline cut short ended timeout without usage.cost: priced as any call that did not answer
            # (decision 242, a judgment line of 0 credits when no call answered; trilix's review of #19)
            model_runs.append(spec)
            rec = {"id": spec.id, "provider": res.get("provider") or spec.vendor, "version": res.get("served_model")}
            if spec.kind == "decision":
                rec["kind"] = "decision"
            models_rec.append(rec)
            served[(stage, spec.id)] = res.get("served_model")
        statuses = [res.get("status") for _, _, res in calls]
        if api_key is not None and statuses and all(s in KEY_REJECTED for s in statuses):
            return {"key_rejected": statuses[0], "model_runs": model_runs, "raw": []}
        if cascade is not None:  # the service names the models (decide does not know them)
            order = {"stage1": list(names["stage1"]), "stage2": [names["stage2"]], "stage3": [names["stage3"]]}
            for s in cascade["stages"]:
                s["model"] = order[s["stage"]].pop(0)
                if not s.get("skipped"):
                    s["version"] = served.get((s["stage"], s["model"]))
            cascade["check"]["model"] = self.check_model.id
            cascade["check"]["version"] = served.get(("check", self.check_model.id))
        detail = dict(prep["detail"], models=sum(len(v) for v in order.values()) if cascade is not None else 0,
                      models_run=len(calls), cascade_closed_at=cascade["closed_at"] if cascade is not None else None)
        return {"finding": finding, "reason": reason, "detail": detail, "vars": vars_, "model_runs": model_runs, "raw": [],
                "judgment": self._cascade_judgment(models_rec, prep["flags"], prep["input_sha256"], cascade),
                "key_rejected": None, "over_cap": None}

    def _cascade_judgment(self, models_rec, flags, input_sha256, cascade):
        """The record's `judgment` for a cascade claim: the models asked (in call order), the version, the sampling, the
        injection flags, the input hash, the decision questions' hash and `cascade` (closed_at, stages, check, prompt
        hashes)."""
        return {"models": models_rec, "rubric_version": js.VERSION,
                "sampling": {"temperature": 0, "max_tokens": max(self.backend.max_tokens, js.CASCADE_MAX_TOKENS)},
                "injection_flags": flags, "input_sha256": input_sha256, "questions_sha256": js.decision_questions_sha256(),
                "cascade": cascade}

    def __repr__(self):
        return f"Judge({self.backend!r}, models={[m.id for m in self.models]})"

    def no_run(self, statement, reason, n_items, count, require, second_question=False):
        """A judgment that called no model: unreadable evidence, or (integration) an observation the Evidence-trust rule
        refuses (`evidence-untrusted`)."""
        detail = {"evidence_items": n_items, "visible_chars": 0, "input_tokens_est": 0, "injection_hard": 0,
                  "injection_soft": 0, "reliance_requests": 0, "models": count, "require": require, "models_run": 0, "agreeing": 0}
        return {"finding": None, "reason": reason, "detail": detail, "vars": {"statement": statement}, "model_runs": [],
                "raw": [], "judgment": self._judgment([], [], {"count": count, "require": require, "agreeing": 0,
                                                               "finding": None}, [], None, second_question,
                                                      [] if second_question else None)}

    def max_tokens_for(self, second_question=False):
        """max_tokens of one chat call: the configured value, at least SECOND_QUESTION_MAX_TOKENS with the second question."""
        mt = self.backend.max_tokens
        return max(mt, js.SECOND_QUESTION_MAX_TOKENS) if second_question else mt

    def resolve(self, option):
        """The models of a parsed options.models (models_option), in calling order (WM-3). {count}: the top `count` listed
        models in rank order. {ids}: each listed id is that listed model; any other id must be a plain OpenRouter model id
        (check_unlisted_id) that OpenRouter's catalogue lists with a usable price, and becomes an unlisted ModelSpec made for
        this request (kind decision when the catalogue lists it with output modality "decisions", else chat).
        SelectionError: 422 invalid-request (a router, an alias, not a plain id), 422 invalid-options (more models than
        listed), 422 unknown-model, 503 model-catalogue-unavailable. Nothing is called here but the catalogue."""
        if option["shape"] == "count":
            if option["count"] > len(self.models):
                raise SelectionError(422, "invalid-options", f"options.models.count: this witness has {len(self.models)} "
                                                             "model(s) (GET /v1/models)")
            return select_models(self.models, option["count"])
        listed = {m.id: m for m in self.models}
        out, unlisted = [], []
        for mid in option["ids"]:
            if mid in listed:
                out.append(listed[mid])
                continue
            try:
                check_unlisted_id(mid)
            except ValueError as e:
                raise SelectionError(422, "invalid-request", f"options.models.ids: {e}") from None
            out.append(mid)
            unlisted.append(mid)
        if unlisted:
            try:
                cat = self.backend.catalogue()
            except CatalogueUnavailable:
                raise SelectionError(503, "model-catalogue-unavailable", "the OpenRouter model catalogue could not be read, "
                                                                         "so an unlisted model cannot be priced; nothing was "
                                                                         "signed") from None
            for mid in unlisted:
                e = cat.get(mid)
                if e is None or not usable_pricing(e["pricing"]):
                    raise SelectionError(422, "unknown-model", f"{mid}: OpenRouter lists no such model with a price "
                                                               "(GET https://openrouter.ai/api/v1/models); nothing was run")
            out = [m if isinstance(m, ModelSpec) else
                   ModelSpec(m, m.split("/", 1)[0], None, UNLISTED_TIMEOUT, kind="decision" if cat[m]["decisions"] else "chat",
                             listed=False, pricing=dict(cat[m]["pricing"])) for m in out]
            for m in out:
                if not m.listed:
                    m.named = True
        return out

    def estimate(self, spec, prep, pl=None, second_question=False, images=0):
        """WM-4 with R5: the most one run can cost, in credits: its prompt tokens (the estimate of judge_supports,
        ceil(characters / 4)) and max_tokens at its catalogue prices, x 1.055 x 2, at least MIN_RUN; an unlisted model adds
        the run fee. A listed model without catalogue pricing estimates MIN_RUN. With the second question a chat run counts
        its longer prompt and its max_tokens (max_tokens_for). `images` (judge.supports 1.9.0): how many images the call
        sends (options.screenshot); a chat model marked images counts IMAGE_TOKENS_ESTIMATE prompt tokens for each, any other
        model none (it is sent no image)."""
        pl = pl if pl is not None else price_list()
        floor, fee = min_run(spec, pl), (0 if spec.listed else RUN_FEE)
        if not usable_pricing(spec.pricing):
            return floor + fee
        if spec.kind == "decision":
            tokens = js.estimate_tokens(prep["input"]) + js.estimate_tokens(json.dumps(js.decision_questions(), ensure_ascii=False))
            return estimate_credits(spec.pricing, tokens, self.backend.max_tokens, min_run=floor, run_fee=fee)
        tokens = prep["detail"]["input_tokens_est"]
        if second_question:
            tokens += js.estimate_tokens(js.prompt_text(True)) - js.estimate_tokens(js.prompt_text())
        if images and getattr(spec, "images", False):  # 1.9.0: the images this model is sent
            tokens += images * IMAGE_TOKENS_ESTIMATE
        return estimate_credits(spec.pricing, tokens, self.max_tokens_for(second_question), min_run=floor, run_fee=fee)

    def run(self, statement, assertion, objects, count, require, api_key=None, selection=None, max_credits=CAP_DEFAULT,
            pl=None, second_question=False, fallback=(), skip_check=False, images=None, skip_agree=False):
        """One judgment over evidence entries, each an object (bytes, media_type) or an observation as method evidence
        ({"kind": "observation", "files": {...}}: its text.canonical.txt and hidden-nodes.json, SPEC §5.2):
        {finding, reason, detail, vars, judgment, raw, model_runs, key_rejected, over_cap}. `raw` holds each run's (spec,
        text, provider, served_model) for the caller to keep or discard; nothing is stored here. `api_key` (own model key,
        C1) is used for every model call instead of the configured key; `key_rejected` is then the HTTP status (401, 402,
        403) when every run was refused with one of them (the first run's), else None. `selection` (Judge.resolve) are the
        models to call in order (default: the top `count`). The injection gates run first, as before; then, on the
        witness's key, an unlisted model whose estimate is above `max_credits` stops everything before any model is called:
        `over_cap` is then {model, estimate, cap} and nothing is concluded. `pl` is the price list (MIN_RUN's model_run;
        default the BD3 defaults). Each listed model runs as a per-request copy (ModelSpec.for_run) that carries its run's
        usage.cost as cost_usd, for price_of (R1, R4), and `answered` (False when the run ended model-unavailable or timeout,
        so it adds no judgment to claim_lines). `fallback` (D122 PR 1b; the service passes the rest of the ranking for a
        count-shaped selection only, never for options.models.ids): while fewer than `count` runs have answered, each run that
        ended model-unavailable or timeout (on an own key, not one the key itself was refused with) is followed by the next
        model of `fallback`, until `count` have answered or `fallback` runs out. judgment.runs then lists every attempted run
        and judgment.fallthrough {answered: [ids], failed: [{model, note}]} says which answered. `skip_check` (judge.supports
        1.5.0, D122 option 2; the service sets it when the check model's maker is the writer's): where the exception check
        applies and a check model is configured, no check call is made; judgment.exception_check is {"state": "skipped",
        "model": <the check model id>}, the finding is None with reason exception-check-skipped, and nothing is charged.
        Deadline (judge.supports 1.6.0): one Deadline (self.deadline_s) from the first model call; every call (decision,
        chat, the exception check) gets min(its timeout, the time left) as its HTTP timeout and thread join. A fall-through
        batch starts only with at least DEADLINE_MIN_START_S left; stopped for that reason, judgment.fallthrough gains
        "stopped": "deadline". The exception check starts only with at least DEADLINE_MIN_START_S left; else
        judgment.exception_check is {"state": "not-run-deadline", "model": <id>}, finding None, reason
        exception-check-failed, nothing charged. `images` (judge.supports 1.8.0, options.screenshot): image bytes sent after
        the text to every chat run whose model is marked images; `saw_image` lists those models (never the exception check,
        a decision model or a model not marked). Without images every request is 1.7.0's. 1.9.0: the images are screenshots
        (PNG) and video frames (JPEG), in the order given; an unlisted model's over-cap estimate counts
        IMAGE_TOKENS_ESTIMATE per image when that model is marked images (estimate). 1.10.0: the witness gives each image as
        a (label, bytes) pair (js.image_label); chat_body sends the label as a text part right before its image.
        1.15.0 (fix (a)): an agreed judged-contradicted that no run backs with a verified quote (decision votes only,
        js.contradicted_check_applies) gets one stage-prompt call to the check model (_contradicted_check), recorded as
        judgment.contradicted_check and priced like the exception check; without a check model it is {"state":
        "not-configured"}, with `skip_check` {"state": "skipped", "model"} (no call), and when it cannot start before the
        deadline {"state": "not-run-deadline", "model"} (no call); the finding is js.apply_contradicted_check's.
        1.17.0: all of that only when self.contradicted_check_on (WITNESS_JUDGE_CONTRADICTED_CHECK); off, the default, no
        check is asked, no contradicted_check is recorded and the panel's finding and reason stand.
        1.18.0 (on only): one retry when the check's quotes all fail to verify (_contradicted_check, contradicted_check.retry,
        priced as the check), and a disagreeing check withholds the finding only with a grounding quote
        (contradicted_check.grounding, js.contradicted_grounding); without one the panel's finding and reason stand.
        1.16.0 (D135): the exception check asks js.exception_words_prompt_text(); when it keeps a passage (with its claim
        words), ONE more call asks the agree model the same prompt over the same input (_exception_check), priced like the
        check (its spec joins model_runs). judgment.exception_check.agreement records it: no agree model -> "not-configured"
        (fail open); `skip_agree` (the service sets it when the agree model's maker is the writer's) -> "skipped", no call;
        less than DEADLINE_MIN_START_S left -> "not-run-deadline", no call; else agree / disagree / failed with the agree
        model's kept passages. The finding is js.apply_exception_check's with that agreement."""
        vars_ = {"statement": statement}
        saw_image = []
        dl = Deadline(self.deadline_s)
        pl = pl if pl is not None else price_list()
        selection = list(selection) if selection is not None else select_models(self.models, count)
        selection = [m.for_run() if m.listed else m for m in selection]
        count = len(selection)
        try:
            items = [item_of(o) for o in objects]
        except ValueError:
            return self.no_run(statement, "unreadable", len(objects), count, require, second_question)
        prep = js.prepare(statement, assertion, items)
        items = prep["items"]  # 1.3.0: the claim's own text masked; models see these and quotes are verified against them
        selected, results, fell_through, stopped = [], [], False, False
        if prep["stop"] is None:
            for spec in selection:
                if not spec.listed:
                    spec.estimate = self.estimate(spec, prep, pl, second_question, len(images or ()))
                    if api_key is None and spec.estimate > max_credits:
                        return {"over_cap": {"model": spec.id, "estimate": spec.estimate, "cap": max_credits},
                                "model_runs": [], "raw": [], "key_rejected": None}
            system = js.prompt_text(second_question)
            questions = js.decision_questions()

            def batch(specs):
                out = [None] * len(specs)
                dl.start()  # 1.6.0: the deadline runs from the first model call
                caps = [dl.cap(m.timeout) for m in specs]

                def one(i, spec):
                    kw = {"api_key": api_key} if api_key is not None else {}
                    if spec.kind == "decision":
                        out[i] = self.backend.decide(spec, prep["input"], questions, timeout=caps[i], **kw)
                    else:
                        if second_question:  # 1.2.0: the facts list needs room; a plain call is sent exactly as before
                            kw["max_tokens"] = self.max_tokens_for(True)
                        if images and getattr(spec, "images", False):  # 1.8.0: options.screenshot, a model that reads images
                            kw["images"] = list(images)
                            saw_image.append(spec.id)
                        out[i] = self.backend.chat(spec, system, prep["input"], timeout=caps[i], **kw)

                threads = [threading.Thread(target=one, args=(i, m), daemon=True) for i, m in enumerate(specs)]
                for t in threads:
                    t.start()
                for t, to in zip(threads, caps):
                    t.join(to + 2)
                return [r or {"text": None, "answer": None, "served_model": None, "provider": None, "note": "timeout"}
                        for r in out]

            selected = list(selection)
            results = batch(selected)
            # D122 PR 1b: a run that ended model-unavailable or timeout passes its turn to the next model of `fallback` (the
            # rest of the ranking, count-shaped selections only), until `count` runs have answered or the ranking runs out
            pool = [m.for_run() if m.listed else m for m in (fallback or ())]
            while pool:
                need = count - sum(1 for r in results if not _fell(r, api_key))
                if need <= 0:
                    break
                if not dl.can_start():  # 1.6.0: too little time left for another batch; the rest is never asked
                    stopped = True
                    break
                more, pool = pool[:need], pool[need:]
                selected += more
                results += batch(more)
                fell_through = True
        runs, models_rec, raw = [], [], []
        any_decision = False
        for spec, res in zip(selected, results):
            if spec.kind == "decision":
                any_decision = True
                answer = res.get("answer")
                text = js.decision_output_text(answer) if answer is not None else None
                r = js.decision_run(answer) if res["note"] is None else js.failed_run(res["note"])
                runs.append({"model": spec.id, "kind": "decision", "version": res["served_model"],
                             "raw_output_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None,
                             "finding": r["finding"], "quotes": [], "note": r["note"], "rejected": 0,
                             "probabilities_bp": {k: js.to_bp(v) for k, v in r["probabilities"].items()}
                             if r.get("probabilities") else None,
                             "confidence_bp": js.to_bp(r.get("confidence")), "threshold_bp": js.to_bp(js.DECISION_THRESHOLD),
                             "questions_sha256": js.decision_questions_sha256()})
                models_rec.append({"id": spec.id, "provider": res["provider"] or spec.vendor, "version": res["served_model"],
                                   "kind": "decision"})
            else:
                text = res.get("text")
                r = js.judge_run(text, items, statement, second_question) if res["note"] is None else js.failed_run(res["note"])
                run_rec = {"model": spec.id,
                           "raw_output_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None,
                           "finding": r["finding"], "quotes": r["quotes"], "note": r["note"], "rejected": r["rejected"]}
                if "facts" in r:  # 1.2.0, the second question: each fact as offsets into the statement, with its quotes
                    run_rec.update(facts=r["facts"], facts_rejected=r["facts_rejected"])
                runs.append(run_rec)
                models_rec.append({"id": spec.id, "provider": res["provider"] or spec.vendor, "version": res["served_model"]})
            raw.append((spec, text, res["provider"], res["served_model"]))
            if spec.listed:  # R1, R4: price_of charges max(MIN_RUN, usage.cost x 1.055 x 2), or MIN_RUN without usage.cost
                spec.cost_usd = res.get("cost") if api_key is None else None  # own key: 0 credits (R6), no cost shown
                spec.answered = res["note"] not in FALL_NOTES  # D122 PR 1b: a run that never answered adds no judgment
            else:  # WM-4: what this run costs the caller
                spec.cost_usd = res.get("cost")
                spec.answered = res["note"] is None and api_key is None
                spec.cap = max_credits if api_key is None else None  # 1.3.0: the claim's price keeps the per-run cap
                if api_key is not None or res["note"] is not None and spec.cost_usd is None:
                    spec.charged = RUN_FEE  # own key: the run fee only; a failed call: the run fee only
                elif spec.cost_usd is not None:
                    spec.charged = unlisted_credits(spec.cost_usd, max_credits, min_run=min_run(spec, pl))
                else:  # an answer without usage.cost: the estimate (R5), never above the cap
                    spec.charged = min(spec.estimate, max_credits)
        statuses = [r.get("status") for r in results]
        key_rejected = statuses[0] if api_key is not None and statuses and all(s in KEY_REJECTED for s in statuses) else None
        if key_rejected is not None:  # nothing is concluded or signed from a refused key
            return {"key_rejected": key_rejected, "model_runs": selected, "raw": []}
        c = js.conclude(prep, runs, count, require, second_question, statement)
        judgment = self._judgment(models_rec, runs, c["agreement"], prep["flags"], prep["input_sha256"], second_question,
                                  c["uncovered"])
        if any_decision:
            judgment["questions_sha256"] = js.decision_questions_sha256()
        if fell_through or stopped:  # D122 PR 1b: which models answered, and which failed (ids and notes only); runs lists them all
            judgment["fallthrough"] = {
                "answered": [s.id for s, r in zip(selected, results) if not _fell(r, api_key)],
                "failed": [{"model": s.id, "note": r["note"]} for s, r in zip(selected, results) if _fell(r, api_key)]}
            if stopped:  # 1.6.0: the ranking was cut at the deadline
                judgment["fallthrough"]["stopped"] = "deadline"
        # a run the deadline cut short ended timeout without usage.cost: priced as any run that did not answer (decision 242:
        # a judgment line of 0 credits when no run answered), one shape whatever ended the runs (trilix's review of #19)
        finding, reason = c["finding"], c["reason"]
        model_runs = list(selected)
        if js.exception_check_applies(finding, assertion):
            if self.check_model is None:
                judgment["exception_check"] = {"state": "not-configured"}
            elif skip_check:  # 1.5.0 (D122 option 2): the check model's maker is the writer's: no call, nothing charged
                judgment["exception_check"] = {"state": "skipped", "model": self.check_model.id}
                finding, reason = js.apply_exception_check(finding, reason, {"state": "skipped", "verified": [], "rejected": 0})
            elif not dl.can_start():  # 1.6.0: too little time left: no check call, nothing charged
                judgment["exception_check"] = {"state": js.NOT_RUN_DEADLINE, "model": self.check_model.id}
                finding, reason = js.apply_exception_check(finding, reason,
                                                           {"state": js.NOT_RUN_DEADLINE, "verified": [], "rejected": 0})
            else:
                finding, reason, ec, specs = self._exception_check(prep, finding, reason, statement, api_key,
                                                                   timeout=dl.cap(self.check_model.timeout), dl=dl,
                                                                   skip_agree=skip_agree)
                judgment["exception_check"] = ec
                model_runs.extend(specs)
        elif self.contradicted_check_on and js.contradicted_check_applies(finding, runs):  # 1.15.0; 1.17.0: only when on
            if self.check_model is None:
                judgment["contradicted_check"] = {"state": "not-configured"}
            elif skip_check:  # the exception check's writer rule: no call, nothing charged
                judgment["contradicted_check"] = {"state": "skipped", "model": self.check_model.id}
            elif not dl.can_start():  # too little time left: no call, nothing charged
                judgment["contradicted_check"] = {"state": js.NOT_RUN_DEADLINE, "model": self.check_model.id}
            else:
                cc, specs = self._contradicted_check(prep, api_key, timeout=dl.cap(self.check_model.timeout), dl=dl)
                judgment["contradicted_check"] = cc
                model_runs.extend(specs)  # priced as the exception check (1.18.0: the retry too): usage.cost joins the line
            finding, reason = js.apply_contradicted_check(finding, reason, judgment["contradicted_check"])
        return {"finding": finding, "reason": reason, "detail": c["detail"], "vars": vars_, "model_runs": model_runs,
                "raw": raw, "judgment": judgment, "key_rejected": None, "over_cap": None,
                "saw_image": list(dict.fromkeys(saw_image))}

    def _exception_check(self, prep, finding, reason, statement, api_key=None, timeout=None, dl=None, skip_agree=False):
        """Option A (judge.supports 1.3.0, D122): ONE chat call to the check model, system = the exception prompt, user = the
        same masked, datamarked input. (finding, reason, judgment.exception_check, [the runs' specs with their usage.cost]).
        The answer's raw text is hashed and never kept (not in `raw`, so never in the 24 h judge-output store); only offsets
        are recorded, never the model's prose. 1.13.0: a verified passage that does not narrow the statement is recorded in
        `dropped` with why, and does not count. 1.16.0 (D135): the prompt is js.exception_words_prompt_text() and a kept
        passage carries its claim words; when the check keeps one, the agree model is asked the same prompt over the same
        input (at most one more call, whatever the number of passages), and exception_check.agreement says what it found
        (js.agreement_record, plus the agree model's id and version); the finding is js.apply_exception_check's with it."""
        spec = self.check_model.for_run()
        kw = {"api_key": api_key} if api_key is not None else {}
        res = self.backend.chat(spec, js.exception_words_prompt_text(), prep["input"], timeout=timeout, **kw)
        text = res.get("text") if res.get("note") is None else None
        chk = js.exception_check(text, prep["items"], statement)
        spec.cost_usd = res.get("cost") if api_key is None else None
        specs, agreement = [spec], None
        if chk["state"] == "ok" and chk["verified"]:
            am = self.agree_model
            if am is None:
                agreement = js.agreement_record(js.AGREE_NOT_CONFIGURED)  # fail open, in a state of its own
            elif skip_agree:  # the exception check's writer rule: no call, nothing charged
                agreement = dict(js.agreement_record("skipped"), model=am.id)
            elif dl is not None and not dl.can_start():  # too little time left: no call, nothing charged
                agreement = dict(js.agreement_record(js.NOT_RUN_DEADLINE), model=am.id)
            else:
                aspec = am.for_run()
                ares = self.backend.chat(aspec, js.exception_words_prompt_text(), prep["input"],
                                         timeout=dl.cap(am.timeout) if dl is not None else None, **kw)
                atext = ares.get("text") if ares.get("note") is None else None
                second = js.exception_check(atext, prep["items"], statement)
                a = js.exception_agreement(chk, second)
                aspec.cost_usd = ares.get("cost") if api_key is None else None
                agreement = dict(js.agreement_record(a["state"], second, a["agreed"], atext), model=aspec.id,
                                 version=ares.get("served_model"))
                specs.append(aspec)
        elif chk["state"] == "ok":
            agreement = js.agreement_record("not-asked")
        finding, reason = js.apply_exception_check(finding, reason, chk, agreement)
        ec = {"state": chk["state"], "model": spec.id, "version": res.get("served_model"),
              "prompt_sha256": js.exception_words_prompt_sha256(),
              "raw_output_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None,
              "verified": chk["verified"], "rejected": chk["rejected"], "dropped": chk["dropped"]}
        if agreement is not None:
            ec["agreement"] = agreement
        return finding, reason, ec, specs

    def _contradicted_check(self, prep, api_key=None, timeout=None, dl=None):
        """judge.supports 1.15.0 (fix (a)): ONE chat call to the check model, system = the stage prompt (the cascade's Stage 2
        reader), user = the same masked, datamarked input, max_tokens as Stage 2's; the answer is read by js.stage_judge
        (js.contradicted_check). (judgment.contradicted_check, [the runs' specs with their usage.cost]). The raw text is
        hashed and never kept (not in `raw`); only offsets are recorded, never the model's prose.
        1.18.0: when the answer has quotes of which none verifies (js.contradicted_retry_due), ONE more call to the check
        model with the same input and max_tokens and system = js.contradicted_retry_prompt_text(); its answer decides and is
        recorded as contradicted_check.retry (+ model, version), priced as the first call. It is asked only with at least
        DEADLINE_MIN_START_S left; else retry {"state": "not-run-deadline", "model"}, no call, and the first answer decides.
        contradicted_check.grounding: js.contradicted_grounding of the deciding answer."""
        spec = self.check_model.for_run()
        kw = {"api_key": api_key} if api_key is not None else {}
        max_tokens = max(self.backend.max_tokens, js.CASCADE_MAX_TOKENS)
        res = self.backend.chat(spec, js.stage_prompt_text(), prep["input"], timeout=timeout, max_tokens=max_tokens, **kw)
        text = res.get("text") if res.get("note") is None else None
        chk = js.contradicted_check(text, prep["items"])
        spec.cost_usd = res.get("cost") if api_key is None else None
        specs, retry, deciding = [spec], None, chk
        if js.contradicted_retry_due(chk):  # 1.18.0: one retry, never a third call
            if dl is not None and not dl.can_start():  # too little time left: no call, nothing charged
                retry = {"state": js.NOT_RUN_DEADLINE, "model": self.check_model.id}
            else:
                rspec = self.check_model.for_run()
                rres = self.backend.chat(rspec, js.contradicted_retry_prompt_text(), prep["input"],
                                         timeout=dl.cap(self.check_model.timeout) if dl is not None else timeout,
                                         max_tokens=max_tokens, **kw)
                rtext = rres.get("text") if rres.get("note") is None else None
                deciding = js.contradicted_check(rtext, prep["items"])
                rspec.cost_usd = rres.get("cost") if api_key is None else None
                retry = dict({"model": rspec.id, "version": rres.get("served_model")},
                             **js.contradicted_retry_record(deciding, rtext))
                specs.append(rspec)
        cc = dict({"model": spec.id, "version": res.get("served_model")},
                  **js.contradicted_record(chk, text, retry=retry, deciding=deciding, items=prep["items"],
                                           flags=prep["flags"]))
        return cc, specs

    def _judgment(self, models_rec, runs, agreement, flags, input_sha256, second_question=False, uncovered=None):
        """The record's `judgment`. With the second question (1.2.0): the prompt hash is of the prompt sent (the fixed prompt
        plus the second question), max_tokens is the one sent, and `uncovered` lists the facts not shown (judgment is a free
        object, so no new record version). Without it, every field as before."""
        j = {"models": models_rec, "prompt_sha256": js.prompt_sha256(second_question), "rubric_version": js.VERSION,
             "sampling": {"temperature": 0, "max_tokens": self.max_tokens_for(second_question)}, "runs": runs,
             "agreement": agreement, "injection_flags": flags, "input_sha256": input_sha256}
        if second_question:
            j["uncovered"] = list(uncovered or [])
        return j


def _read_key(path):
    with open(path, encoding="utf-8") as f:
        key = f.read().strip()
    if not key:
        raise SystemExit("WITNESS_JUDGE_API_KEY_FILE: the file is empty")
    return key


def from_env(env, log=None):
    """A Judge, or None when the backend is not configured (any of the three settings unset, or a mounted file absent):
    judge.supports then answers 503 judge-not-configured. A file that is there but invalid stops the process."""
    names = ("WITNESS_JUDGE_BASE_URL", "WITNESS_JUDGE_API_KEY_FILE", "WITNESS_JUDGE_MODELS_FILE")
    vals = {n: (env.get(n) or "").strip() for n in names}
    missing = [n for n in names if not vals[n]]
    missing += [n for n in names[1:] if vals[n] and not os.path.isfile(vals[n])]
    if missing:
        if log is not None:
            log(f"judge.supports: not configured ({', '.join(missing)} unset or absent)")
        return None
    try:
        models = load_models(vals["WITNESS_JUDGE_MODELS_FILE"])
    except (ValueError, OSError) as e:
        raise SystemExit(f"WITNESS_JUDGE_MODELS_FILE: {e}") from None
    try:
        backend = Backend(vals["WITNESS_JUDGE_BASE_URL"], _read_key(vals["WITNESS_JUDGE_API_KEY_FILE"]),
                          max_tokens=int(env.get("WITNESS_JUDGE_MAX_TOKENS") or 1024),
                          decisions_url=(env.get("WITNESS_JUDGE_DECISIONS_URL") or "").strip() or None,
                          catalogue_url=(env.get("WITNESS_JUDGE_CATALOGUE_URL") or "").strip() or None)
    except ValueError as e:
        raise SystemExit(str(e)) from None
    check_model = check_model_from_env(env)
    agree_model = agree_model_from_env(env, check_model)
    warning = agree_warning_line(check_model, agree_model)  # D135 follow-up (trilix 857a5281): never silent
    if warning and log is not None:
        log(warning)
    return Judge(backend, models, check_model=check_model, cascade=cascade_from_env(env),
                 deadline_s=deadline_from_env(env), agree_model=agree_model,
                 contradicted_check_on=contradicted_check_from_env(env))


CONTRADICTED_CHECK_ENV = "WITNESS_JUDGE_CONTRADICTED_CHECK"


def contradicted_check_from_env(env):
    """WITNESS_JUDGE_CONTRADICTED_CHECK (judge.supports 1.17.0): on, 1, true or yes turns on the contradicted check (1.15.0);
    unset, empty, off, 0, false or no leaves it off (the default). Anything else stops the process."""
    v = (env.get(CONTRADICTED_CHECK_ENV) or "").strip().lower()
    if v in ("", "0", "false", "no", "off"):
        return False
    if v in ("1", "true", "yes", "on"):
        return True
    raise SystemExit(f"{CONTRADICTED_CHECK_ENV} must be on or off")


def contradicted_check_line(on):
    """The start-up line saying whether the contradicted check runs (judge.supports 1.17.0)."""
    if on:
        return ("claim-witness: judge.supports: contradicted check on (an unquoted judged-contradicted is read again by the "
                "check model)")
    return "claim-witness: judge.supports: contradicted check off (an unquoted judged-contradicted stands)"


CASCADE_KEYS = {"stage1", "stage2", "stage3"}


def load_cascade(path):
    """The cascade file (judge.supports 1.4.0): exactly {"stage1": [3 distinct plain OpenRouter ids, decision models],
    "stage2": a plain id (chat), "stage3": a plain id (chat)}; routers, aliases, variants and free tiers refused
    (check_unlisted_id). {"stage1": [ModelSpec], "stage2": ModelSpec, "stage3": ModelSpec}; ValueError otherwise."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or set(doc) != CASCADE_KEYS:
        raise ValueError('the cascade file is {"stage1": [3 decision model ids], "stage2": id, "stage3": id}')
    s1 = doc["stage1"]
    if not isinstance(s1, list) or len(s1) != js.STAGE1_SIZE or len(set(map(str, s1))) != len(s1):
        raise ValueError(f"stage1: {js.STAGE1_SIZE} distinct decision model ids")
    for mid in s1 + [doc["stage2"], doc["stage3"]]:
        check_unlisted_id(mid)

    def spec(mid, kind):
        return ModelSpec(mid, mid.split("/", 1)[0], None, UNLISTED_TIMEOUT, kind=kind, listed=False)
    return {"stage1": [spec(m, "decision") for m in s1], "stage2": spec(doc["stage2"], "chat"),
            "stage3": spec(doc["stage3"], "chat")}


def cascade_from_env(env):
    """WITNESS_JUDGE_CASCADE_FILE (judge.supports 1.4.0): the cascade's models, or None when unset or absent (the ConfigMap is
    mounted optional). A file that is there but invalid stops the process."""
    path = (env.get("WITNESS_JUDGE_CASCADE_FILE") or "").strip()
    if not path or not os.path.isfile(path):
        return None
    try:
        return load_cascade(path)
    except (ValueError, OSError) as e:
        raise SystemExit(f"WITNESS_JUDGE_CASCADE_FILE: {e}") from None


def check_model_from_env(env):
    """WITNESS_JUDGE_CHECK_MODEL (judge.supports 1.3.0, D122): the exception check's model, a plain OpenRouter model id (no
    default; routers, aliases, variants and free tiers refused as for an unlisted id: the process stops), as an unlisted chat
    ModelSpec; None when unset (no check)."""
    mid = (env.get("WITNESS_JUDGE_CHECK_MODEL") or "").strip()
    if not mid:
        return None
    try:
        check_unlisted_id(mid)
    except ValueError as e:
        raise SystemExit(f"WITNESS_JUDGE_CHECK_MODEL: {e}") from None
    return ModelSpec(mid, mid.split("/", 1)[0], None, UNLISTED_TIMEOUT, kind="chat", listed=False)


def agree_model_from_env(env, check_model=None):
    """WITNESS_JUDGE_AGREE_MODEL (judge.supports 1.16.0, D135): the model that must agree with the check model before an
    exception narrows a claim, a plain OpenRouter model id checked as WITNESS_JUDGE_CHECK_MODEL is (the process stops on a
    router, alias, variant or free tier), as an unlisted chat ModelSpec; None when unset (a kept exception then never
    narrows: agreement not-configured). The same id as the check model stops the process: at temperature 0 a second call
    to the same model is the same reading, not a second one."""
    mid = (env.get("WITNESS_JUDGE_AGREE_MODEL") or "").strip()
    if not mid:
        return None
    try:
        check_unlisted_id(mid)
    except ValueError as e:
        raise SystemExit(f"WITNESS_JUDGE_AGREE_MODEL: {e}") from None
    if check_model is not None and mid == check_model.id:
        raise SystemExit("WITNESS_JUDGE_AGREE_MODEL: the same model as WITNESS_JUDGE_CHECK_MODEL; name another model")
    return ModelSpec(mid, mid.split("/", 1)[0], None, UNLISTED_TIMEOUT, kind="chat", listed=False)


def agree_model_line(spec):
    """The start-up line naming the agree model (judge.supports 1.16.0): unset says what that means."""
    if spec is None:
        return "claim-witness: judge.supports: no agree model configured (an exception never narrows a claim)"
    return "claim-witness: judge.supports: exception agree model " + spec.id


def agree_warning_line(check_model, agree_model):
    """The start-up WARNING (D135 follow-up, trilix 857a5281) when a check model is set and no agree model is: every passage
    the check model keeps then fails open (exception_check.agreement agree-not-configured), so no exception ever narrows a
    claim. None when there is nothing to warn about (an agree model is set, or no check model)."""
    if check_model is None or agree_model is not None:
        return None
    return (f"claim-witness: judge.supports: WARNING: WITNESS_JUDGE_CHECK_MODEL is set ({check_model.id}) but "
            "WITNESS_JUDGE_AGREE_MODEL is not: without an agree model, exceptions never narrow (a passage the check model "
            "keeps leaves the judge's finding; exception_check.agreement says agree-not-configured)")


def deadline_line(deadline_s):
    """The start-up line for a deadline under DEADLINE_MIN_START_S (trilix's review of #19, (c)): with less than the floor
    left after the first batch, no fall-through and no exception check can ever start. None when the deadline is at or above
    the floor (nothing to say)."""
    if deadline_s is None or deadline_s >= DEADLINE_MIN_START_S:
        return None
    return (f"claim-witness: judge.supports: deadline {deadline_s:g} s is under the {DEADLINE_MIN_START_S:g} s start floor: "
            "only the first batch runs, no fall-through and no exception check")


def check_model_line(spec):
    """The start-up line naming the exception check's model (trilix e13bc97e): unset says so plainly."""
    if spec is None:
        return "claim-witness: judge.supports: no exception check configured"
    return "claim-witness: judge.supports: exception check " + spec.id


def price_from_env(env):
    """The BD3 price list, with WITNESS_PRICE_LIST_FILE (JSON, integers) overriding the defaults when set."""
    pf = (env.get("WITNESS_PRICE_LIST_FILE") or "").strip()
    if not pf:
        return price_list()
    with open(pf, encoding="utf-8") as f:
        return price_list(json.load(f))
