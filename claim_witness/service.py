"""The witness service (SPEC §2.3, §2.4, §3, §7.3; DECISIONS BD1, BD3, BD8), slices B1 and B2b: one claim in, one signed
record out; observations of web pages through the fetcher (B2b).

POST /v1/witness runs these steps, in this order, and refuses before anything is signed:
  1. parse and validate the request: claim (VR-1), options, label, evidence slots (§2.2), the object bytes (VR-4, 413);
  2. an Idempotency-Key the account used within 24 h returns that first answer (409 when the request differs);
  3. public screening of the signed fields (VR-21): media first, then personal data and credentials (503 without the helper);
  4. the agent block (VR-22): a registered key of this account, the Ed25519 signature, agent_time within 300 s, a nonce not
     seen in 24 h (consumed here);
  5. the object-only idempotency rule (§3): a mechanical method over object evidence only, the same claim id, evidence,
     method version, visibility, agent key and account within 24 h returns the existing record;
  6. a job runs the method, renders the template, builds the record (public, or the §2.6 private allow-list with a fresh salt),
     counts the attempt (§7.3), has the signer sign it and stores the answer encrypted (BD1). The caller gets 200 within
     `wait` s, else 202 {job_id}.

B2b: `url` evidence is observed in the job (a fresh capture through the fetcher, signed as an observation, or with max_age
one of the reader's visible observations reused); `observation` evidence is loaded by id or checked from its envelope under
the Evidence-trust rule (§4); page.live confirms a not-live answer with a second fetch after confirm_delay_s. Every fetch
failure is a signed CANNOT_WITNESS with the fetcher's reason. POST /v1/observe signs an observation with no claim.
"""
import base64
import binascii
import calendar
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import unicodedata
import uuid

import urllib.parse

from . import (actions, apify as apify_mod, attempts, crypto, dsse, guarded, ids, jcs, judge as judge_mod, methods,
               metrics as metrics_mod, observation, ocr,
               record, screen, signer as signer_mod, tarball)
from .fetcher import YOUTUBE_NOTE, FetchFailed, needs_witness_apify_key, resolved_to_youtube
from .methods import judge_supports, match_image_text, page_live, post_by_author, recordcheck
from .methods.result import Result
from .schemas import ACTION_TYPE, CLAIM_TYPE, KEYLIST_TYPE, OBSERVATION_TYPE
from .storage import Conflict

DAY = 86400
JOB_TTL = DAY
NONCE_WINDOW = DAY
IDEM_WINDOW = DAY
ATTEMPT_WINDOW = attempts.WINDOW_DAYS * DAY
AGENT_SKEW = 300
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
NONCE = re.compile(r"^[A-Za-z0-9_.:-]{8,128}$")
IDEM_KEY = re.compile(r"^[\x21-\x7e]{1,128}$")
MEDIA_TYPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}(\s*;[\x20-\x7e]{0,200})?$")
REQUEST_KEYS = {"claim", "label", "evidence", "agent", "options"}
CLAIM_KEYS = {"method", "method_major", "params", "assertion", "statement"}
OBJECT_KEYS = {"slot", "kind", "sha256", "media_type", "name", "content_b64"}
AGENT_KEYS = {"agent_key_id", "agent_sig", "nonce", "agent_time"}
OPTION_KEYS = {"keep", "visibility", "keep_evidence_days", "allow_provider", "accept_untrusted", "panel", "wait", "models",
               "billing", "second_question", "writer", "claim_source", "cascade",
               "screenshot"}  # judge.supports 1.8.0: send each observation's screenshot (1.9.0: a video's frames) to the models marked images
WRITER_KEYS = {"vendor", "model"}  # options.writer (brief-gaps W1b): who made the model that wrote the claim
# W1b (trilix's holdout d176d293): plain names callers send -> the OpenRouter id prefixes the panel's models carry. Applied to
# the vendor, to the part of writer.model before "/", and to a bare model name's family (its first word).
WRITER_ALIASES = {"claude": "anthropic", "gpt": "openai", "chatgpt": "openai", "codex": "openai", "gemini": "google",
                  "gemma": "google", "mistral": "mistralai", "mixtral": "mistralai", "meta": "meta-llama", "llama": "meta-llama",
                  "xai": "x-ai", "grok": "x-ai"}
KNOWN_MAKERS = set(WRITER_ALIASES.values()) | {"amazon", "cohere", "ai21", "deepseek", "qwen", "nvidia", "microsoft"}
BEDROCK_ID = re.compile(r"^(?:[a-z]{2,4}\.)?([a-z0-9-]+)\.[a-z0-9]")  # "us.anthropic.claude-...", "anthropic.claude-..."
LEADING_MARKS = re.compile(r"^[^a-z0-9]+")  # trilix's holdout on 4146c6a: OpenRouter writes an alias as "~anthropic/..."


def _canon_maker(name):
    name = LEADING_MARKS.sub("", (name or "").strip().lower())  # "~anthropic" (OpenRouter's alias form) -> "anthropic"
    return WRITER_ALIASES.get(name, name)


def writer_makers(writer):
    """(maker, excluded): the canonical maker of the writer's model and every name kept off the panel. The maker comes from
    writer.model when it names one (its prefix before "/", a known family as its first word, or a Bedrock-style id), else
    it is the vendor; the vendor (the host, when it differs) is kept out as well."""
    host, maker = _canon_maker(writer["vendor"]), None
    model = LEADING_MARKS.sub("", (writer.get("model") or "").strip().lower())
    if "/" in model:
        maker = _canon_maker(model.split("/", 1)[0]) or None
    elif model:
        family = re.split(r"[-.:@_ ]", model, maxsplit=1)[0]
        if family in WRITER_ALIASES or family in KNOWN_MAKERS:
            maker = _canon_maker(family)
        else:
            b = BEDROCK_ID.match(model)
            if b and _canon_maker(b.group(1)) in KNOWN_MAKERS:
                maker = _canon_maker(b.group(1))
    maker = maker or host
    return maker, sorted({host, maker})
# Own model key (DESIGN M-20261126-CLAIMS-DOCS-BYOK, C1): the BFF adds options.billing "own-key" to the body it signs and sends
# the account's OpenRouter key in this header. The header is read only together with billing own-key.
BILLING = ("own-key",)
MODEL_KEY_HEADER = "X-Witness-Model-Key"
MODEL_KEY = re.compile(r"^[\x21-\x7e]{1,4096}$")
OBSERVE_OPTION_KEYS = {"billing"}
URL_ITEM_KEYS = {"slot", "kind", "url", "capture", "max_age"}
RECORD_ITEM_KEYS = {"slot", "kind", "id"}
OBS_ITEM_KEYS = {"slot", "kind", "id", "envelope", "key_list", "files"}
OBSERVE_KEYS = {"url", "capture", "handle", "visibility", "max_age", "wait", "options", "agent"}
# M-20261128-SIGNER-KEYS A3: agent keys
AGENT_KEY_ID = re.compile(r"^ak_[0-9a-f]{32}$")
AGENT_KEY_LIMIT = 20
AGENT_KEY_FIELDS = ("agent_key_id", "agent", "public_key", "label", "created_at", "revoked_at")
PRIVATE_KEY_MARK = "PRIVATE KEY"
AGENT_TYPE = "claim-witness"  # C1: the one witness agent type
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_AGE = 30 * DAY
KINDS = ("object", "url", "observation", "record")
RUNTIME = f"python{sys.version_info[0]}.{sys.version_info[1]}"
IMAGE_TEXT_PRICE_RULE = ("match.image-text costs one check line (the price list's check, 1 credit), like every mechanical check "
                         "over objects. Its transcription is part of the check: the models of the list it tries are not "
                         "billed apart (an eval transcription cost US$0.0001 to US$0.0007). With your own key (billing "
                         "own-key) the transcription goes on your key and the check still costs its check line, 1 credit: "
                         "your key pays for model calls only (decision 267).")
# decision 267 (no per-service free allowance, Michal 8 Dec 2026): on an own model key these lines keep their price; only model
# calls (model-run, judgment) go on the key
OWN_KEY_PAID_ITEMS = ("observation", "check", "video-download")
# decision 267: kept evidence is charged when the record is kept, kept_evidence_mb_month x MB x months
KEPT_EVIDENCE_MB = 1_000_000
KEPT_EVIDENCE_MONTH_DAYS = 30
KEPT_EVIDENCE_RULE = ("Kept evidence is charged when the record is kept, once, for the days asked (keep_evidence_days, at most "
                      "3650): kept_evidence_mb_month credits x its size in MB (1 MB = 1,000,000 bytes, rounded up) x the "
                      "months kept (30 days, rounded up). A keep without evidence, and keeping an already kept record "
                      "again, cost 0. Deleting the evidence early returns nothing.")


class WitnessError(Exception):
    """An answer that is not a record: status, an error code and a readable detail."""

    def __init__(self, status, error, detail="", headers=None):
        super().__init__(f"{status} {error}: {detail}")
        self.status, self.error, self.detail, self.headers = status, error, detail, dict(headers or {})

    def body(self):
        return {"error": self.error, "detail": self.detail}


class Config:
    def __init__(self, witness_id, attempt_key, master_key, redact_bin=None, clock=time.time, max_object_bytes=20 << 20,
                 max_body_bytes=25 << 20, default_wait=10, max_wait=60, rate_per_minute=60, workers=8, trust_list=None,
                 judge=None, price=None, judge_output_ttl=DAY,
                 fetcher=None, resolvers=None, confirm_delay_s=60, sleep=time.sleep, observation_price=None, image_digest=None, tesseract_bin=None, host_fetches_per_minute=6, observation_ttl=DAY,
                 notary=None, armarium=None, ndim_case=None, ndim_store_evidence=False, batch_interval_s=3600,
                 batch_max_leaves=100000, sealer_poll_s=30, link_base="https://evidence.onedroid.ai", operator_accounts=None,
                 embedder=None, notary_own=None, keyword_denylist=None, image_text=None, blobs=None, blob_recovery_days=7,
                 blob_keep_db_copy=False, receipts=None, seal_charge=False, apify=None, tlog=None):
        if not attempt_key or len(attempt_key) < 32:
            raise ValueError("attempt_key: at least 32 bytes")
        if not master_key or len(master_key) < 32:
            raise ValueError("master_key: at least 32 bytes")
        self.witness_id, self.attempt_key, self.master_key = witness_id, bytes(attempt_key), bytes(master_key)
        self.redact_bin, self.clock = redact_bin, clock
        self.max_object_bytes, self.max_body_bytes = int(max_object_bytes), int(max_body_bytes)
        self.default_wait, self.max_wait, self.rate_per_minute = int(default_wait), int(max_wait), int(rate_per_minute)
        self.workers = int(workers)
        self.trust_list = list(trust_list) if trust_list is not None else [witness_id]
        self.judge = judge  # a judge.Judge (the model backend), or None: judge.supports then answers 503
        self.price = judge_mod.price_list(price)  # BD3, reported with every answer; the BFF holds the credits
        self.judge_output_ttl = int(judge_output_ttl)
        self.fetcher, self.resolvers = fetcher, list(resolvers or [])
        # D125: an apify.ApifyYouTube (WITNESS_APIFY_TOKEN_FILE) downloads a YouTube video for a `capture: video`; None keeps
        # every YouTube URL method-not-applicable (youtube-needs-witness-apify-key)
        self.apify = apify
        self.confirm_delay_s, self.sleep = int(confirm_delay_s), sleep
        # One observation price: WITNESS_OBSERVATION_PRICE when set, else the price list's `observation` (BD3: 5). The
        # price list that /v1/price and /v1/methods publish carries the same number. Every fresh observation pays it: there
        # is no free allowance (decision 265, Michal's rule of 8 Dec 2026).
        if observation_price is not None:
            self.price["observation"] = int(observation_price)
        self.observation_price = self.price["observation"]
        self.image_digest, self.tesseract_bin = ocr.parse_digest(image_digest), tesseract_bin
        self.host_fetches_per_minute, self.observation_ttl = int(host_fetches_per_minute), int(observation_ttl)
        self.blobs = blobs  # P3: a blobs.BlobStore for kept observation files, or None (they stay in the database)
        # decision 246 (WITNESS_BLOB_KEEP_DB_COPY): a move keeps the database copy; reads try the store, then the database
        self.blob_keep_db_copy = bool(blob_keep_db_copy)
        # the store's soft-delete window (the infrastructure sets it; the delete answer states it, trilix's change C)
        self.blob_recovery_days = int(blob_recovery_days)
        # B3: the sealer (SPEC §7.2), the notary (a notary.NotaryClient, or None: batches close but never anchor), n-dim (an
        # ndim.ArmariumClient and the case its owners' claimant chains hang under, or None: nothing is written), and the kept-record settings
        if int(batch_interval_s) < 1 or int(batch_max_leaves) < 1:
            raise ValueError("batch_interval_s and batch_max_leaves: integers >= 1")
        self.notary, self.armarium, self.ndim_case = notary, armarium, ndim_case
        # own model key (C2): the notary client for own batches (profile WITNESS_NOTARY_OWN_PROFILE, lab-qbft only), or None:
        # own batches then close unanchored. The sealer never sends an own batch to `notary` (hash/1).
        self.notary_own = notary_own
        # D6 seal charge input (trilix 3f13d5de): a receipts.ReceiptReader (WITNESS_CHAIN_RPC), or None: landed anchors then
        # carry no receipt. The sealer adds each landed public anchor's receipt to the stored notary result.
        self.receipts = receipts
        # decision 258 (WITNESS_SEAL_CHARGE, default off): keep each claim record's account until its Base mainnet seal
        # charge is signed, sign one seal-charge statement per record, serve them at GET /v1/seal-charges
        self.seal_charge = bool(seal_charge)
        # decision 273 (trilix's option A): a tlog.RekorClient (WITNESS_REKOR_URL + WITNESS_REKOR_LOG_KEY), or None. The sealer
        # logs each PUBLIC batch's signed header in Rekor v2, best-effort: an anchor and a seal never wait for it.
        self.tlog = tlog
        if armarium is not None and not ndim_case:
            raise ValueError("ndim_case: the case the owners' chains are created under is required with an armarium client")
        self.ndim_store_evidence = bool(ndim_store_evidence)
        self.batch_interval_s, self.batch_max_leaves = int(batch_interval_s), int(batch_max_leaves)
        self.sealer_poll_s, self.link_base = float(sealer_poll_s), str(link_base)
        self.operator_accounts = list(operator_accounts or [])
        # B7: an object with embed(text) -> list of floats (search.HttpEmbedder), or None: semantic search is then unavailable
        # and hybrid search answers keyword results with a flag
        self.embedder = embedder
        # NS-4A: the operator's keyword denylist (WITNESS_KEYWORD_DENYLIST_FILE, browse.denylist_from_env): never a listed keyword
        self.keyword_denylist = set(keyword_denylist or ())
        # NS-11: match.image-text's transcriber (transcribe.Transcriber: the ordered vision-model list), or None: the method
        # then answers 503 transcriber-not-configured
        self.image_text = image_text


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))


def parse_iso(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


def image_bytes_are(media_type, data):
    """True when the bytes start as the media type says: PNG's signature, JPEG's SOI marker, WebP's RIFF....WEBP header."""
    if media_type == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if media_type == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if media_type == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def _text_ok(s, max_len):
    return (isinstance(s, str) and 0 < len(s) <= max_len and unicodedata.normalize("NFC", s) == s
            and not any(unicodedata.category(c) == "Cc" for c in s))


class Prepared:
    """A validated request: everything the job needs."""
    __slots__ = ("account", "claim", "method", "label", "evidence", "objects", "options", "agent", "agent_row", "request_sha256",
                 "auto_fp", "idem_key", "models", "given_files", "given_rows", "record_rows", "disclosure", "disclosed_texts",
                 "model_key", "tier", "selection", "writer_dropped", "too_few", "cascade_skip", "fallback")

    def __repr__(self):  # never the model key
        return f"Prepared(account={getattr(self, 'account', None)!r}, tier={getattr(self, 'tier', None)!r})"


class HostLimit:
    """At most n fetches a minute per target host (SPEC §8); a job over the limit waits for a slot."""

    def __init__(self, per_minute):
        self.per_minute, self.lock, self.hits = per_minute, threading.Lock(), {}

    def wait(self, host):
        while True:
            with self.lock:
                now = time.monotonic()
                q = [t for t in self.hits.get(host, []) if now - t < 60]
                if len(q) < self.per_minute:
                    q.append(now)
                    self.hits[host] = q
                    return
                delay = 60 - (now - q[0]) + 0.01
            time.sleep(delay)


class Ctx:
    """What one check used: the observations it rests on and how many were fresh or reused (for the price)."""

    def __init__(self):
        self.fresh, self.reused, self.relied_on = 0, 0, []
        self.judgment = None  # match.image-text (NS-11): the transcription and R1's details, for the record's body
        self.downloads = []  # D125: every Apify run this check started (apify.ApifyYouTube._charge), one price line each

    def rely(self, oid, signer, trusted):
        if all(r["id"] != oid for r in self.relied_on):
            self.relied_on.append({"id": oid, "kind": "observation", "signer": signer, "trusted": bool(trusted)})


def download_line(run):
    """D125: the price line of one Apify run: `video-download`, its credits = the run's usageTotalUsd / US$0.001 rounded up,
    cost_usd and the run id. A charge that could not be read is 0 credits with charge_read false and a note; one still moving
    when the settle time ended is the last value read, settled false."""
    line = {"item": "video-download", "credits": run["credits"], "cost_usd": run["charge_usd"], "run_id": run["run_id"]}
    if not run["charge_read"]:
        line.update(charge_read=False, note="the Apify run's charge could not be read: 0 credits")
    elif not run["settled"]:
        line.update(settled=False, note="the Apify run's charge was still changing: the last value read")
    return line


UNKNOWN_VAR = {"url": "an observation that could not be used", "fetched_at": "an unknown time", "anchor_time": "an unknown time",
               "sealed": "sealed at an unknown time"}
_OPTIONAL_PART = re.compile(r"\{( [^{}]*\{\w+\}[^{}]*)\}")


def fill_vars(method, assertion, params, vars_):
    """The variables a statement is rendered from, complete on every path (SPEC §2.4: the template filled from the claim's
    params and the observation). The claim's params are always variables: one the method (or an early path that never reached
    it) did not give is taken from `params`. A mandatory variable still unknown (what an observation that could not be used
    would have given: its url, its time) is a fixed phrase and never an empty hole in the signed sentence. Optional parts
    (a brace group that starts with a space) are left to the renderer."""
    out = {k: v for k, v in vars_.items() if v not in (None, "")}
    for k, v in params.items():
        if isinstance(v, str) and v and k not in out:
            out[k] = v
    mandatory = re.findall(r"\{(\w+)\}", _OPTIONAL_PART.sub("", method.templates[bool(assertion)]))
    for name in mandatory:
        out.setdefault(name, UNKNOWN_VAR.get(name, "an unknown " + name.replace("_", " ")))
    return out


class Untrusted(Exception):
    def __init__(self, reason, vars_=None):
        super().__init__(reason)
        self.reason, self.vars = reason, dict(vars_ or {})


class RateLimit:
    def __init__(self, per_minute):
        self.per_minute, self.lock, self.hits = per_minute, threading.Lock(), {}

    def check(self, account):
        now = time.monotonic()
        with self.lock:
            q = [t for t in self.hits.get(account, []) if now - t < 60]
            if len(q) >= self.per_minute:
                self.hits[account] = q
                raise WitnessError(429, "rate-limited", f"at most {self.per_minute} checks a minute per account",
                                   {"Retry-After": str(max(1, int(60 - (now - q[0])) + 1))})
            q.append(now)
            self.hits[account] = q


LARGE_FILE_BUSY, BUSY_RETRY_S = "large-file-busy", 5  # decision 280; Indie reads "retry after N s" in the detail


class Witness:
    def __init__(self, storage, signer, config):
        self.storage, self.signer, self.cfg = storage, signer, config
        storage.blobs = config.blobs  # P3: the storage reads and moves kept files through it
        storage.keep_db_copy = config.blob_keep_db_copy  # decision 246
        self.last_blob_sweep, self.blob_sweep_lock = None, threading.Lock()
        self.screener = screen.Screener(config.redact_bin)
        self.rate = RateLimit(config.rate_per_minute)
        self.attempt_lock = threading.Lock()
        self.events = {}
        self.events_lock = threading.Lock()
        self.metrics = metrics_mod.Metrics()  # decision 283
        for reader in (config.judge, config.image_text):
            if getattr(reader, "backend", None) is not None:
                reader.backend.on_call = self.metrics.model_call
        self.slots = threading.BoundedSemaphore(config.workers)
        self.guard = guarded.Guard()  # decision 280: large evidence is read in a process of its own
        self.last_purge = None
        self.host_limit = HostLimit(config.host_fetches_per_minute)
        self.agent_key_lock = threading.Lock()  # A3: the 20-active count and the insert, one registration at a time
        self.rotate_lock = threading.Lock()  # C4: a rotation and its receipt, one at a time in this process
        self.lookup_key = hmac.new(config.master_key, b"claim-witness/observation-lookup/1", hashlib.sha256).digest()
        from .records import Records  # B3; imported here: records.py imports WitnessError from this module
        from .sealer import Sealer
        from .graph import Graph  # B7
        from .search import Search
        from .browse import Browse  # NS-4A
        self.records = Records(self)
        self.graph = Graph(self)
        self.search = Search(self)
        self.browse = Browse(self)
        self.sealer = Sealer(self)

    def now(self):
        return int(self.cfg.clock())

    # ------------------------------------------------------------------------------------------------------- read routes

    def health(self):
        try:
            info = self.signer.info()
            return True, {"ok": True, "service": "claim-witness", "witness_id": self.cfg.witness_id, "key_id": info["key_id"],
                          "key_list_seq": info["key_list_seq"]}
        except (signer_mod.SignerUnavailable, signer_mod.Refused, OSError, KeyError) as e:
            return False, {"ok": False, "service": "claim-witness", "detail": f"signer: {type(e).__name__}"}

    def methods_registry(self):
        code = tarball.methods_code_sha256()
        out = []
        for m in methods.METHODS.values():
            entry = {"id": m.id, "major": m.major, "version": m.version, "code_sha256": self._code_of(m)[0],
                     "runtime": self._code_of(m)[1], "mechanical": m.mechanical, "pure": m.pure, "determinism": m.determinism,
                     "params_schema": m.params_schema, "slots": {k: list(v) for k, v in m.slots.items()},
                     "slot_counts": {k: list(v) for k, v in m.slot_counts.items()},
                     "templates": {"true": m.templates[True], "false": m.templates[False]},
                     "findings": dict(m.findings), "limits": m.limits}
            if m.thresholds:
                entry["thresholds"] = dict(m.thresholds)
            if m.id == "judge.supports":
                entry.update(prompt_sha256=judge_supports.prompt_sha256(), max_input_tokens=judge_supports.MAX_INPUT_TOKENS,
                             served=self.cfg.judge is not None,
                             second_question_prompt_sha256=judge_supports.prompt_sha256(second_question=True),
                             check_model=self.cfg.judge.check_model.id
                             if self.cfg.judge is not None and self.cfg.judge.check_model is not None else None,
                             exception_prompt_sha256=judge_supports.exception_prompt_sha256(),
                             # 1.16.0 (D135): the plain check's prompt (claim words) and the model that must agree
                             exception_words_prompt_sha256=judge_supports.exception_words_prompt_sha256(),
                             agree_model=getattr(self.cfg.judge, "agree_model", None).id
                             if self.cfg.judge is not None and getattr(self.cfg.judge, "agree_model", None) is not None
                             else None,
                             # 1.4.0 (D122 PR 2): the cascade's models (null when not configured) and its prompts
                             cascade=self.cfg.judge.cascade_ids() if self.cfg.judge is not None else None,
                             stage_prompt_sha256=judge_supports.stage_prompt_sha256(),
                             others_prompt_sha256=judge_supports.others_prompt_sha256(),
                             shows_prompt_sha256=judge_supports.shows_prompt_sha256(),
                             # 1.6.0: the time limit of one call (WITNESS_JUDGE_DEADLINE_S; null when not configured)
                             deadline_s=getattr(self.cfg.judge, "deadline_s", None) if self.cfg.judge is not None else None)
            if m.id == "match.image-text":
                entry.update(prompt_sha256=match_image_text.PROMPT_SHA256, rule=match_image_text.RULE,
                             models=self._image_text_models(), served=self.cfg.image_text is not None,
                             media_types=list(match_image_text.MEDIA_TYPES))
            out.append(entry)
        return {"library": {"version": tarball.library_version(), "tarball": tarball.tarball_name(), "code_sha256": code,
                            "runtime": RUNTIME, "canonicaliser": "canon/1"},
                "methods": out, "models": self._public_models(), "price": dict(self.cfg.price),
                "observations": {"price": self.cfg.observation_price}}

    def _public_models(self):
        return judge_mod.public_models(self.cfg.judge.models, self.cfg.price) if self.cfg.judge is not None else []

    def _image_text_models(self):
        return self.cfg.image_text.public_models() if self.cfg.image_text is not None else []

    def price_view(self):
        """GET /v1/price (BD3): the provisional price list in credits (`observation`: what every fresh observation costs) and
        the model list with each run's price; match.image-text's price and its transcriber list (NS-11)."""
        image_text = {"method": "match.image-text", "credits": self.cfg.price["check"], "rule": IMAGE_TEXT_PRICE_RULE,
                      "models": self._image_text_models()}
        return dict(self.cfg.price, models=self._public_models(), image_text=image_text,
                    listed_models=judge_mod.listed_terms(), unlisted_models=judge_mod.unlisted_terms(),
                    seal=judge_mod.seal_rule(self.cfg.seal_charge), video_download=self.video_download_terms(),
                    kept_evidence={"credits_per_mb_month": self.cfg.price["kept_evidence_mb_month"], "mb_bytes": KEPT_EVIDENCE_MB,
                                   "month_days": KEPT_EVIDENCE_MONTH_DAYS, "rule": KEPT_EVIDENCE_RULE},
                    note="Prices are provisional (DECISIONS BD3). The witness reports a price with each answer; the BFF holds "
                         "and settles the credits.")

    def video_download_terms(self):
        """D125: what a YouTube video costs on top of its observation. served false: no Apify key, a YouTube video is
        method-not-applicable."""
        if self.cfg.apify is None:
            return {"served": False, "rule": "A YouTube video cannot be watched: the witness has no Apify key."}
        return {"served": True, "actor": self.cfg.apify.actor, "max_total_charge_usd": float(self.cfg.apify.max_charge_usd),
                "rule": "A YouTube video is downloaded through Apify. On top of the observation, the answer has a "
                        "video-download line: what the Apify run cost, 1 credit per US$0.001, rounded up (at most "
                        f"US${self.cfg.apify.max_charge_usd} a video). Reusing an observation starts no run."}

    def models_view(self):
        """GET /v1/models (WM-1, public): the ranked model list, rank 1 first, with each run's price and rank note, and the
        rules for naming them (options.models) or any other OpenRouter model."""
        return {"models": self._public_models(), "served": self.cfg.judge is not None, "selection": judge_mod.SHAPES,
                "listed": judge_mod.listed_terms(), "unlisted": judge_mod.unlisted_terms(),
                "seal": judge_mod.seal_rule(self.cfg.seal_charge)}

    def _ocr(self):
        return ocr.Ocr(self.cfg.tesseract_bin)

    def _code_of(self, m):
        """(code_sha256, runtime): the methods tarball for pure methods, the image digest for match.screenshot (§9.4)."""
        if m.pure:
            return tarball.methods_code_sha256(), RUNTIME
        ver = self._ocr().version() if self.cfg.tesseract_bin else None
        return self.cfg.image_digest, f"{RUNTIME}+tesseract-{ver or 'unknown'}"

    def well_known(self):
        latest = self.storage.latest_key_list()
        if latest is None:
            raise WitnessError(503, "no-key-list", "the witness has no key list yet")
        pred = json.loads(base64.b64decode(latest["envelope"]["payload"]))["predicate"]
        return {"witness_id": self.cfg.witness_id, "key_list_seq": latest["seq"], "key_list": latest["envelope"],
                "key_list_sha256": latest["sha256"], "batch_interval_s": self.cfg.batch_interval_s,
                "sealers": pred.get("sealers", []), "trust_list": list(self.cfg.trust_list),
                "seal": {"profile": getattr(self.cfg.notary, "profile", None) or "hash/1", "notary": self.cfg.notary is not None, "batch_max_leaves": self.cfg.batch_max_leaves,
                         "leaf": "H(0x00 || payload)", "tree": "RFC 9162 section 2.1",
                         "over": "sha256:H(canonical signed batch header)"},
                "ndim": {"configured": self.cfg.armarium is not None, "store_evidence": self.cfg.ndim_store_evidence}}

    def key_list(self, seq):
        env = self.storage.get_key_list(seq)
        if env is None:
            raise WitnessError(404, "not-found", f"no key list {seq}")
        return env

    # ------------------------------------------------------------------------------------------------------- agent keys

    @staticmethod
    def _refuse_private_key(*texts):
        """A1: text holding "PRIVATE KEY" is refused wherever it can be typed: the platform never takes a private key."""
        for t in texts:
            if isinstance(t, str) and PRIVATE_KEY_MARK in t.upper():
                raise WitnessError(422, "private-key-pasted", "this looks like a private key: give the PUBLIC key (the .pub line, "
                                                              "or its 32 bytes in base64); keep the private key with the agent")

    def register_agent_key(self, account, body):
        """POST /v1/agent-keys {public_key, label?} (A3): the ids are H(account | key) as before, so registering the same key
        again answers the same ids and changes nothing (not the label, not a revocation). At most 20 active keys per account.
        The receipt (agent-key-register) is signed before the key is stored (B2)."""
        if isinstance(body, dict):
            self._refuse_private_key(body.get("public_key"), body.get("label"))
        if not isinstance(body, dict) or "public_key" not in body or set(body) - {"public_key", "label"} \
                or not isinstance(body["public_key"], str):
            raise WitnessError(400, "invalid-request", "send {\"public_key\": standard base64 of the raw 32-byte Ed25519 key, "
                                                       "\"label\"?: 1-64 printable characters}")
        label = body.get("label")
        if label is not None and not (isinstance(label, str) and 1 <= len(label) <= 64 and label.isprintable()):
            raise WitnessError(400, "invalid-request", "label: 1 to 64 printable characters (no line breaks or tabs), or absent")
        try:
            pub = base64.b64decode(body["public_key"], validate=True)
        except (binascii.Error, ValueError):
            pub = b""
        if len(pub) != 32:
            raise WitnessError(400, "invalid-public-key", "public_key: standard base64 of the raw 32-byte Ed25519 key")
        tag = account.encode("utf-8") + b"|" + pub
        row = {"agent_key_id": "ak_" + hashlib.sha256(b"claim-witness/agent-key/1|" + tag).hexdigest()[:32],
               "account": account, "agent": "agt_" + hashlib.sha256(b"claim-witness/agent/1|" + tag).hexdigest()[:24],
               "public_key": base64.b64encode(pub).decode("ascii"), "created_at": self.now(), "label": label}
        with self.agent_key_lock:
            got = self.storage.get_agent_key(row["agent_key_id"])
            if got is None:
                active = [r for r in self.storage.agent_keys_of(account) if r.get("revoked_at") is None]
                if len(active) >= AGENT_KEY_LIMIT:
                    raise WitnessError(409, "agent-key-limit", f"an account has at most {AGENT_KEY_LIMIT} active agent keys: "
                                                               "revoke one first")
            self.receipted("agent-key-register", row["agent_key_id"], account, None,
                           "already-registered" if got is not None else "registered", "agent-key", row["agent_key_id"],
                           lambda: None if got is not None else self.storage.add_agent_key(row))
        got = self.storage.get_agent_key(row["agent_key_id"])
        return {"agent_key_id": got["agent_key_id"], "agent": got["agent"]}

    @staticmethod
    def _key_view(r, private=True):
        out = {"agent_key_id": r["agent_key_id"], "agent": r["agent"], "public_key": r["public_key"], "label": r.get("label"),
               "created_at": iso(r["created_at"]), "revoked_at": iso(r["revoked_at"]) if r.get("revoked_at") is not None else None}
        if not private:
            out.pop("label")
        return out

    def list_agent_keys(self, account):
        """GET /v1/agent-keys: the caller's own keys, newest first, revoked included, and the witness id an agent signs for
        (SPEC A6: an MCP-only agent learns it here)."""
        return {"witness_id": self.cfg.witness_id, "keys": [self._key_view(r) for r in self.storage.agent_keys_of(account)]}

    def _own_key(self, account, agent_key_id):
        r = self.storage.get_agent_key(agent_key_id) if isinstance(agent_key_id, str) and AGENT_KEY_ID.match(agent_key_id) else None
        if r is None or not hmac.compare_digest(r["account"], account or ""):
            raise WitnessError(404, "not-found", "no agent key with this id for this account")
        return r

    def agent_key_view(self, agent_key_id):
        """GET /v1/agent-keys/{id} (open): what any verifier needs; no account, no label."""
        r = self.storage.get_agent_key(agent_key_id) if isinstance(agent_key_id, str) and AGENT_KEY_ID.match(agent_key_id) else None
        if r is None:
            raise WitnessError(404, "not-found", "no agent key with this id")
        return self._key_view(r, private=False)

    def revoke_agent_key(self, account, agent_key_id, body):
        """POST /v1/agent-keys/{id}/revoke {reason?} (A3): owner only (404 otherwise), idempotent. The reason is not stored.
        New signatures by the key are refused from now on; what it signed before stays valid."""
        r = self._own_key(account, agent_key_id)
        body = body if body is not None else {}
        if not isinstance(body, dict) or set(body) - {"reason"} or not isinstance(body.get("reason", ""), str) \
                or len(body.get("reason", "")) > 500:
            raise WitnessError(422, "invalid-request", "a revoke is {reason?: text up to 500 characters}; the reason is not stored")
        self._refuse_private_key(body.get("reason"))
        already = r.get("revoked_at") is not None
        now = self.now()
        self.receipted("agent-key-revoke", agent_key_id, account, None, "already-revoked" if already else "revoked", "agent-key",
                       agent_key_id, lambda: None if already else self.storage.revoke_agent_key(agent_key_id, now))
        return self._key_view(self.storage.get_agent_key(agent_key_id))

    def agent_key_actions(self, account, agent_key_id):
        """GET /v1/agent-keys/{id}/actions: the key's register and revoke receipts, oldest first, to its owner only."""
        self._own_key(account, agent_key_id)
        return {"actions": self.storage.action_receipts("agent-key", agent_key_id)}

    # ------------------------------------------------------------------------------------------------------- agent blocks (A4)

    def agent_from(self, body_agent, header):
        """The agent block of a request: the JSON body field `agent` or the X-OneDroid-Agent header (never both), checked for
        shape; None when neither is sent (today's behaviour)."""
        if header is not None:
            if body_agent is not None:
                raise WitnessError(400, "invalid-agent", "send the agent block in the body field `agent` or in the "
                                                         "X-OneDroid-Agent header, not both")
            try:
                body_agent = actions.decode_header(header)
            except ValueError as e:
                raise WitnessError(400, "invalid-agent", str(e)) from None
        return self._agent_block(body_agent)

    def no_agent(self, header, action):
        """Actions the agent block does not cover (unlist, agent-key register and revoke, witness-key rotate): a header is
        refused rather than silently dropped."""
        if header is not None:
            raise WitnessError(400, "invalid-agent", f"{action} takes no agent block (SPEC A4 lists the actions an agent signs)")

    def _verify_agent(self, account, block, msg, now):
        """The checks of every agent block, in order: the key is this account's (403 agent-key-not-yours) and not revoked (403
        agent-key-revoked), agent_time within AGENT_SKEW (401 stale-agent-time), the signature over msg (401
        bad-agent-signature), the nonce unused for 24 h in the one nonce table (401 nonce-reused, consumed here)."""
        row = self.storage.get_agent_key(block["agent_key_id"])
        if row is None or not hmac.compare_digest(row["account"], account):
            raise WitnessError(403, "agent-key-not-yours", "the agent key is not registered for this account")
        if row.get("revoked_at") is not None:
            raise WitnessError(403, "agent-key-revoked", f"the agent key was revoked at {iso(row['revoked_at'])}: its new "
                                                         "signatures are refused (what it signed before stays valid)")
        try:
            t = parse_iso(block["agent_time"])
        except ValueError:
            raise WitnessError(400, "invalid-agent", "agent.agent_time is not a time") from None
        if abs(now - t) > AGENT_SKEW:
            raise WitnessError(401, "stale-agent-time", f"agent_time is more than {AGENT_SKEW} s from the witness's clock")
        pub = base64.b64decode(row["public_key"])
        if not crypto.ed25519_verify(pub, base64.b64decode(block["agent_sig"]), msg):
            raise WitnessError(401, "bad-agent-signature", "agent_sig does not verify with the registered key")
        if not self.storage.use_nonce(block["agent_key_id"], block["nonce"], at=now, window=NONCE_WINDOW):
            raise WitnessError(401, "nonce-reused", "this nonce was used in the last 24 h")
        return row

    def check_action_agent(self, account, block, action, target):
        """A4 v2: verify an action's agent block over JCS {"v": 2, witness_id, action, target, nonce, agent_time}; the
        receipt's agent object, or None without a block."""
        if block is None:
            return None
        msg = actions.agent_message_v2(self.cfg.witness_id, action, target, block["nonce"], block["agent_time"])
        row = self._verify_agent(account, block, msg, self.now())
        return {"agent": row["agent"], "agent_key_id": block["agent_key_id"], "agent_sig": block["agent_sig"],
                "nonce": block["nonce"], "agent_time": block["agent_time"]}

    # ------------------------------------------------------------------------------------------------------- receipts (B)

    def sign_receipt(self, action, target, account, agent, result):
        """B1: the signed receipt of one action, appended to the signing log with its leaf (sealed in batches like the rest)."""
        info = self.signer.info()
        stmt = actions.receipt_statement(action, target, account, agent, iso(self.now()), result,
                                         {"id": self.cfg.witness_id, "key_id": info["key_id"], "key_list_seq": info["key_list_seq"]})
        return self.signer.sign(ACTION_TYPE, stmt)["envelope"]

    def store_receipt(self, env, action, subject_kind, subject):
        try:  # the receipt is in the signing log already; a failure here only loses the /actions row
            self.storage.add_action_receipt({"receipt_id": ids.record_id(dsse.payload_bytes(env)), "action": action,
                                             "subject_kind": subject_kind, "subject": subject, "envelope": env, "at": self.now()})
        except Exception as e:  # noqa: BLE001
            print(f"receipts: {action} receipt for {subject[:16]} not stored ({type(e).__name__})", flush=True)

    def receipted(self, action, target, account, agent, result, subject_kind, subject, commit):
        """B2: sign the receipt first, then commit. A signer that cannot sign refuses the action (503, nothing done). When the
        commit raises, the first receipt stays (signing log and /actions) and a second receipt for the same action and target,
        result "not-committed" and no agent, says that it was not done; the answer is 500 commit-failed."""
        try:
            env = self.sign_receipt(action, target, account, agent, result)
        except (signer_mod.SignerUnavailable, signer_mod.Refused) as e:
            raise WitnessError(503, "signer-unavailable", f"the action's receipt cannot be signed ({type(e).__name__}); "
                                                          "nothing was done") from None
        try:
            out = commit()
        except WitnessError:
            raise
        except Exception as e:  # noqa: BLE001
            self.store_receipt(env, action, subject_kind, subject)
            try:
                self.store_receipt(self.sign_receipt(action, target, account, None, "not-committed"), action, subject_kind, subject)
            except Exception:  # noqa: BLE001 - the signer is gone too: the first receipt stays, the 500 says what happened
                pass
            raise WitnessError(500, "commit-failed", f"{action} was not committed ({type(e).__name__}); its receipt says "
                                                     "\"not-committed\"") from None
        self.store_receipt(env, action, subject_kind, subject)
        return out

    # ------------------------------------------------------------------------------------------------------- witness keys (C4)

    def seal_charges_view(self, account, after, limit):
        """Decision 258: GET /v1/seal-charges (operator accounts only): the signed seal-charge statements after `after`, oldest
        first, at most `limit` (1-500). `next` is the last seq answered (or `after` when none)."""
        self._operator(account)
        items = self.storage.seal_charges(after, limit)
        return {"items": items, "next": items[-1]["seq"] if items else after}

    def _operator(self, account):
        if account not in (self.cfg.operator_accounts or ()):
            raise WitnessError(403, "not-operator", "only an operator account (WITNESS_OPERATOR_ACCOUNTS) manages witness keys")

    def _witness_keys(self):
        latest = self.storage.latest_key_list()
        if latest is None:
            raise WitnessError(503, "no-key-list", "the witness has no key list yet")
        pred = json.loads(dsse.payload_bytes(latest["envelope"]))["predicate"]
        cur = signer_mod.current_key_entry(pred)
        return {"agent_types": [{"type": AGENT_TYPE, "witness_id": self.cfg.witness_id,
                                 "current_key_id": cur["key_id"] if cur else None, "key_list_seq": pred["seq"],
                                 "keys": pred["keys"]}]}

    def witness_keys_view(self, account):
        """GET /v1/admin/witness-keys (C4), operator accounts only."""
        self._operator(account)
        return self._witness_keys()

    def rotate_witness_key(self, account, body):
        """POST /v1/admin/witness-keys/rotate {reason?, revoke?, sealers?} (C4; sealers W-9): the signer makes and switches to a new key (C2); the
        answer is the GET view plus the new key list envelope and the witness-key-rotate receipt, signed by the NEW key. The
        receipt follows the rotation (it needs the new key), so this action is the one B2 order cannot apply to. One rotation
        at a time here; the signer's lock and the key list's primary key keep two rotations from sharing a seq anywhere."""
        self._operator(account)
        body = body if body is not None else {}
        if not isinstance(body, dict) or set(body) - {"reason", "revoke", "sealers"}:
            raise WitnessError(422, "invalid-request", "a rotation is {reason?: text up to 500 characters, revoke?: true|false, "
                                                       "sealers?: [{chain, address, valid_from, valid_to}]}")
        reason, revoke = body.get("reason"), body.get("revoke", False)
        if reason is not None and not (isinstance(reason, str) and 1 <= len(reason) <= 500):
            raise WitnessError(422, "invalid-request", "reason: 1 to 500 characters")
        if not isinstance(revoke, bool):
            raise WitnessError(422, "invalid-request", "revoke: true or false")
        self._refuse_private_key(reason)
        sealers = body.get("sealers")
        if sealers is not None:  # W-9: checked here so a bad list is a 422, not a signer refusal
            try:
                sealers = signer_mod.check_sealers(sealers)
            except signer_mod.Refused as e:
                raise WitnessError(422, "invalid-request", str(e)) from None
        with self.rotate_lock:
            try:
                got = self.signer.rotate(reason, revoke, sealers) if sealers is not None else self.signer.rotate(reason, revoke)
            except signer_mod.Refused as e:
                if "not configured" in str(e):
                    raise WitnessError(503, "rotation-not-configured", str(e)) from None
                raise WitnessError(409, "rotation-refused", str(e)) from None
            except signer_mod.SignerUnavailable as e:
                raise WitnessError(503, "signer-unavailable", f"the signer did not rotate ({e})") from None
            result = f"key list {got['key_list_seq']}" + (f", {got['previous_key_id']} revoked" if revoke else
                                                          f", {got['previous_key_id']} ended")
            env = self.sign_receipt("witness-key-rotate", got["key_id"], account, None, result)
            self.store_receipt(env, "witness-key-rotate", "witness-key", self.cfg.witness_id)
        out = self._witness_keys()
        out.update(key_list=got["key_list"], receipt=env)
        return out

    # ------------------------------------------------------------------------------------------------------- jobs

    def purge(self):
        now = self.now()
        self.storage.purge(jobs_before=now - JOB_TTL, nonces_before=now - NONCE_WINDOW, attempts_before=now - ATTEMPT_WINDOW,
                           outputs_expired_at=now, observations_before=now - self.cfg.observation_ttl)
        self.records.purge(now)
        self.last_purge = now

    def _maybe_purge(self):
        if self.last_purge is None or self.now() - self.last_purge >= 60:
            self.purge()
        if self.cfg.blobs is not None and (self.last_blob_sweep is None or self.now() - self.last_blob_sweep >= 3600):
            self.last_blob_sweep = self.now()
            threading.Thread(target=self._blob_sweep_quietly, daemon=True, name="blob-sweep").start()

    def _blob_sweep_quietly(self):
        try:
            out = self.blob_sweep()
            if out["moved"] or out["orphans_deleted"]:
                print(f"blob sweep: moved {out['moved']} kept observation(s), deleted {out['orphans_deleted']} orphan blob(s)",
                      flush=True)
        except Exception as e:
            print(f"blob sweep failed ({type(e).__name__}); the next one retries", flush=True)

    def blob_sweep(self):
        """P3: move kept observations' files still in the database to the blob store, then delete blobs no row names.
        Runs at start, then at most hourly from request traffic; one at a time."""
        if self.cfg.blobs is None:
            return {"state": "not-configured", "moved": 0, "orphans_deleted": 0}
        with self.blob_sweep_lock:
            moved = self.storage.sweep_kept_to_blobs()
            orphans = self.storage.sweep_blob_orphans(self.now())
        return dict(state="ok", moved=moved, **orphans)

    def _answer_of(self, job):
        out = json.loads(crypto.open_box(self.cfg.master_key, job["id"], job["answer"]))
        if isinstance(out, dict):
            out.setdefault("anchoring", "public")  # an answer stored before own model key (C1) is a public one
        return out

    def job_view(self, account, job_id):
        job = self.storage.get_job(job_id) if isinstance(job_id, str) and len(job_id) <= 64 else None
        if job is None or job["account"] != account or job["created_at"] < self.now() - JOB_TTL:
            raise WitnessError(404, "not-found", "no such job")
        out = {"job_id": job["id"], "state": job["state"]}
        if job["state"] == "done":
            out["answer"] = self._answer_of(job)
        elif job["state"] == "failed":
            out["http_status"] = job["http_status"]
            out["error"] = job["error"]
        return out

    def _finished(self, job):
        """(status, body) of a finished job as POST /v1/witness answers it."""
        if job["state"] == "done":
            return 200, self._answer_of(job)
        return job["http_status"] or 500, job["error"] or {"error": "failed", "detail": ""}

    # ------------------------------------------------------------------------------------------------------- POST /v1/witness

    def submit(self, account, body, parts=None, idem_key=None, model_key=None, agent_header=None):
        """(status, body, headers) for one POST /v1/witness. `model_key` is the X-Witness-Model-Key header as sent (own model
        key, C1): used only with options.billing own-key, never stored, logged or echoed. `agent_header` is X-OneDroid-Agent
        (A4): the same block as the body field `agent` (never both), signed over the unchanged v1 message."""
        if not isinstance(body, dict):
            raise WitnessError(400, "malformed", "the request is a JSON object")
        if agent_header is not None:  # the header's block is taken as the body field, so idempotency sees it the same way
            body = dict(body, agent=self.agent_from(body.get("agent"), agent_header))
        self._maybe_purge()
        self.rate.check(account)
        now = self.now()
        if idem_key is not None and not IDEM_KEY.match(idem_key):
            raise WitnessError(400, "invalid-idempotency-key", "Idempotency-Key: 1 to 128 printable ASCII characters")
        req_sha = self._request_sha256(body)
        if idem_key is not None:
            job = self.storage.find_job_by_idem(account, idem_key, since=now - IDEM_WINDOW)
            if job is not None:
                if job["request_sha256"] != req_sha:
                    raise WitnessError(409, "idempotency-conflict", "this Idempotency-Key was used with a different request")
                return self._respond(job["id"], self._wait_of(body))
        p = self.prepare(account, body, parts or {})
        p.request_sha256, p.idem_key = req_sha, idem_key
        p.model_key = self._model_key(p.options["billing"], model_key)
        p.tier = "own" if p.options["billing"] == "own-key" else "public"
        self._resolve_ids(p)
        self._resolve_records(p)
        if p.options["visibility"] == "public":
            self._screen(p, statement=None)
        self._require_services(p)
        if p.agent is not None:
            self._check_agent(p, now)
        if p.auto_fp is not None:
            prev = self.storage.find_job_by_auto(account, p.auto_fp, since=now - IDEM_WINDOW)
            if prev is not None:
                # The replay marker: the same record, marked as a replay, at price 0. The BFF charges a record once, so
                # the first answer's price would misreport this one. The price is not signed; the envelope is unchanged.
                replay = self._answer_of(prev)
                replay["replayed"] = True
                price = {"credits": 0, "lines": []}
                if (replay.get("price") or {}).get("billing"):
                    price["billing"] = replay["price"]["billing"]  # an own-key record stays marked as one
                replay["price"] = price
                if idem_key is not None:
                    jid = self._new_job(p, now, state="done", record_id=prev.get("record_id"), plain=replay)
                    return self._respond(jid, 0)
                return 200, replay, {}
        jid = self._new_job(p, now)
        ev = threading.Event()
        with self.events_lock:
            self.events[jid] = ev
        threading.Thread(target=self._run_job, args=(jid, lambda: self._witness_or_free(p)), daemon=True, name=f"job-{jid[:8]}").start()
        return self._respond(jid, p.options["wait"])

    def _wait_of(self, body):
        w = (body.get("options") or {}).get("wait", self.cfg.default_wait) if isinstance(body.get("options"), dict) else 0
        return min(w, self.cfg.max_wait) if isinstance(w, int) and not isinstance(w, bool) and w >= 0 else self.cfg.default_wait

    def _respond(self, jid, wait):
        with self.events_lock:
            ev = self.events.get(jid)
        if ev is not None and wait > 0:
            ev.wait(wait)
        job = self.storage.get_job(jid)
        if job is not None and job["state"] in ("done", "failed"):
            status, out = self._finished(job)
            return status, out, {"Retry-After": str(BUSY_RETRY_S)} if out.get("error") == LARGE_FILE_BUSY else {}
        return 202, {"job_id": jid, "state": job["state"] if job else "queued"}, {"Location": f"/v1/jobs/{jid}"}

    def _new_job(self, p, now, state="queued", answer=None, answer_ctx=None, record_id=None, plain=None):
        jid = uuid.uuid4().hex
        if plain is not None:  # an answer object, sealed under this job's id
            answer = crypto.seal_box(self.cfg.master_key, jid, json.dumps(plain, ensure_ascii=False).encode("utf-8"))
        elif answer is not None and answer_ctx != jid:
            answer = crypto.seal_box(self.cfg.master_key, jid, crypto.open_box(self.cfg.master_key, answer_ctx, answer))
        try:
            self.storage.create_job({"id": jid, "account": p.account, "state": state, "created_at": now, "idem_key": p.idem_key,
                                     "request_sha256": p.request_sha256, "auto_fp": p.auto_fp,
                                     "http_status": 200 if state == "done" else None, "answer": answer, "error": None,
                                     "record_id": record_id})
        except Conflict:  # a uuid4 collision
            raise WitnessError(500, "internal", "job id collision") from None
        return jid

    def _run_job(self, jid, work):
        try:
            with self.slots:
                self.storage.update_job(jid, state="running")
                try:
                    answer = work()
                except WitnessError as e:
                    # busy (decision 280) is no answer to the request: its Idempotency-Key is free for the same request again
                    free = {"idem_key": None} if e.error == LARGE_FILE_BUSY else {}
                    self.metrics.job_failed(e.status)
                    self.storage.update_job(jid, state="failed", http_status=e.status, error=e.body(), **free)
                    return
                except (signer_mod.SignerUnavailable, signer_mod.Refused) as e:
                    self.metrics.job_failed(503)
                    self.storage.update_job(jid, state="failed", http_status=503,
                                            error={"error": "signer-unavailable", "detail": type(e).__name__})
                    return
                except Exception as e:  # noqa: BLE001 - a job never dies silently
                    self.metrics.job_failed(500)
                    self.storage.update_job(jid, state="failed", http_status=500,
                                            error={"error": "internal", "detail": type(e).__name__})
                    return
                blob = crypto.seal_box(self.cfg.master_key, jid, json.dumps(answer, ensure_ascii=False).encode("utf-8"))
                self.storage.update_job(jid, state="done", http_status=200, answer=blob, record_id=answer.get("record_id"))
        finally:
            with self.events_lock:
                ev = self.events.pop(jid, None)
            if ev is not None:
                ev.set()

    # ------------------------------------------------------------------------------------------------------- the check

    def _witness_or_free(self, p):
        """_witness; a busy answer (decision 280) leaves the agent's nonce unused too, so the same signed request can come again."""
        try:
            return self._witness(p)
        except WitnessError as e:
            if e.error == LARGE_FILE_BUSY and p.agent is not None:
                self.storage.free_nonce(p.agent["agent_key_id"], p.agent["nonce"])
            raise

    def _witness(self, p):
        m = p.method
        ctx = Ctx()
        judgment, model_runs, raw_outputs = None, [], []
        if m.mechanical:
            res, rec_evidence = self._evaluate(p, ctx)
            judgment = ctx.judgment  # None for every mechanical method but match.image-text (its transcription, NS-11)
        else:  # judge.supports (§5): the model calls happen here, before the attempt lock and the signer
            res, rec_evidence, judgment, model_runs, raw_outputs = self._judge(p, ctx)
        # one signing path for every outcome, so every path (a finding, a refusal before the method ran, evidence that could
        # not be trusted) renders from the claim's params plus what the observation gave, never from a partial set (SPEC §2.4)
        statement = m.render(p.claim["assertion"], fill_vars(m, p.claim["assertion"], p.claim["params"], res.vars))
        public = p.options["visibility"] == "public"
        if public:
            self._screen(p, statement=statement)
        info = self.signer.info()
        now = self.now()
        submitter = {"account": p.account}
        if p.agent is not None:
            submitter.update(agent=p.agent_row["agent"], agent_key_id=p.agent["agent_key_id"], agent_sig=p.agent["agent_sig"],
                             nonce=p.agent["nonce"], agent_time=p.agent["agent_time"])
        if m.mechanical:
            options_used = {"accept_untrusted": p.options["accept_untrusted"], "allow_provider": p.options["allow_provider"],
                            "panel": p.options["panel"]}
        elif p.options["cascade"]:  # 1.4.0 (D122 PR 2): the cascade fixes its models (judgment.cascade names them)
            options_used = {"accept_untrusted": p.options["accept_untrusted"], "allow_provider": p.options["allow_provider"],
                            "cascade": True}
            if p.options["writer"] is not None:
                options_used["writer"] = dict(p.options["writer"])
            if p.options["claim_source"] is not None:
                options_used["claim_source"] = dict(p.options["claim_source"])
        else:  # BD2 replaces §5.6's panel: the record says how many models ran and how many had to agree
            # WM-3: the shape used and the resolved ids. options_used is in the public part of a private record too, and a
            # private record names its models in the body only (§2.6), so there the ids are left out and only their number kept
            used = dict(p.models)
            if not public:
                model_ids = used.pop("ids", [])
                if used["shape"] == "ids":
                    used["count"] = len(model_ids)
            options_used = {"accept_untrusted": p.options["accept_untrusted"], "allow_provider": p.options["allow_provider"],
                            "models": used}
            if p.options["second_question"]:  # 1.2.0: only when asked, so a plain check's record is as before
                options_used["second_question"] = True
            if p.options["screenshot"]:  # 1.8.0: only when asked
                options_used["screenshot"] = True
            if p.options["writer"] is not None:  # W1b: only when stated
                options_used["writer"] = dict(p.options["writer"])
            if p.options["claim_source"] is not None:  # 1.3.0 (D122): only when stated
                options_used["claim_source"] = dict(p.options["claim_source"])
        objs = [e["sha256"] for e in p.evidence if e["kind"] == "object"] + [e["id"] for e in p.evidence if e["kind"] in ("observation", "record")]
        urls = [e["url"] for e in p.evidence if e["kind"] == "url"]
        tag = attempts.attempt_tag(self.cfg.attempt_key, p.claim, objs, urls, m.id, p.account)
        code, runtime = self._code_of(m)
        with self.attempt_lock:
            prior = self.storage.count_attempts(tag, since=now - ATTEMPT_WINDOW)
            pred = record.public_predicate(
                p.claim, statement, rec_evidence, {"id": m.id, "version": m.version, "code_sha256": code, "runtime": runtime},
                res.finding, res.reason, res.detail, m.limits, attempts.attempt_field(prior), submitter, options_used, iso(now),
                {"id": self.cfg.witness_id, "key_id": info["key_id"], "key_list_seq": info["key_list_seq"]}, judgment=judgment,
                relied_on=ctx.relied_on)
            stmt, disclosure = record.build(pred, p.options["visibility"], label=p.label)
            out = self._sign(CLAIM_TYPE, stmt, p.tier)
            self.storage.add_attempt(tag, pred["outcome"], now)
        self.metrics.check(m.id, pred["outcome"], public)
        if self.cfg.seal_charge and p.tier == "public":  # decision 258: the payer of this record's seal, taken at sign time
            try:
                self.storage.set_log_account(out["log_seq"], p.account)
            except Exception as e:  # noqa: BLE001 - the answer is signed; an unrecorded account is a seal never charged
                print(f"seal charge: account of log row {out.get('log_seq')} not kept ({type(e).__name__})", flush=True)
        env = out["envelope"]
        rid = ids.record_id(base64.b64decode(env["payload"]))
        try:  # B7: the PROV-O edges; a failure here must not lose the answer (graph.backfill writes them at the next start)
            self.graph.record_signed(rid, pred, p.options["visibility"], p.account)
        except Exception as e:
            print(f"graph: edges for {rid[:12]} not written ({type(e).__name__})", flush=True)
        if public:  # §5.8: raw outputs of a public record are kept 24 h; a private record's are discarded (BD1)
            for spec, text, provider, served in raw_outputs:
                if text is not None:
                    self.storage.add_judge_output({"record_id": rid, "model": spec.id, "provider": provider, "served_model": served,
                                                   "raw": text, "created_at": now, "expires_at": now + self.cfg.judge_output_ttl})
        observed = any(e["kind"] in ("url", "observation") for e in p.evidence)
        answer = {"record_id": rid, "envelope": env, "seal": {"state": "pending"},
                  "price": self._price(p.account, ctx, check=not m.mechanical or not observed, model_runs=model_runs,
                                       observations=observed, own_key=p.tier == "own", claim=not m.mechanical),
                  "anchoring": p.tier}
        if disclosure is not None:
            answer["disclosure"] = disclosure
        if res.failing_tests:
            answer["failing_tests"] = res.failing_tests
        return answer

    def _sign(self, predicate_type, payload, tier="public"):
        """The signer, under the request's tier (own model key, C2). A public request signs exactly as before."""
        if tier == "public":
            return self.signer.sign(predicate_type, payload)
        return self.signer.sign(predicate_type, payload, tier=tier)

    def _price(self, account, ctx, check=False, model_runs=(), observations=True, own_key=False, claim=False):
        """The one `price` object of an answer (BD3, never signed): {credits, lines} with a `check` line (1) for a mechanical
        check over objects, and an `observation` line per fresh observation (decision 265: every fresh observation is paid,
        there is no free allowance; reuse is free). A judge.supports claim (`claim`, D116/D122 Q1, Q2) is priced per claim
        instead (judge.claim_lines): a `judgment` line, max(model_run, ceil(sum of its calls' usage.cost x 1.055 x 2 /
        US$0.001)), and the `run-fee` (2); a claim that called no model costs the run fee only. When the evidence includes a
        url or an observation it also carries fresh_observations and reused_observations. credits is the sum of the lines."""
        pl = self.cfg.price
        obs = [{"item": "observation", "credits": self.cfg.observation_price} for _ in range(ctx.fresh)]
        obs += [download_line(r) for r in ctx.downloads]  # D125: the Apify run's own charge, also on own key
        if claim:
            head = judge_mod.claim_lines(list(model_runs), pl, own_key=own_key)
            lines = obs
        else:
            head = []
            lines = judge_mod.price_of(list(model_runs), pl)["lines"]
            if not check:
                lines = lines[1:]
            lines += obs
        out = {"credits": sum(x["credits"] for x in head + lines), "lines": head + lines}
        if own_key:  # own model key (C1): the user's own OpenRouter account pays for the model runs ONLY; an unlisted run
            # (WM-4) still pays the run fee, a fresh observation is paid in credits like any other (decision 265), and so is the
            # `check` line of a mechanical check over objects, match.image-text's included (decision 267)
            def own(x):
                if x["item"] in OWN_KEY_PAID_ITEMS:
                    return x
                if x.get("unlisted"):
                    return {"item": x["item"], "model": x["model"], "credits": judge_mod.RUN_FEE, "unlisted": True,
                            "paid_by": "own-key"}
                x = {k: v for k, v in x.items() if k != "cost_usd"}  # R6: a listed run on your key costs 0
                return dict(x, credits=0, **({"paid_by": "own-key"} if x["item"] == "model-run" else {}))
            lines = head + [own(x) for x in lines]  # a claim's lines are already own-key lines (claim_lines)
            out = {"credits": sum(x["credits"] for x in lines), "billing": "own-key", "lines": lines}
        if observations:
            out.update(fresh_observations=ctx.fresh, reused_observations=ctx.reused)
        return out

    # ------------------------------------------------------------------------------------------------------- judge.supports

    def _judge(self, p, ctx):
        """judge.supports over objects and observations (SPEC §2.2, §5.2): an object's visible text is its canon/1 text, an
        observation's is its text.canonical.txt, with the hidden nodes from its hidden-nodes.json (item_from_observation).
        Observation evidence goes through the Evidence-trust rule first (§4): an observation that cannot be trusted or read
        gives no finding, and no model is called. Returns (Result, record evidence, judgment, model runs, raw outputs)."""
        rec, entries = [], []
        for e in p.evidence:
            if e["kind"] == "object":
                rec.append({k: e[k] for k in ("slot", "kind", "sha256", "media_type", "name")})
            else:
                rec.append({"slot": e["slot"], "kind": "observation", "id": e["id"]})
        statement, assertion = p.claim["statement"], p.claim["assertion"]
        if p.options["cascade"]:
            return self._judge_cascade(p, ctx, rec, statement, assertion)
        selection = p.selection if p.selection is not None else judge_mod.select_models(self.cfg.judge.models, p.models["count"])
        count, require = len(selection), p.models["require"]
        cap = p.models.get("max_credits_per_run", judge_mod.CAP_DEFAULT)
        sq ={"second_question": True} if p.options["second_question"] else {}  # 1.2.0; a plain check calls run as before
        # 1.5.0 (D122 option 2): the check model of the writer's maker is not asked (the cascade's maker test, _cascade_checks)
        chk, w = getattr(self.cfg.judge, "check_model", None), p.options["writer"]
        skip = {"skip_check": True} if w is not None and chk is not None and \
            {_canon_maker(chk.vendor), _canon_maker(chk.id.split("/", 1)[0])} & set(w["excluded"]) else {}
        # 1.16.0 (D135): the agree model of the writer's maker is not asked either (agreement "skipped": no finding)
        agm = getattr(self.cfg.judge, "agree_model", None)
        if w is not None and agm is not None and \
                {_canon_maker(agm.vendor), _canon_maker(agm.id.split("/", 1)[0])} & set(w["excluded"]):
            skip = dict(skip, skip_agree=True)
        try:
            for e in p.evidence:
                if e["kind"] == "observation":
                    entries.append(self._given_observation(p, e, ctx))
                else:
                    entries.append((p.objects[e["sha256"]], e["media_type"]))
        except Untrusted as u:
            j = self.cfg.judge.no_run(statement, u.reason, len(p.evidence), count, require, **sq)
        else:
            j = None
        skip["prepare"] = self._prepare_guarded(p)
        # 1.8.0 (options.screenshot): what is sent, and the images in that order; 1.10.0: each image is a (label, bytes) pair,
        # the label (judge_supports.image_label) a text part sent right before it, N = i = the prompt's EVIDENCE number
        shot_items, shots = [], []
        if p.options["screenshot"] and j is None:
            for i, ent in enumerate(entries):
                if isinstance(ent, dict) and ent.get("kind") == "observation":
                    files = ent.get("files") or {}
                    cut = judge_supports.screenshot_for_model(files.get("screenshot.png"))
                    if cut is not None:
                        shots.append((judge_supports.image_label(i), cut[0]))
                        shot_items.append({"source": i, "sha256": hashlib.sha256(cut[0]).hexdigest(), "rows": cut[1]})
                    if isinstance((ent.get("manifest") or {}).get("video"), dict):  # 1.9.0: a capture: video observation
                        for jpg, name, second in judge_supports.frames_for_model(files):
                            shots.append((judge_supports.image_label(i, second), jpg))
                            shot_items.append({"source": i, "sha256": hashlib.sha256(jpg).hexdigest(), "frame": name,
                                               "second": second})
        if shots:
            skip = dict(skip, images=shots)
        if j is None and p.too_few:  # W1b: too few models left after the writer's vendor was dropped; nothing called or charged
            j = self.cfg.judge.no_run(statement, "model-unavailable", len(p.evidence), count, require, **sq)
        elif j is None:
            if p.model_key is not None:  # own model key (C1): the user's key for every model call, never the witness's
                j = self.cfg.judge.run(statement, assertion, entries, count, require, api_key=p.model_key, selection=selection,
                                       max_credits=cap, pl=self.cfg.price, fallback=p.fallback, **sq, **skip)
                if j.get("key_rejected") is not None:  # the router refused the key on every run: no record, nothing signed
                    raise WitnessError(422, "model-key-rejected", judge_mod.key_rejected_detail(j["key_rejected"]))
            else:
                j = self.cfg.judge.run(statement, assertion, entries, count, require, selection=selection, max_credits=cap,
                                       pl=self.cfg.price, fallback=p.fallback, **sq, **skip)
            if j.get("over_cap"):  # WM-4: refused before any model was called; nothing signed, nothing charged
                oc = j["over_cap"]
                raise WitnessError(422, "model-over-cap", f"{oc['model']}: the estimate of one run is {oc['estimate']} credits "
                                                          f"(prompt tokens + max_tokens at its OpenRouter prices, x 1.055 x 2, at "
                                                          f"least 10, + the run fee 2), above options.models.max_credits_per_run "
                                                          f"{oc['cap']}; no model "
                                                          "was called, nothing was signed or charged")
        if p.options["writer"] is not None:  # W1b: the record says the writer's vendor was kept out, and how many it dropped
            j["detail"] = dict(j["detail"], writer_vendor_excluded=True, writer_models_dropped=p.writer_dropped or 0)
        if p.options["screenshot"]:  # 1.8.0: what was sent and which models saw it (none when no model was asked)
            saw = j.get("saw_image") or []
            j["judgment"] = dict(j["judgment"] or {}, screenshot={"items": shot_items if saw else [], "models": list(saw)})
        j = self._claim_source_note(p, entries, j)
        res = methods.Result(j["finding"], j["detail"], j["vars"], reason=j["reason"])
        return res, rec, j["judgment"], j["model_runs"], j["raw"]

    def _claim_source_note(self, p, entries, j):
        """1.3.0 (D122): the evidence item where the claim is published (options.claim_source) joins detail.same_document."""
        if p.options["claim_source"] is not None:
            rows = []
            for i, e in enumerate(p.evidence):
                if e["kind"] == "object":
                    rows.append({"kind": "object", "sha256": e["sha256"]})
                else:
                    man = entries[i].get("manifest") if i < len(entries) and isinstance(entries[i], dict) else None
                    man = man if isinstance(man, dict) else {}
                    rows.append({"kind": "observation", "url": man.get("requested_url"), "final_url": man.get("final_url")})
            same = sorted(set(j["detail"].get("same_document", [])) | set(same_document(rows, p.options["claim_source"])))
            if same:
                j["detail"] = dict(j["detail"], same_document=same, note=judge_supports.NOTE_SAME_DOCUMENT)
        return j

    def _judge_cascade(self, p, ctx, rec, statement, assertion):
        """options.cascade (judge.supports 1.4.0): Judge.run_cascade over the same evidence entries, the Evidence-trust rule
        first. Nothing of a cascade call goes to the 24 h judge-output store (Q4: `raw` is empty)."""
        entries = []
        try:
            for e in p.evidence:
                if e["kind"] == "observation":
                    entries.append(self._given_observation(p, e, ctx))
                else:
                    entries.append((p.objects[e["sha256"]], e["media_type"]))
        except Untrusted as u:
            j = self.cfg.judge.no_run(statement, u.reason, len(p.evidence), 0, 1)
            j["judgment"] = self.cfg.judge._cascade_judgment([], [], None, None)
        else:
            j = self.cfg.judge.run_cascade(statement, assertion, entries, api_key=p.model_key, skip=p.cascade_skip,
                                           prepare=self._prepare_guarded(p))
            if j.get("key_rejected") is not None:  # the router refused the key on every call: no record, nothing signed
                raise WitnessError(422, "model-key-rejected", judge_mod.key_rejected_detail(j["key_rejected"]))
        if p.options["writer"] is not None:  # Q5: the record says the writer's maker was kept out, and how many it skipped
            j["detail"] = dict(j["detail"], writer_vendor_excluded=True, writer_models_dropped=p.writer_dropped or 0)
        j = self._claim_source_note(p, entries, j)
        res = methods.Result(j["finding"], j["detail"], j["vars"], reason=j["reason"])
        return res, rec, j["judgment"], j["model_runs"], j["raw"]

    # ------------------------------------------------------------------------------------------------------- evidence (B2b)

    def _evaluate(self, p, ctx):
        """(Result, the record's evidence list): every slot resolved, then the method run (or a no-finding answer for
        evidence that cannot be trusted or read)."""
        m = p.method
        ev, rec = {}, []
        # part 4: a YouTube video URL needs the witness's Apify key (D125): without one no url of this claim is fetched
        youtube = next((e["url"] for e in p.evidence if e["kind"] == "url" and e.get("capture") == "video"
                        and self._youtube_refused(e["url"])), None)
        sub = next((e for e in p.evidence if e["kind"] == "object"), None)
        base_vars = {"sha": sub["sha256"]} if sub else {}
        try:
            for e in p.evidence:
                if e["kind"] == "observation":
                    ev[e["slot"]] = self._given_observation(p, e, ctx)
                    rec.append({"slot": e["slot"], "kind": "observation", "id": e["id"]})
        except Untrusted as u:
            rec = []
            for e in p.evidence:
                if e["kind"] == "object":
                    rec.append({k: e[k] for k in ("slot", "kind", "sha256", "media_type", "name")})
                elif e["kind"] in ("observation", "record"):
                    rec.append({"slot": e["slot"], "kind": e["kind"], "id": e["id"]})
                else:
                    rec.append({"slot": e["slot"], "kind": "url", "url": e["url"], "capture": e["capture"], "observations": []})
            vars_ = dict(base_vars, **{k: v for k, v in u.vars.items() if isinstance(v, str)})
            vars_.setdefault("url", "an observation that could not be used")
            vars_.setdefault("fetched_at", "an unknown time")
            return Result(None, {}, vars_, reason=u.reason), rec
        for e in p.evidence:
            if e["kind"] == "object":
                ev[e["slot"]] = dict(e, data=p.objects[e["sha256"]])
                rec.append({k: e[k] for k in ("slot", "kind", "sha256", "media_type", "name")})
                if m.id == "record.disclose" and e["slot"] == "disclosure":
                    rec[-1]["content"] = p.disclosure  # B5b: the disclosed body, in the clear, in the signed public record
            elif e["kind"] == "record":
                row = p.record_rows[_index_of(p, e)]
                ev[e["slot"]] = {"slot": e["slot"], "kind": "record", "id": e["id"], "envelope": row["envelope"],
                                 "seal": self.sealer.seal_view(e["id"]), "ed25519_verify": crypto.ed25519_verify}
                rec.append({"slot": e["slot"], "kind": "record", "id": e["id"]})
            elif e["kind"] == "url":
                if youtube:  # method-not-applicable below, with no fetch at all
                    ev[e["slot"]] = {"slot": e["slot"], "kind": "url", "url": e["url"]}
                    obs_ids = []
                elif m.id == "page.live":
                    ev[e["slot"]] = self._page_live_attempts(p, e, ctx)
                    obs_ids = [a["observation"]["id"] for a in ev[e["slot"]]["attempts"] if "observation" in a]
                elif m.id == "post.by-author" and not post_by_author.applicable(e["url"]):
                    # X, LinkedIn, TikTok and every other URL: method-not-applicable, with no fetch at all (B5a)
                    ev[e["slot"]] = {"slot": e["slot"], "kind": "url", "url": e["url"]}
                    obs_ids = []
                else:
                    a = self._attempt(p, e, ctx, allow_reuse=True)
                    ev[e["slot"]] = a["observation"] if "observation" in a else {"slot": e["slot"], "kind": "url", "url": e["url"],
                                                                                  "failure": a["failure"]}
                    obs_ids = [a["observation"]["id"]] if "observation" in a else []
                    if "failure" in a and a["failure"].get("youtube"):
                        youtube = youtube or e["url"]  # method-not-applicable below, as a typed YouTube URL
                rec.append({"slot": e["slot"], "kind": "url", "url": e["url"], "capture": e["capture"], "observations": obs_ids})
        rec.sort(key=lambda r: [x["slot"] for x in p.evidence].index(r["slot"]))
        if youtube:
            vars_ = dict(base_vars, url=youtube, fetched_at="an unknown time")
            return Result(None, {"note": YOUTUBE_NOTE}, vars_, reason="method-not-applicable"), rec
        if m.id == "match.screenshot":
            img = ev["submitted"]
            img["ocr_text"] = self._ocr().text(img["data"])
            img["ocr_readability"] = self._ocr().readability(img["data"])
        if m.id == "match.image-text":
            return self._image_text(p, ev, ctx), rec
        return self._guarded(self.guard.run, p.account, m.id, p.claim["params"], ev), rec

    def _prepare_guarded(self, p):
        """`prepare` for Judge.run and run_cascade (decision 280): judge.supports' evidence read under the guard's limits."""
        return lambda *args: self._guarded(self.guard.prepare, p.account, *args)

    def _guarded(self, call, *args):
        """A call of the guard (decision 280), its refusals as the API's: nothing is signed."""
        try:
            return call(*args)
        except guarded.TooCostly:
            raise WitnessError(413, "too-costly", "reading this evidence needs more memory or time than one check gets; "
                                                  "send a smaller file, or only the part the claim is about") from None
        except guarded.Busy:
            raise WitnessError(429, LARGE_FILE_BUSY, "one large file per account is read at a time; retry after "
                                                     f"{BUSY_RETRY_S} s") from None

    def _image_text(self, p, ev, ctx):
        """match.image-text (NS-11): the transcriber reads the image (the model sees the fixed prompt and the image only, never
        the claimed text), then the pure method applies rule R1. ctx.judgment gets what the record's body keeps so anyone can
        re-run R1: the model that served, every run's note, the transcription and its sha256, the missing tokens. Own model
        key: the user's key reads the image; refused on every run (401, 402, 403), nothing is signed (422 model-key-rejected)."""
        img = ev["image"]
        mt = img["media_type"].split(";", 1)[0].strip().lower()
        t = self.cfg.image_text.run(img["data"], mt, api_key=p.model_key)
        if p.model_key is not None and t["statuses"] and all(s in judge_mod.KEY_REJECTED for s in t["statuses"]):
            raise WitnessError(422, "model-key-rejected", judge_mod.key_rejected_detail(t["statuses"][0]))
        img["transcription"] = t["evidence"]
        res = methods.run("match.image-text", p.claim["params"], ev)
        text = None if t["evidence"] is None else t["evidence"]["text"]
        rule = match_image_text.r1(p.claim["params"]["text"], text) if text is not None else None
        ctx.judgment = {
            "kind": "transcription", "prompt_sha256": match_image_text.PROMPT_SHA256,
            "sampling": {"temperature": 0, "max_tokens": self.cfg.image_text.max_tokens},
            "served": t["served"], "runs": t["runs"],
            "transcription": text,
            "transcription_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None,
            "truncated": bool(t["evidence"] and t["evidence"]["truncated"]),
            "rule": match_image_text.RULE, "text_sha256": match_image_text.text_sha256(p.claim["params"]["text"]),
            "missing_tokens": rule["missing_tokens"] if rule else None,
            "missing_number_tokens": rule["missing_number_tokens"] if rule else None}
        return res

    def _lookup_tag(self, visibility, account, url, capture, handle=None):
        obj = {"visibility": visibility, "account": account if visibility == "private" else None, "url": url, "capture": capture}
        if capture == "post":  # B5a: a post observation answers for the handle it resolved
            obj["handle"] = handle
        msg = jcs.canonical(obj)
        return hmac.new(self.lookup_key, msg, hashlib.sha256).hexdigest()

    def _box_ctx(self, oid, name):
        return f"observation/{oid}/{name}"

    def _observation_evidence(self, row, files_stored):
        """An observation as method evidence, from its stored row and files (private ones opened)."""
        if row["visibility"] == "private":
            body = json.loads(crypto.open_box(self.cfg.master_key, self._box_ctx(row["id"], "body"), row["body_box"]))
            files = {n: crypto.open_box(self.cfg.master_key, self._box_ctx(row["id"], n), b) for n, b in files_stored.items()}
        else:
            body = json.loads(base64.b64decode(row["envelope"]["payload"]))["predicate"]
            files = files_stored
        return {"slot": "page", "kind": "observation", "id": row["id"], "manifest": body, "files": files}

    def _fresh(self, account, visibility, url, capture, ctx, handle=None, tier="public"):
        """Fetch, build, sign and store one observation: (method evidence, envelope, disclosure). FetchFailed passes through.
        A post capture (B5a) carries the claimed handle, which the fetcher resolves both ways. tier "own" (own model key): the
        observation is signed in the own tier; it is paid in credits like any fresh observation (decision 265)."""
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        self.host_limit.wait(host.lower())
        if capture == "video" and needs_witness_apify_key(url) and self.cfg.apify is not None:
            cap = self._via_apify(url, ctx)
        elif capture == "post":
            cap = self.cfg.fetcher.capture(url, capture, handle=handle)
        else:
            cap = self.cfg.fetcher.capture(url, capture)
        pred, files = observation.from_capture(cap.manifest, cap.files, visibility)
        stmt, disclosure = observation.statement(pred)
        out = self._sign(OBSERVATION_TYPE, stmt, tier)
        env, oid = out["envelope"], out["payload_id"]
        now = self.now()
        row = {"id": oid, "account": account, "visibility": visibility,
               "lookup_tag": self._lookup_tag(visibility, account, url, capture, handle),
               "fetched_at": parse_iso(pred["fetched_at"]), "created_at": now, "envelope": env, "body_box": None,
               "signer": env["signatures"][0]["keyid"]}
        stored = files
        if visibility == "private":
            row["body_box"] = crypto.seal_box(self.cfg.master_key, self._box_ctx(oid, "body"),
                                              json.dumps(disclosure["body"], ensure_ascii=False).encode("utf-8"))
            stored = {n: crypto.seal_box(self.cfg.master_key, self._box_ctx(oid, n), b) for n, b in files.items()}
        try:
            self.storage.put_observation(row, stored)
        except Conflict:
            pass  # the very same signed payload again (same capture in the same second): one observation, stored once
        try:  # B7: the observation's graph node (a record that relies on it adds the edge)
            self.graph.observation_signed(oid, visibility, account)
        except Exception as e:
            print(f"graph: node for {oid[:12]} not written ({type(e).__name__})", flush=True)
        ctx.fresh += 1
        ctx.rely(oid, row["signer"], True)
        return {"slot": "page", "kind": "observation", "id": oid, "manifest": disclosure["body"] if disclosure else pred,
                "files": files}, env, disclosure

    def _youtube_refused(self, url):
        """True for a YouTube URL when the witness has no Apify key (D125): answered method-not-applicable, nothing fetched."""
        return self.cfg.apify is None and needs_witness_apify_key(url)

    def _via_apify(self, url, ctx):
        """D125: one YouTube video through Apify, then the fetcher's ordinary `capture: video` of the file the run returns.
        Every run started is a ctx.downloads entry (its charge is a price line), whether or not a capture follows. The
        capture's manifest names the YouTube URL as requested_url, the file (no query string) as final_url, and
        video.via = {service, actor, run_id}. A run that fails is FetchFailed with the run's code (apify-capped, apify-timeout,
        apify-failed), so a claim answers CANNOT_WITNESS naming it."""
        try:
            got = self.cfg.apify.download(url)
        except apify_mod.ApifyFailed as a:
            if a.run is not None:
                ctx.downloads.append(a.run)
            raise FetchFailed(a.reason, a.code, a.detail) from None
        run = got["run"]
        ctx.downloads.append(run)
        cap = self.cfg.fetcher.capture(got["file_url"], "video")
        m = dict(cap.manifest)
        final = m.get("final_url") if isinstance(m.get("final_url"), str) else got["file_url"]
        m.update(requested_url=url, final_url=apify_mod.record_url(final))
        if isinstance(m.get("video"), dict):
            m["video"] = dict(m["video"], via={"service": "apify", "actor": run["actor"], "run_id": run["run_id"]})
        cap.manifest = m
        return cap

    def _reuse(self, account, visibility, url, capture, max_age, ctx, handle=None, tier="public"):
        """A visible observation of url no older than max_age (public ones; for a private request also the account's own
        private ones), or None. A post capture is reused only for the same claimed handle. A public-tier request never
        reuses an own-tier observation (own model key: its seal is on OneDroid's own chain only); an own-key request may
        reuse either."""
        if max_age <= 0:
            return None
        tags = [self._lookup_tag("public", None, url, capture, handle)]
        if visibility == "private":
            tags.append(self._lookup_tag("private", account, url, capture, handle))
        row = self.storage.find_observation(tags, since=self.now() - max_age)
        if row is None or (row["visibility"] == "private" and row["account"] != account):
            return None
        if tier != "own" and self.storage.log_tier(row["id"]) == "own":
            return None
        files = self.storage.get_observation_files(row["id"])
        if not files or not self._own_signature_ok(row["envelope"]):
            return None
        ctx.reused += 1
        ctx.rely(row["id"], row["signer"], True)
        return row, self._observation_evidence(row, files)

    def _attempt(self, p, e, ctx, allow_reuse):
        """One look at a url evidence item: {"observation": evidence} or {"failure": {...}} (page_live.py's attempt shape)."""
        vis = p.options["visibility"]
        if allow_reuse:
            got = self._reuse(p.account, vis, e["url"], e["capture"], e["max_age"], ctx, e.get("handle"), p.tier)
            if got is not None:
                return {"observation": got[1]}
        try:
            obs, _, _ = self._fresh(p.account, vis, e["url"], e["capture"], ctx, e.get("handle"), p.tier)
            return {"observation": obs}
        except FetchFailed as f:
            part = f.partial or {}
            at = part.get("fetched_at") if isinstance(part.get("fetched_at"), str) and ISO.match(part["fetched_at"]) else iso(self.now())
            fail = {"reason": f.reason, "code": f.code, "nxdomain": f.nxdomain, "partial": {k: part[k] for k in ("redirects", "robots") if k in part},
                    "at": at, "dns": []}
            if resolved_to_youtube(f):  # an embed or a redirect yt-dlp resolved to YouTube: as a typed YouTube URL
                fail["youtube"] = True
            if f.nxdomain and not part.get("redirects"):
                try:
                    host = urllib.parse.urlsplit(e["url"]).hostname or ""
                except ValueError:
                    host = ""
                fail["dns"] = [r.query(host) for r in self.cfg.resolvers] if host else []
            return {"failure": fail}

    def _page_live_attempts(self, p, e, ctx):
        """page.live: the first look, and when it says gone (404/410 on the exact URL, or NXDOMAIN from two resolvers) a second
        fetch at least confirm_delay_s after the first; the job sleeps meanwhile (the caller has a 202 by then)."""
        first = self._attempt(p, e, ctx, allow_reuse=True)
        out = [first]
        if page_live.assess(first)[0] == "gone":
            t0 = parse_iso(page_live._at(first))
            wait = t0 + self.cfg.confirm_delay_s - self.now()
            if wait > 0:
                self.cfg.sleep(wait)
            out.append(self._attempt(p, e, ctx, allow_reuse=False))
        return {"slot": e["slot"], "kind": "url", "url": e["url"], "attempts": out, "confirm_min_s": self.cfg.confirm_delay_s}

    # ------------------------------------------------------------------------------------------------------- evidence trust

    def _own_keys(self):
        """{key_id: entry} over every key list this witness has signed, the latest entry for each key."""
        out = {}
        latest = self.storage.latest_key_list()
        if latest is None:
            return out
        for seq in range(1, latest["seq"] + 1):
            env = self.storage.get_key_list(seq)
            if env is None:
                continue
            for k in json.loads(base64.b64decode(env["payload"]))["predicate"]["keys"]:
                out[k["key_id"]] = k
        return out

    @staticmethod
    def _sig_ok(env, public_b64):
        try:
            sig = base64.b64decode(env["signatures"][0]["sig"], validate=True)
            payload = base64.b64decode(env["payload"], validate=True)
            return crypto.ed25519_verify(base64.b64decode(public_b64), sig, dsse.pae(env["payloadType"], payload))
        except (KeyError, IndexError, TypeError, ValueError, binascii.Error):
            return False

    def _own_signature_ok(self, env):
        try:
            key = self._own_keys().get(env["signatures"][0]["keyid"])
        except (KeyError, IndexError, TypeError):
            return False
        return key is not None and not key.get("revoked_at") and self._sig_ok(env, key["public"])

    def _foreign_key(self, key_list, keyid):
        """The public key for keyid from a key list another witness signed, when the list verifies (its signatures by keys in
        it, its subject digest) and names a witness other than this one; else None."""
        try:
            st = jcs.loads_strict(base64.b64decode(key_list["payload"], validate=True))
            kl = st["predicate"]
            if st.get("predicateType") != KEYLIST_TYPE or st["subject"][0]["digest"]["sha256"] != ids.sha256_hex(jcs.canonical(kl)):
                return None
            if kl.get("witness") == self.cfg.witness_id:
                return None  # this witness's keys come from its own lists only
            keys = {k["key_id"]: k for k in kl["keys"]}
            sigs = key_list.get("signatures") or []
            if not sigs or not all(s.get("keyid") in keys and self._sig_ok({"payloadType": key_list["payloadType"], "payload": key_list["payload"],
                                                                         "signatures": [s]}, keys[s["keyid"]]["public"]) for s in sigs):
                return None
            k = keys.get(keyid)
            return None if k is None or k.get("revoked_at") else k["public"]
        except (KeyError, IndexError, TypeError, ValueError, binascii.Error, jcs.CanonicalError):
            return None

    def _given_observation(self, p, e, ctx):
        """Observation evidence by id (this witness's store) or by envelope (checked under the Evidence-trust rule)."""
        if "envelope" not in e:
            row = p.given_rows[_index_of(p, e)]
            files = self.storage.get_observation_files(row["id"])
            if not self._own_signature_ok(row["envelope"]):
                ctx.rely(row["id"], row["signer"], False)
                raise Untrusted("evidence-untrusted")
            ctx.rely(row["id"], row["signer"], True)
            if not files:
                raise Untrusted("unreadable")
            return self._observation_evidence(row, files)
        env = e["envelope"]
        keyid = (env.get("signatures") or [{}])[0].get("keyid") if isinstance(env.get("signatures"), list) else None
        signer = keyid if isinstance(keyid, str) else "unknown"
        try:
            raw = base64.b64decode(env["payload"], validate=True)
            stmt = jcs.loads_strict(raw)
            pred = stmt["predicate"]
        except (KeyError, TypeError, ValueError, binascii.Error, jcs.CanonicalError):
            ctx.rely(e["id"], signer, False)
            raise Untrusted("evidence-untrusted") from None
        vars_ = {"url": pred.get("requested_url"), "fetched_at": pred.get("fetched_at")} if isinstance(pred, dict) else {}
        if ids.record_id(raw) != e["id"] or stmt.get("predicateType") != OBSERVATION_TYPE or env.get("payloadType") != dsse.PAYLOAD_TYPE:
            ctx.rely(e["id"], signer, False)
            raise Untrusted("evidence-untrusted", vars_)
        own = self._own_keys().get(signer)
        if own is not None:
            trusted = not own.get("revoked_at") and self._sig_ok(env, own["public"])
            if not trusted:
                ctx.rely(e["id"], signer, False)
                raise Untrusted("evidence-untrusted", vars_)
        else:
            public = self._foreign_key(e["key_list"], signer) if isinstance(e.get("key_list"), dict) else None
            if public is None or not self._sig_ok(env, public):
                ctx.rely(e["id"], signer, False)
                raise Untrusted("evidence-untrusted", vars_)
            trusted = False
        if pred.get("visibility") != "public":
            row = self.storage.get_observation(e["id"]) if own is not None else None
            if row is None or row["account"] != p.account or p.options["visibility"] != "private":
                ctx.rely(e["id"], signer, trusted)
                raise Untrusted("unreadable")
            files = self.storage.get_observation_files(row["id"])
            ctx.rely(e["id"], signer, True)
            if not files:
                raise Untrusted("unreadable")
            return self._observation_evidence(row, files)
        if stmt["subject"][0]["digest"]["sha256"] != observation.manifest_digest(pred):
            ctx.rely(e["id"], signer, False)
            raise Untrusted("evidence-untrusted", vars_)
        given = p.given_files.get(_index_of(p, e))
        if given is not None and not observation.files_match(pred, given):
            ctx.rely(e["id"], signer, False)
            raise Untrusted("evidence-untrusted", vars_)
        if not trusted and not p.options["accept_untrusted"]:
            ctx.rely(e["id"], signer, False)
            raise Untrusted("evidence-untrusted", vars_)
        ctx.rely(e["id"], signer, trusted)
        files = self.storage.get_observation_files(e["id"]) if own is not None else {}
        if files and self.storage.get_observation(e["id"])["visibility"] == "public":
            pass
        elif given is not None:
            files = given
        else:
            raise Untrusted("unreadable", vars_)
        return {"slot": e["slot"], "kind": "observation", "id": e["id"], "manifest": pred, "files": files}

    def _resolve_ids(self, p):
        """Observation evidence by id must name an observation the reader may see: a public one, or for a private claim one of
        the account's own private ones (VR-20). Checked before anything runs."""
        p.given_rows = {}
        for i, e in enumerate(p.evidence):
            if e["kind"] == "observation" and "envelope" not in e:
                row = self.storage.get_observation(e["id"])
                visible = row is not None and (row["visibility"] == "public" or (
                    row["account"] == p.account and p.options["visibility"] == "private"))
                if not visible:
                    raise WitnessError(422, "observation-not-found", f"evidence {e['slot']}: no observation {e['id'][:12]}... "
                                                                     "this account may use (kept 24 h unless a kept record uses it)")
                p.given_rows[i] = row

    def _resolve_records(self, p):
        """`record` evidence (B5b) names a record this witness keeps. record.valid reads its envelope and seal only, so any reader may
        name any kept record (a private record's envelope holds commitments only) except one taken down, which only its owner may
        still name. record.disclose is checked here, before anything runs or is signed: one of the caller's own private records,
        not deleted or taken down, anchored, and the disclosure matching both commitments."""
        p.record_rows, p.disclosure, p.disclosed_texts = {}, None, []
        for i, e in enumerate(p.evidence):
            if e["kind"] != "record":
                continue
            row = self.storage.get_kept(e["id"])
            owner = row is not None and hmac.compare_digest(row["account"], p.account)
            if row is None or (p.method.id == "record.valid" and row["taken_down_at"] is not None and not owner):
                raise WitnessError(422, "record-not-found", f"evidence {e['slot']}: no kept record {e['id'][:12]}... this account may "
                                                            "use (a record is named once it is kept: POST /v1/records/{id}/keep)")
            p.record_rows[i] = row
        if p.method.id == "record.disclose":
            self._preflight_disclose(p)

    def _preflight_disclose(self, p):
        i, e = next((i, e) for i, e in enumerate(p.evidence) if e["kind"] == "record")
        row = p.record_rows[i]
        if row["visibility"] != "private":
            raise WitnessError(422, "public-record", "a public record is already public: only a private record is disclosed")
        if not hmac.compare_digest(row["account"], p.account):
            raise WitnessError(403, "not-owner", "only the account that kept a private record may disclose it")
        if row["deleted_at"] is not None:
            raise WitnessError(410, "deleted", "the owner deleted this record's private data; it cannot be disclosed")
        if row["taken_down_at"] is not None:
            raise WitnessError(410, "taken-down", "this record was taken down; it cannot be disclosed")
        sub = next(x for x in p.evidence if x["slot"] == "disclosure")
        verdict, d, _ = recordcheck.assess_disclose(row["envelope"], self.sealer.seal_view(e["id"]), p.objects[sub["sha256"]], e["id"])
        if verdict == "mismatch":
            raise WitnessError(422, "disclosure-mismatch", "the disclosure does not match the record's claim and body commitments")
        if verdict == "not-anchored":
            raise WitnessError(422, "record-not-anchored", "the record's seal is not anchored yet: disclose it once its batch has "
                                                           "been sealed (GET /v1/records/{id}/seal), so the new record can say when")
        if verdict != "disclosed":
            raise WitnessError(422, "invalid-record", f"the record cannot be disclosed ({verdict})")
        p.disclosure = d
        p.disclosed_texts = screen.caller_texts(d["body"])  # W-18: the caller's words only, as for any public check

    def _require_services(self, p):
        if any(e["kind"] == "url" for e in p.evidence) and self.cfg.fetcher is None:
            raise WitnessError(503, "fetcher-not-configured", "url evidence needs the fetcher (FETCHER_URL); nothing was signed")
        if p.method.id == "match.screenshot":
            if not self.cfg.image_digest or not self.cfg.tesseract_bin or not self._ocr().available():
                raise WitnessError(503, "ocr-unavailable", "match.screenshot needs Tesseract and WITNESS_IMAGE_DIGEST; nothing was signed")
        if p.method.id == "match.image-text":
            self._image_text_checks(p)

    def _image_text_checks(self, p):
        """match.image-text (NS-11) before anything runs: a configured transcriber (else 503), the image a PNG, JPEG or WebP
        whose bytes are that format (else 422 invalid-evidence: no model is asked to read what is not an image), and a private
        claim only with allow_provider (the image is read by a model provider, as judge.supports' §5.7)."""
        if self.cfg.image_text is None:
            raise WitnessError(503, "transcriber-not-configured", "match.image-text needs its transcriber model list "
                                                                  "(WITNESS_IMAGE_TEXT_MODELS_FILE); nothing was signed")
        e = p.evidence[0]
        mt = e["media_type"].split(";", 1)[0].strip().lower()
        if mt not in match_image_text.MEDIA_TYPES:
            raise WitnessError(422, "invalid-evidence", "evidence image: match.image-text reads a PNG, JPEG or WebP image "
                                                        "(media_type image/png, image/jpeg or image/webp)")
        if not image_bytes_are(mt, p.objects[e["sha256"]]):
            raise WitnessError(422, "invalid-evidence", f"evidence image: the bytes are not a {mt} file")
        if p.options["visibility"] == "private" and not p.options["allow_provider"]:
            raise WitnessError(422, "provider-not-allowed", "a private match.image-text claim is read by a model provider (the "
                                                            "image only, never the text): send options.allow_provider: true to "
                                                            "allow it")

    # ------------------------------------------------------------------------------------------------------- POST /v1/observe

    def observe(self, account, body, idem_key=None, model_key=None, agent_header=None):
        """(status, body, headers) for POST /v1/observe {url, capture?, visibility?, max_age?, wait?, agent?}: a signed
        observation with no claim. A failed fetch is 422 with the reason as the error; nothing is signed then. An agent block
        (body `agent` or X-OneDroid-Agent, A4) is checked over the v2 message, action observe, target the URL as sent, before
        anything is fetched; a failed check refuses the request."""
        if not isinstance(body, dict):
            raise WitnessError(400, "malformed", "the request is a JSON object")
        agent_block = self.agent_from(body.get("agent"), agent_header)
        self._maybe_purge()
        self.rate.check(account)
        extra = set(body) - OBSERVE_KEYS
        if extra:
            raise WitnessError(422, "invalid-request", f"unknown field(s): {', '.join(sorted(extra))}")
        url = body.get("url")
        try:
            methods.check_url(url)
        except methods.ParamsError as e:
            raise WitnessError(422, "invalid-request", str(e)) from None
        capture = body.get("capture", "page")
        handle = body.get("handle")
        if capture not in ("page", "post", "video"):
            raise WitnessError(422, "invalid-request", "capture: page, post or video")
        if capture != "post" and handle is not None:
            raise WitnessError(422, "invalid-request", "handle goes with capture: post only")
        if capture == "post":  # B5a: a Bluesky post URL only; handle optional (the fetcher then checks the URL's handle)
            if not post_by_author.applicable(url):
                raise WitnessError(422, "invalid-request", "capture: post takes a Bluesky post URL "
                                                           "(https://bsky.app/profile/<handle or DID>/post/<rkey>)")
            if handle is not None:
                try:
                    methods.get("post.by-author").check_params({"handle": handle})
                except methods.ParamsError as e:
                    raise WitnessError(422, "invalid-request", str(e)) from None
                handle = handle.lower()
        if capture == "video" and self._youtube_refused(url):
            # part 4: YouTube needs the witness's Apify key (D125): without one, answered without calling the fetcher
            raise WitnessError(422, "method-not-applicable", YOUTUBE_NOTE)
        vis = body.get("visibility", "private")
        if vis not in ("public", "private"):
            raise WitnessError(422, "invalid-request", "visibility: public or private")
        max_age, wait = body.get("max_age", 0), body.get("wait", self.cfg.default_wait)
        for k, v in (("max_age", max_age), ("wait", wait)):
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise WitnessError(422, "invalid-request", f"{k}: an integer >= 0")
        if max_age > MAX_AGE:
            raise WitnessError(422, "invalid-request", f"max_age: at most {MAX_AGE} s")
        if vis == "public":
            try:
                self.screener.screen_public({"params": {"url": url}, "statement": None}, None, [])
            except screen.ScreenRefused as e:
                raise WitnessError(422, e.code, e.detail) from None
            except screen.ScreenUnavailable as e:
                raise WitnessError(503, "screening-unavailable", f"a public observation cannot be screened now ({e})") from None
        # own model key (C1): options carries billing only, set by the BFF; the header is read only with billing own-key
        o = body.get("options", {})
        if not isinstance(o, dict) or set(o) - OBSERVE_OPTION_KEYS:
            raise WitnessError(422, "invalid-options", "options on POST /v1/observe: {billing: \"own-key\"} only (set by OneDroid)")
        if "billing" in o and o["billing"] not in BILLING:
            raise WitnessError(422, "invalid-options", "options.billing: \"own-key\" (set by OneDroid) or absent")
        billing = o.get("billing")
        self._model_key(billing, model_key)  # 422 model-key-missing; an observation calls no model, the key is not kept
        tier = "own" if billing == "own-key" else "public"
        if self.cfg.fetcher is None:
            raise WitnessError(503, "fetcher-not-configured", "POST /v1/observe needs the fetcher (FETCHER_URL)")
        agent = self.check_action_agent(account, agent_block, "observe", url)
        p = Prepared()
        p.account, p.idem_key, p.auto_fp = account, None, None
        p.request_sha256 = self._request_sha256(dict(body, _route="observe"))
        jid = self._new_job(p, self.now())
        ev = threading.Event()
        with self.events_lock:
            self.events[jid] = ev
        work = lambda: self._observe_job(account, url, capture, vis, max_age, handle, tier, agent)  # noqa: E731
        threading.Thread(target=self._run_job, args=(jid, work), daemon=True, name=f"obs-{jid[:8]}").start()
        return self._respond(jid, min(wait, self.cfg.max_wait))

    def _observe_job(self, account, url, capture, vis, max_age, handle=None, tier="public", agent=None):
        ctx = Ctx()
        got = self._reuse(account, vis, url, capture, max_age, ctx, handle, tier)
        if got is not None:
            row = got[0]
            out = {"observation_id": row["id"], "envelope": row["envelope"], "reused": True}
        else:
            try:
                obs, env, disclosure = self._fresh(account, vis, url, capture, ctx, handle, tier)
            except FetchFailed as f:
                if resolved_to_youtube(f):  # an embed or a redirect yt-dlp resolved to YouTube: as a typed YouTube URL
                    raise WitnessError(422, "method-not-applicable", YOUTUBE_NOTE) from None
                raise WitnessError(422, f.reason, f"the fetch failed ({f.code}); nothing was signed") from None
            out = {"observation_id": obs["id"], "envelope": env, "reused": False}
            if disclosure is not None:
                out["disclosure"] = disclosure
        out["seal"] = {"state": "pending"}
        out["price"] = self._price(account, ctx, own_key=tier == "own")
        # the observation's own tier: a reused public observation stays public even for an own-key request
        out["anchoring"] = self.storage.log_tier(out["observation_id"]) or tier
        if agent is not None:
            # a signed observe: the observation payload has no submitter, so the agent is named in an "observe" receipt (target
            # the URL, result the observation id), signed after the observation it names (README decision 222)
            env = self.sign_receipt("observe", url, account, agent, out["observation_id"])
            self.store_receipt(env, "observe", "observation", out["observation_id"])
        return out

    def observation_view(self, account, obs_id):
        """GET /v1/observations/{id}: a public one for anyone, a private one for its account only (with its body)."""
        row = self.storage.get_observation(obs_id) if isinstance(obs_id, str) and HEX64.match(obs_id) else None
        if row is None or (row["visibility"] == "private" and row["account"] != account):
            raise WitnessError(404, "not-found", "no such observation (files are kept 24 h unless a kept record uses them)")
        files = self.storage.get_observation_files(obs_id)
        out = {"observation_id": obs_id, "visibility": row["visibility"], "envelope": row["envelope"], "files": sorted(files),
               "seal": {"state": "pending"}, "actions": self.storage.action_receipts("observation", obs_id)}
        if row["visibility"] == "private":
            out["body"] = self._observation_evidence(row, {})["manifest"]
        return out

    def observation_file(self, account, obs_id, name):
        row = self.storage.get_observation(obs_id) if isinstance(obs_id, str) and HEX64.match(obs_id) else None
        if row is None or (row["visibility"] == "private" and row["account"] != account):
            raise WitnessError(404, "not-found", "no such observation")
        files = self.storage.get_observation_files(obs_id, names={name})
        if name not in files:
            raise WitnessError(404, "not-found", "no such file")
        if row["visibility"] == "private":
            return crypto.open_box(self.cfg.master_key, self._box_ctx(obs_id, name), files[name])
        return files[name]

    # ------------------------------------------------------------------------------------------------------- validation

    def _request_sha256(self, body):
        # SPEC A6: the agent block is not part of the request: a resend under the same Idempotency-Key with a fresh block
        # answers the first record and does nothing new
        if isinstance(body, dict):
            body = {k: v for k, v in body.items() if k != "agent"}

        def strip(v):
            if isinstance(v, dict):
                return {k: strip(x) for k, x in v.items() if k != "content_b64"}
            if isinstance(v, list):
                return [strip(x) for x in v]
            return v
        try:
            return hashlib.sha256(jcs.canonical(strip(body))).hexdigest()
        except jcs.CanonicalError as e:
            raise WitnessError(400, "malformed", f"the request is not canonicalisable JSON: {e}") from None

    def prepare(self, account, body, parts):
        p = Prepared()
        p.account = account
        p.model_key, p.tier = None, "public"  # submit() sets them from options.billing and the header
        extra = set(body) - REQUEST_KEYS
        if extra:
            raise WitnessError(422, "invalid-request", f"unknown request field(s): {', '.join(sorted(extra))}")
        for k in ("claim", "evidence"):
            if k not in body:
                raise WitnessError(422, "invalid-request", f"{k} is required")
        p.options = self._options(body.get("options"))
        p.label = self._label(body.get("label"))
        p.claim, p.method = self._claim(body["claim"])
        if p.method.id == "record.disclose" and p.options["visibility"] != "public":
            raise WitnessError(422, "invalid-options", "record.disclose makes a public record: send options.visibility: \"public\" "
                                                       "(publishing is a deliberate act)")
        p.given_files = {}
        p.evidence = self._evidence(p.method, body["evidence"], p)
        p.objects = self._objects([e for e in body["evidence"] if e.get("kind") == "object"], parts)
        if p.method.id == "page.live" and any(e["kind"] == "url" and e["url"] != p.claim["params"]["url"] for e in p.evidence):
            raise WitnessError(422, "wrong-evidence-slots", "page.live: the page slot's url is the claim's params.url")
        if p.method.id == "post.by-author":  # B5a: the fetcher resolves the claimed handle both ways
            for e in p.evidence:
                if e["kind"] == "url":
                    e["handle"] = p.claim["params"]["handle"].lower()
        p.agent = self._agent_block(body.get("agent"))
        p.agent_row = None
        p.auto_fp = None
        p.models, p.selection, p.fallback = None, None, ()
        p.writer_dropped, p.too_few, p.cascade_skip = None, False, []
        if not p.method.mechanical:
            p.models = self._judge_checks(p, body.get("options") or {})
        elif p.options["second_question"] or p.options["writer"] is not None or p.options["claim_source"] is not None \
                or p.options["cascade"]:
            raise WitnessError(422, "invalid-options", "options.second_question, options.writer, options.claim_source and "
                                                       "options.cascade: judge.supports only")
        # the object-only idempotency rule (item 5): not for a method whose reading a model makes (match.image-text, NS-11): a
        # check whose models all failed must be askable again, and each answer counts as an attempt (judge.supports likewise)
        if p.method.mechanical and p.method.determinism != "model" and all(e["kind"] == "object" for e in p.evidence):
            p.auto_fp = hashlib.sha256(jcs.canonical({
                "account": account, "claim_id": ids.claim_id(p.claim), "method": p.method.id, "version": p.method.version,
                "evidence": sorted([e["slot"], e["sha256"], e["media_type"], e["name"]] for e in p.evidence),
                "visibility": p.options["visibility"], "label": p.label,
                "agent_key_id": p.agent["agent_key_id"] if p.agent else None,
                # own model key: an own-key request and a paid one never answer for each other (tier, price, anchoring)
                **({"billing": p.options["billing"]} if p.options["billing"] is not None else {})})).hexdigest()
        return p

    def _options(self, o):
        if o is None:
            o = {}
        if not isinstance(o, dict):
            raise WitnessError(422, "invalid-options", "options: an object")
        extra = set(o) - OPTION_KEYS
        if extra:
            raise WitnessError(422, "invalid-options", f"unknown option(s): {', '.join(sorted(extra))}")
        out = {"keep": o.get("keep", False), "visibility": o.get("visibility", "private"),
               "keep_evidence_days": o.get("keep_evidence_days", 0), "allow_provider": o.get("allow_provider", False),
               "accept_untrusted": o.get("accept_untrusted", False), "panel": o.get("panel", 1),
               "wait": o.get("wait", self.cfg.default_wait), "models": o.get("models"), "billing": o.get("billing"),
               "second_question": o.get("second_question", False), "writer": self._writer(o["writer"]) if "writer" in o else None,
               "claim_source": self._claim_source(o["claim_source"]) if "claim_source" in o else None,
               "cascade": o.get("cascade", False), "screenshot": o.get("screenshot", False)}
        if "billing" in o and o["billing"] not in BILLING:
            raise WitnessError(422, "invalid-options", "options.billing: \"own-key\" (set by OneDroid) or absent")
        for k in ("keep", "allow_provider", "accept_untrusted", "second_question", "cascade", "screenshot"):
            if not isinstance(out[k], bool):
                raise WitnessError(422, "invalid-options", f"options.{k}: true or false")
        if out["visibility"] not in ("public", "private"):
            raise WitnessError(422, "invalid-options", "options.visibility: public or private")
        for k, lo, hi in (("keep_evidence_days", 0, 3650), ("panel", 1, 3), ("wait", 0, None)):
            v = out[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < lo or (hi is not None and v > hi):
                raise WitnessError(422, "invalid-options", f"options.{k}: an integer from {lo}" + (f" to {hi}" if hi else ""))
        out["wait"] = min(out["wait"], self.cfg.max_wait)  # a longer wait is served as the longest the witness holds a request
        if "models" in o:  # WM-3: {count: 1..5, require?} or {ids: [...], require?, max_credits_per_run?}
            try:
                out["models"] = judge_mod.models_option(o["models"])
            except ValueError as e:
                raise WitnessError(422, "invalid-request", str(e)) from None
        if out["keep"] or out["keep_evidence_days"]:
            raise WitnessError(422, "keep-not-served", "send keep: false and keep the record after the check with POST "
                                                       "/v1/records/{id}/keep (envelope, disclosure for a private record, "
                                                       "keep_evidence_days and the evidence bytes)")
        return out

    @staticmethod
    def _claim_source(c):
        """options.claim_source (judge.supports 1.3.0, D122): where the claim is published, exactly one of {"sha256": 64
        lowercase hex} (an evidence object) or {"url": an http(s) URL} (an observation of that page). Anything else is 422
        invalid-options."""
        if not isinstance(c, dict) or len(c) != 1:
            raise WitnessError(422, "invalid-options", "options.claim_source: exactly one of {sha256} or {url}")
        if "sha256" in c:
            if not isinstance(c["sha256"], str) or not HEX64.match(c["sha256"]):
                raise WitnessError(422, "invalid-options", "options.claim_source.sha256: 64 lowercase hex")
            return {"sha256": c["sha256"]}
        if "url" in c:
            try:
                methods.check_url(c["url"], "options.claim_source.url")
            except methods.ParamsError as e:
                raise WitnessError(422, "invalid-options", str(e)) from None
            return {"url": c["url"]}
        raise WitnessError(422, "invalid-options", "options.claim_source: exactly one of {sha256} or {url}")

    @staticmethod
    def _writer(w):
        """options.writer (W1b): {vendor: 1..64 characters, model?: 1..200 characters}, strings; the vendor is compared
        case-insensitively and kept lowercased. Anything else is 422 invalid-options."""
        if not isinstance(w, dict) or not w or not set(w) <= WRITER_KEYS or "vendor" not in w:
            raise WitnessError(422, "invalid-options", "options.writer: {vendor, model?}")
        v, m = w["vendor"], w.get("model")
        if not isinstance(v, str) or not 1 <= len(v.strip()) <= 64 or len(v) > 64:
            raise WitnessError(422, "invalid-options", "options.writer.vendor: a string of 1 to 64 characters")
        if "model" in w and (not isinstance(m, str) or not 1 <= len(m) <= 200):
            raise WitnessError(422, "invalid-options", "options.writer.model: a string of 1 to 200 characters")
        out = {"vendor": v.strip().lower()}
        if "model" in w:
            out["model"] = m
        out["maker"], out["excluded"] = writer_makers(out)  # recorded in options_used.writer: what was kept out
        return out

    def _label(self, label):
        if label is None:
            return None
        if not isinstance(label, str) or len(label) > 200:
            raise WitnessError(422, "invalid-label", "label: a string of at most 200 characters")
        return label

    def _claim(self, c):
        if not isinstance(c, dict):
            raise WitnessError(422, "invalid-claim", "claim: an object")
        if set(c) != CLAIM_KEYS:
            missing, extra = CLAIM_KEYS - set(c), set(c) - CLAIM_KEYS
            raise WitnessError(422, "invalid-claim", "claim: exactly {method, method_major, params, assertion, statement}"
                               + (f"; missing {', '.join(sorted(missing))}" if missing else "")
                               + (f"; unknown {', '.join(sorted(extra))}" if extra else ""))
        if not isinstance(c["method"], str) or not isinstance(c["method_major"], int) or isinstance(c["method_major"], bool):
            raise WitnessError(422, "invalid-claim", "claim.method: a string, claim.method_major: an integer")
        m = methods.get(c["method"])
        if m is None or m.major != c["method_major"]:
            raise WitnessError(422, "unknown-method", f"no method {c['method']!r} major {c['method_major']} (GET /v1/methods)")
        if not isinstance(c["assertion"], bool):
            raise WitnessError(422, "invalid-claim", "claim.assertion: true or false")
        if m.templates[False] is None and c["assertion"] is not True:
            raise WitnessError(422, "assertion-not-allowed", f"{m.id} has no false template: a false assertion is refused, "
                                                              "send assertion: true")
        if not isinstance(c["params"], dict):
            raise WitnessError(422, "invalid-params", "claim.params: an object")
        try:
            m.check_params(c["params"])
        except methods.ParamsError as e:
            raise WitnessError(422, "invalid-params", str(e)) from None
        if m.mechanical:
            if c["statement"] is not None:
                raise WitnessError(422, "statement-not-allowed",
                                   f"{m.id} is a mechanical method: statement must be null (the record's statement is its template)")
        elif not _text_ok(c["statement"], 4000):
            raise WitnessError(422, "invalid-claim", "claim.statement: 1 to 4,000 characters of NFC text")
        try:
            jcs.canonical(c)
        except jcs.CanonicalError as e:
            raise WitnessError(422, "invalid-claim", f"claim: {e}") from None
        return dict(c), m

    def _judge_checks(self, p, raw_options):
        """judge.supports before anything runs: a configured backend (else 503), the model setup (BD2; the legacy `panel: n`
        means {count: n, require: n}), no more models than configured, and a private claim only with allow_provider (§5.7)."""
        judge = self.cfg.judge
        if judge is None:
            raise WitnessError(503, "judge-not-configured", "this witness has no model backend; nothing was signed")
        if p.options["screenshot"] and p.options["cascade"]:  # 1.8.0: the screenshot goes to a plain call's chat models only
            raise WitnessError(422, "invalid-options", "options.screenshot is for a plain judge.supports call; send it without "
                                                       "options.cascade")
        if p.options["cascade"]:
            return self._cascade_checks(p, raw_options)
        if "models" in raw_options:
            models = dict(p.options["models"])  # parsed by _options (WM-3)
            if "panel" in raw_options and raw_options["panel"] != (models.get("count") or len(models.get("ids") or ())):
                raise WitnessError(422, "invalid-options", "options.panel and options.models disagree; send models only")
        else:
            models = {"shape": "count", "count": p.options["panel"], "require": p.options["panel"]}
        try:  # WM-3: the models to call, in order; an unlisted id is checked against OpenRouter's catalogue here, before anything runs
            p.selection = judge.resolve(models)
        except judge_mod.SelectionError as e:
            raise WitnessError(e.status, e.error, e.detail) from None
        # D122 PR 1b: a count-shaped selection may fall through to the rest of the ranking (a run that ends model-unavailable
        # or timeout passes its turn to the next ranked model); options.models.ids never does: the caller named its models
        p.fallback = tuple(judge.models[models["count"]:]) if models["shape"] == "count" else ()
        if p.options["visibility"] == "private" and not p.options["allow_provider"]:
            raise WitnessError(422, "provider-not-allowed", "a private judge.supports claim is read by a model provider: send "
                                                            "options.allow_provider: true to allow it, or make the claim public")
        w = p.options["writer"]
        if w is not None:  # W1b: the checker is never the writer's maker
            def same_vendor(m):  # the panel model's vendor field or id prefix, canonical, against every name kept out
                return bool({_canon_maker(m.vendor), _canon_maker(m.id.split("/", 1)[0])} & set(w["excluded"]))
            if models["shape"] == "count":  # the top `count` of the ranking after the drop
                ranked = [m for m in judge.models if not same_vendor(m)]
                kept, p.fallback = ranked[:models["count"]], tuple(ranked[models["count"]:])  # D122 PR 1b: no maker falls in
                p.writer_dropped = sum(1 for m in judge.models[:models["count"]] if same_vendor(m))
            else:
                kept = [m for m in p.selection if not same_vendor(m)]
                p.writer_dropped = len(p.selection) - len(kept)
            p.selection = kept
            if models["shape"] == "ids":
                models["ids"] = [m.id for m in kept]
            p.too_few = len(kept) < models["require"]  # no finding (model-unavailable), no model called or charged
        if p.options["second_question"] and not p.too_few:  # judge.supports 1.2.0 (brief-gaps W1)
            if p.claim["assertion"] is not True:
                raise WitnessError(422, "invalid-options", "options.second_question: an assertion true claim only (a fact "
                                                           "not shown does not show the statement false)")
            if not any(m.kind == "chat" for m in p.selection):
                raise WitnessError(422, "second-question-needs-chat-model", "options.second_question: the facts are listed by "
                                                                            "a chat model; a decision model writes no text. "
                                                                            "Add a chat model to options.models (GET "
                                                                            "/v1/models); nothing was run")
        if models["shape"] == "count":  # options_used records the shape used and the resolved ids
            models["ids"] = [m.id for m in p.selection]
        return models

    def _cascade_checks(self, p, raw_options):
        """options.cascade (judge.supports 1.4.0, D122 PR 2) before anything runs: refused (422 invalid-options) with
        options.models or the legacy panel (the cascade fixes its models), with options.second_question, or on an assertion
        false claim (measured on assertion true only); 503 cascade-not-configured without the cascade file or the check model;
        a private claim only with allow_provider. The writer's maker (Q5): every cascade model it made is skipped, and
        p.cascade_skip names them. Returns p.models = {"shape": "cascade"}; nothing is selected from the ranked list."""
        judge = self.cfg.judge
        for k in ("models", "panel"):
            if k in raw_options:
                raise WitnessError(422, "invalid-options", f"options.cascade and options.{k}: the cascade fixes its own models "
                                                           "(GET /v1/methods, judge.supports cascade); send one or the other")
        if p.options["second_question"]:
            raise WitnessError(422, "invalid-options", "options.cascade and options.second_question: the cascade asks no "
                                                       "second question; send one or the other")
        if p.claim["assertion"] is not True:
            raise WitnessError(422, "invalid-options", "options.cascade: an assertion true claim only (the cascade was "
                                                       "measured on assertion true claims)")
        if not judge.cascade_ready():
            raise WitnessError(503, "cascade-not-configured", "this witness has no cascade configured (its models or the "
                                                              "check model); nothing was run or signed")
        if p.options["visibility"] == "private" and not p.options["allow_provider"]:
            raise WitnessError(422, "provider-not-allowed", "a private judge.supports claim is read by a model provider: send "
                                                            "options.allow_provider: true to allow it, or make the claim public")
        p.selection = []
        w = p.options["writer"]
        if w is not None:  # Q5: a cascade model of the writer's maker is skipped, and the skip is in the record
            excluded = set(w["excluded"])
            # the check model too (trilix on #14): a checker of the writer's maker never decides whether a green closes
            p.cascade_skip = sorted({m.id for m in [s for _, _, s in judge.cascade_specs()] + [judge.check_model]
                                     if {_canon_maker(m.vendor), _canon_maker(m.id.split("/", 1)[0])} & excluded})
            p.writer_dropped = len(p.cascade_skip)
        return {"shape": "cascade"}

    @staticmethod
    def _model_key(billing, header):
        """Own model key (C1): the key for an own-key request, from X-Witness-Model-Key (422 model-key-missing when it is not
        there or is not one printable-ASCII token; the value is never echoed). Without billing own-key the header is ignored
        and None is returned, so it is never used."""
        if billing != "own-key":
            return None
        key = header.strip() if isinstance(header, str) else ""
        if not MODEL_KEY.match(key):
            raise WitnessError(422, "model-key-missing", f"options.billing own-key comes with the {MODEL_KEY_HEADER} header "
                                                         "(one key, printable ASCII, no spaces); nothing was signed")
        return key

    def _slots_text(self, m):
        def n(s):
            lo, hi = m.slot_counts[s]
            return f"{lo}" if lo == hi else f"{lo}-{hi}"
        return f"{m.id} takes exactly the slots " + ", ".join(f"{s} ({'|'.join(k)}, {n(s)})" for s, k in m.slots.items())

    def _evidence(self, m, items, p=None):
        if not isinstance(items, list):
            raise WitnessError(422, "wrong-evidence-slots", "evidence: a list")
        counts = {}
        for e in items:
            if not isinstance(e, dict) or not isinstance(e.get("slot"), str) or e.get("kind") not in KINDS:
                raise WitnessError(422, "invalid-evidence", "an evidence item is {slot, kind: object|url|observation|record, ...}")
            slot = e["slot"]
            if slot not in m.slots or e["kind"] not in m.slots[slot]:
                raise WitnessError(422, "wrong-evidence-slots", self._slots_text(m))
            counts[slot] = counts.get(slot, 0) + 1
        for slot, (lo, hi) in m.slot_counts.items():
            if not lo <= counts.get(slot, 0) <= hi:
                raise WitnessError(422, "wrong-evidence-slots", self._slots_text(m))
        out = []  # a kind outside the slot's kinds is refused above: judge.supports takes object and observation only (§2.2)
        for e in items:
            if e["kind"] == "url":
                out.append(self._url_item(e, m))
                continue
            if e["kind"] == "observation":
                out.append(self._obs_item(e, p, len(out)))
                continue
            if e["kind"] == "record":
                out.append(self._record_item(e))
                continue
            extra = set(e) - OBJECT_KEYS
            if extra:
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: unknown field(s) {', '.join(sorted(extra))}")
            if not isinstance(e.get("sha256"), str) or not HEX64.match(e["sha256"]):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: sha256 is 64 lowercase hex")
            if not isinstance(e.get("media_type"), str) or not MEDIA_TYPE.match(e["media_type"]):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: media_type like text/plain")
            if not _text_ok(e.get("name"), 255):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: name, 1 to 255 characters of NFC text")
            out.append({"slot": e["slot"], "kind": "object", "sha256": e["sha256"], "media_type": e["media_type"], "name": e["name"]})
        return out

    def _url_item(self, e, m=None):
        extra = set(e) - URL_ITEM_KEYS
        if extra:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: unknown field(s) {', '.join(sorted(extra))}")
        try:
            methods.check_url(e.get("url"))
        except methods.ParamsError as x:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: {x}") from None
        post_method = m is not None and m.id == "post.by-author"
        capture = e.get("capture", "post" if post_method else "page")
        if post_method:  # B5a: the post slot is observed with capture post, and only with it
            if capture != "post":
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: post.by-author observes with capture: post")
        elif capture == "post":
            raise WitnessError(422, "capture-not-served", f"evidence {e['slot']}: post captures come with post.by-author")
        elif capture not in ("page", "video"):
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: capture is page, post or video")
        max_age = e.get("max_age", 0)
        if not isinstance(max_age, int) or isinstance(max_age, bool) or not 0 <= max_age <= MAX_AGE:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: max_age, seconds from 0 to {MAX_AGE}")
        return {"slot": e["slot"], "kind": "url", "url": e["url"], "capture": capture, "max_age": max_age}

    def _record_item(self, e):
        extra = set(e) - RECORD_ITEM_KEYS
        if extra:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: unknown field(s) {', '.join(sorted(extra))}")
        if not isinstance(e.get("id"), str) or not HEX64.match(e["id"]):
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: id is the record id, 64 lowercase hex")
        return {"slot": e["slot"], "kind": "record", "id": e["id"]}

    def _obs_item(self, e, p, idx=None):
        extra = set(e) - OBS_ITEM_KEYS
        if extra:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: unknown field(s) {', '.join(sorted(extra))}")
        if not isinstance(e.get("id"), str) or not HEX64.match(e["id"]):
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: id is the observation id, 64 lowercase hex")
        out = {"slot": e["slot"], "kind": "observation", "id": e["id"]}
        if "envelope" in e:
            env = e["envelope"]
            if not isinstance(env, dict) or not isinstance(env.get("payload"), str) or not isinstance(env.get("signatures"), list):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: envelope is a DSSE envelope")
            out["envelope"] = env
        elif "key_list" in e or "files" in e:
            raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: key_list and files go with an envelope")
        if "key_list" in e:
            if not isinstance(e["key_list"], dict):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: key_list is the signer's key-list envelope")
            out["key_list"] = e["key_list"]
        if "files" in e:
            f = e["files"]
            if not isinstance(f, dict) or not all(isinstance(k, str) and FILE_NAME.match(k) and isinstance(v, str) for k, v in f.items()):
                raise WitnessError(422, "invalid-evidence", f"evidence {e['slot']}: files is {{name: standard base64}}")
            try:
                files = {k: base64.b64decode(v, validate=True) for k, v in f.items()}
            except (binascii.Error, ValueError):
                raise WitnessError(400, "malformed", f"evidence {e['slot']}: files are standard base64") from None
            if sum(len(b) for b in files.values()) > self.cfg.max_body_bytes:
                raise WitnessError(413, "too-large", "the observation files are too large")
            if p is not None:
                p.given_files[idx] = files
        return out

    def _objects(self, items, parts):
        objects = {}
        for e in items:
            data = None
            if e.get("content_b64") is not None:
                if not isinstance(e["content_b64"], str):
                    raise WitnessError(400, "malformed", f"evidence {e['slot']}: content_b64 is standard base64")
                if len(e["content_b64"]) > (self.cfg.max_object_bytes + 2) // 3 * 4 + 4:
                    raise WitnessError(413, "too-large", f"an evidence object is at most {self.cfg.max_object_bytes} bytes")
                try:
                    data = base64.b64decode(e["content_b64"], validate=True)
                except (binascii.Error, ValueError):
                    raise WitnessError(400, "malformed", f"evidence {e['slot']}: content_b64 is standard base64") from None
            elif e["sha256"] in parts:
                data = parts[e["sha256"]]
            if data is None:
                raise WitnessError(400, "missing-object", f"evidence {e['slot']}: send the bytes inline (content_b64) or as a "
                                                          f"multipart part named {e['sha256']}")
            if len(data) > self.cfg.max_object_bytes:
                raise WitnessError(413, "too-large", f"an evidence object is at most {self.cfg.max_object_bytes} bytes")
            if hashlib.sha256(data).hexdigest() != e["sha256"]:
                raise WitnessError(400, "hash-mismatch", f"evidence {e['slot']}: the bytes do not hash to the given sha256")
            objects[e["sha256"]] = data
        return objects

    def _agent_block(self, a):
        if a is None:
            return None
        if not isinstance(a, dict) or set(a) != AGENT_KEYS or not all(isinstance(a[k], str) for k in AGENT_KEYS):
            raise WitnessError(400, "invalid-agent", "agent: {agent_key_id, agent_sig, nonce, agent_time}, all strings")
        if not NONCE.match(a["nonce"]):
            raise WitnessError(400, "invalid-agent", "agent.nonce: 8 to 128 of A-Z a-z 0-9 _ . : -")
        if not ISO.match(a["agent_time"]):
            raise WitnessError(400, "invalid-agent", "agent.agent_time: like 2026-11-24T10:41:07Z")
        try:
            sig = base64.b64decode(a["agent_sig"], validate=True)
        except (binascii.Error, ValueError):
            sig = b""
        if len(sig) != 64:
            raise WitnessError(400, "invalid-agent", "agent.agent_sig: standard base64 of a 64-byte Ed25519 signature")
        return dict(a)

    def agent_message(self, p):
        refs = sorted([e["sha256"] for e in p.evidence if e["kind"] == "object"] + [e["url"] for e in p.evidence if e["kind"] == "url"]
                      + [e["id"] for e in p.evidence if e["kind"] in ("observation", "record")])
        return jcs.canonical({"witness_id": self.cfg.witness_id, "claim_id": ids.claim_id(p.claim), "evidence": refs,
                              "nonce": p.agent["nonce"], "agent_time": p.agent["agent_time"]})

    def _check_agent(self, p, now):
        """A check's agent block: the v1 message (agent_message, unchanged), the same checks as every action (A4)."""
        p.agent_row = self._verify_agent(p.account, p.agent, self.agent_message(p), now)

    def _screen(self, p, statement):
        ev = [dict(e, data=p.objects[e["sha256"]]) if e["kind"] == "object" else dict(e) for e in p.evidence]
        try:
            extra = list(getattr(p, "disclosed_texts", None) or ()) + screen.option_texts(p.options)
            self.screener.screen_public(p.claim, statement, ev, extra_texts=extra, disclosing=p.method.id == "record.disclose")
        except screen.ScreenRefused as e:
            raise WitnessError(422, e.code, e.detail) from None
        except screen.ScreenUnavailable as e:
            raise WitnessError(503, "screening-unavailable", f"a public claim cannot be screened now ({e}); nothing was signed") from None


def _url_key(u):
    """A URL as same_document compares it: scheme and host lowercased, path and query kept as given; None when not a URL."""
    if not isinstance(u, str):
        return None
    try:
        s = urllib.parse.urlsplit(u)
    except ValueError:
        return None
    if not s.scheme or not s.netloc:
        return None
    return (s.scheme.lower(), s.netloc.lower(), s.path, s.query)


def same_document(rows, claim_source):
    """judge.supports 1.3.0 (D122): the indices of the evidence rows options.claim_source names. An object row
    ({"kind": "object", "sha256"}) matches {"sha256"}; an observation row ({"kind": "observation", "url", "final_url"?})
    matches {"url"} when its requested or final URL is the same with scheme and host lowercased (path kept). None: []."""
    if not isinstance(claim_source, dict):
        return []
    want_sha, want_url = claim_source.get("sha256"), _url_key(claim_source.get("url"))
    out = []
    for i, r in enumerate(rows):
        if r.get("kind") == "object" and want_sha is not None and r.get("sha256") == want_sha:
            out.append(i)
        elif r.get("kind") == "observation" and want_url is not None and \
                any(_url_key(r.get(k)) == want_url for k in ("url", "final_url")):
            out.append(i)
    return out


def _index_of(p, e):
    """The position of evidence item e in p.evidence: given files and rows are kept by position, because judge.supports
    takes up to five items in one slot."""
    return next(i for i, x in enumerate(p.evidence) if x is e)


def read_key_file(path, what):
    """A 32-byte key from a file: standard base64 of 32 or more bytes, or the raw bytes."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        raw = base64.b64decode(data.strip(), validate=True)
    except (binascii.Error, ValueError):
        raw = data
    if len(raw) < 32:
        raise SystemExit(f"{what}: {path} holds fewer than 32 bytes")
    return raw


def random_key():
    return os.urandom(32)
