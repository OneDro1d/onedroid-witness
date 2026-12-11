"""The payload schemas the signer checks before it signs (ARCHITECTURE TB4): claim records (public §2.4, private §2.6),
observations (§2.3, public and private) and batch headers (§2.5). Anything else is refused. Hand-written checks: the
standard library has no JSON Schema validator."""
import re

from . import ids, jcs

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
CLAIM_TYPE = "https://onedroid.ai/witness/claim/v1"
OBSERVATION_TYPE = "https://onedroid.ai/witness/observation/v1"
BATCH_TYPE = "https://onedroid.ai/witness/batch-header/v1"
KEYLIST_TYPE = "https://onedroid.ai/witness/key-list/v1"
# M-20261128-SIGNER-KEYS B1: the signed receipt of a witness action (a check and an observation are their own receipts)
ACTION_TYPE = "https://onedroid.ai/witness/action/v1"
SEAL_CHARGE_TYPE = "https://onedroid.ai/witness/seal-charge/v1"  # decision 258: what one record's Base mainnet seal costs
ACTIONS = ("observe", "keep", "share-create", "share-revoke", "takedown", "delete", "delete-evidence", "unlist", "agent-key-register",
           "agent-key-revoke", "witness-key-rotate")
ACTION_KEYS = ("action", "target", "account", "agent", "at", "result", "witness")
AGENT_FIELDS = ("agent", "agent_key_id", "agent_sig", "nonce", "agent_time")
SIGNABLE = (CLAIM_TYPE, OBSERVATION_TYPE, BATCH_TYPE, ACTION_TYPE, SEAL_CHARGE_TYPE)
SEAL_CHARGE_KEYS = ("record_id", "account", "batch_id", "leaves", "chain", "tx_hash", "block", "block_time", "total_wei", "rate",
                    "credits", "usd", "share_wei", "reason", "at", "witness")
SEAL_CHARGE_REASONS = (None, "no-receipt", "receipt-invalid", "no-rate", "rate-invalid", "no-block-time", "rate-stale")
SEAL_RATE_KEYS = ("feed", "round_id", "answer", "decimals", "updated_at")

PUBLIC_KEYS = ("visibility", "claim", "statement", "evidence", "method", "finding", "outcome", "reason", "detail", "limits",
               "judgment", "attempt", "relied_on", "submitter", "options_used", "witnessed_at", "witness")
PRIVATE_KEYS = ("visibility", "body_commitment", "finding", "outcome", "reason", "method", "limits", "detail", "attempt",
                "options_used", "witnessed_at", "witness")
OUTCOMES = ("SUPPORTED", "NOT_SUPPORTED", "CANNOT_WITNESS")
NULL_REASONS = ("unreachable", "blocked", "robots-disallowed", "unreadable", "too-large", "timeout", "undecided",
                "judges-disagree", "possible-injection", "method-not-applicable", "evidence-untrusted", "model-unavailable",
                "self-reference", "exception-check-failed",  # these two: judge.supports 1.3.0 (D122)
                "exception-check-skipped",  # judge.supports 1.5.0: the check model's maker is the writer's (D122 option 2)
                # judge.supports 1.15.0 (fix (a)): a quote-less judged-contradicted whose reader check never answered
                "contradicted-check-failed", "contradicted-check-skipped", "contradicted-check-not-configured",
                "cascade-failed", "cascade-no-reader",  # judge.supports 1.4.0, the cascade (D122 PR 2)
                "judge-deadline",  # judge.supports 1.6.0: a cascade stage could not start before the call's deadline
                "page-not-loaded")  # judge.supports 1.7.0: an observation's page did not load (settle deadline, template)
OBS_PUBLIC_KEYS = ("requested_url", "final_url", "redirects", "fetched_at", "fetch_ms", "status", "resolved_ips", "tls", "robots",
                   "fetcher", "files", "canonicaliser", "platform", "visibility")
OBS_SETTLED_BY = ("network-idle", "text-stable", "deadline")
OBS_SHOWN_AS = ("text-download",)  # D143: an observation whose page the fetcher built from a downloaded text body
OBS_VIDEO_KEYS = ("media_sha256", "media_bytes", "duration_s", "frame_interval_s", "frames", "transcriber")
OBS_TRANSCRIBERS = ("whisper.cpp",)
OBS_VIA_SERVICES = ("apify",)  # D125: video.via.service
OBS_VIA_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.~/-]{0,99}")
PAGE_NOT_LOADED_WHY = ("settle-deadline", "unfilled-template", "loading-placeholder")  # judge.supports 1.7.0
BATCH_KEYS = ("witness", "batch_id", "root", "size", "opened_at", "closed_at", "interval_s", "key_id")
ANCHORING = ("public", "own")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")  # an observation's fetcher.image (brief FBID), matched in full
TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
TOKEN = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")


class SchemaError(ValueError):
    pass


def _need(cond, why):
    if not cond:
        raise SchemaError(why)


def _keys(obj, keys, where):
    _need(isinstance(obj, dict), f"{where}: an object")
    _need(set(obj) == set(keys), f"{where}: exactly the fields {sorted(keys)}, got {sorted(obj)}")


def _str(v, where, max_len=20000):
    _need(isinstance(v, str) and 0 < len(v) <= max_len, f"{where}: a non-empty string")


def _int(v, where, lo=0):
    _need(isinstance(v, int) and not isinstance(v, bool) and v >= lo, f"{where}: an integer >= {lo}")


def _time(v, where):
    _need(isinstance(v, str) and TIME.match(v), f"{where}: an RFC 3339 UTC time like 2026-11-24T10:41:07Z")


def _hex(v, where):
    _need(isinstance(v, str) and HEX64.match(v), f"{where}: 64 lowercase hex")


def _fetcher(f, keys):
    """An observation's fetcher block: exactly `keys`, plus `image` (brief FBID: the fetcher image that made the capture,
    `sha256:<64 lowercase hex>`) when the fetcher sent one; an observation without it keeps exactly the old fields."""
    _keys(f, keys + (("image",) if isinstance(f, dict) and "image" in f else ()), "fetcher")
    if "image" in f:
        _need(isinstance(f["image"], str) and IMAGE_DIGEST.fullmatch(f["image"]), "fetcher.image: sha256:<64 lowercase hex>")


def check_statement(stmt, predicate_type, subject_name):
    _keys(stmt, ("_type", "subject", "predicateType", "predicate"), "statement")
    _need(stmt["_type"] == STATEMENT_TYPE, "statement: _type must be in-toto Statement v1")
    _need(stmt["predicateType"] == predicate_type, "statement: predicateType does not match the request")
    sub = stmt["subject"]
    _need(isinstance(sub, list) and len(sub) == 1, "subject: exactly one entry")
    _keys(sub[0], ("name", "digest"), "subject[0]")
    if subject_name is not None:
        _need(sub[0]["name"] == subject_name, f"subject[0].name must be {subject_name!r}")
    _keys(sub[0]["digest"], ("sha256",), "subject[0].digest")
    _hex(sub[0]["digest"]["sha256"], "subject[0].digest.sha256")


def _method(m):
    _keys(m, ("id", "version", "code_sha256", "runtime"), "method")
    _need(isinstance(m["id"], str) and TOKEN.match(m["id"]), "method.id")
    _need(isinstance(m["version"], str) and re.match(r"^\d+\.\d+\.\d+$", m["version"]), "method.version: semver")
    _hex(m["code_sha256"], "method.code_sha256")
    _str(m["runtime"], "method.runtime", 64)


def _offset(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _detail(d):
    """Scalars only (numbers, enums, offsets, lengths), never evidence text. judge.supports 1.3.0 (D122) adds two lists of
    offsets: self_reference [{source, start, end}] (the masked spans) and same_document [source indices]."""
    _need(isinstance(d, dict), "detail: an object")
    for k, v in d.items():
        if k == "self_reference" and isinstance(v, list):
            _need(all(isinstance(x, dict) and set(x) == {"source", "start", "end"} and all(_offset(x[f]) for f in x)
                      and x["start"] < x["end"] for x in v), "detail.self_reference: [{source, start, end}] offsets only")
            continue
        if k == "same_document" and isinstance(v, list):
            _need(all(_offset(x) for x in v), "detail.same_document: source indices only")
            continue
        if k == "page_not_loaded" and isinstance(v, list):  # judge.supports 1.7.0: [{source, why}], why an enum
            _need(all(isinstance(x, dict) and set(x) == {"source", "why"} and _offset(x["source"])
                      and x["why"] in PAGE_NOT_LOADED_WHY for x in v),
                  f"detail.page_not_loaded: [{{source, why}}], why one of {list(PAGE_NOT_LOADED_WHY)}")
            continue
        _need(isinstance(v, (int, str, bool)) or v is None, f"detail.{k}: numbers, enums, offsets and lengths only")
        _need(not isinstance(v, str) or len(v) <= 64, f"detail.{k}: enums only, never evidence text")


def _attempt(a):
    _keys(a, ("n", "prior", "window_days", "scope"), "attempt")
    _int(a["n"], "attempt.n", 1)
    _keys(a["prior"], OUTCOMES, "attempt.prior")
    for o in OUTCOMES:
        _int(a["prior"][o], f"attempt.prior.{o}")
    _need(a["n"] == 1 + sum(a["prior"].values()), "attempt.n must be 1 + the prior answers")
    _int(a["window_days"], "attempt.window_days", 1)
    _need(a["scope"] == "account", "attempt.scope must be account")


def _common(p, witness):
    f, o, r = p["finding"], p["outcome"], p["reason"]
    _need(f is None or (isinstance(f, str) and TOKEN.match(f)), "finding: a finding name or null")
    _need(o in OUTCOMES, f"outcome: one of {OUTCOMES}")
    if f is None:
        _need(r in NULL_REASONS, "reason: one of the no-finding reasons when finding is null")
        _need(o == "CANNOT_WITNESS", "outcome: CANNOT_WITNESS when there is no finding")
    else:
        _need(r == f, "reason must equal finding")
    _method(p["method"])
    _str(p["limits"], "limits", 1000)
    _detail(p["detail"])
    _attempt(p["attempt"])
    _need(isinstance(p["options_used"], dict), "options_used: an object")
    _time(p["witnessed_at"], "witnessed_at")
    _keys(p["witness"], ("id", "key_id", "key_list_seq"), "witness")
    _int(p["witness"]["key_list_seq"], "witness.key_list_seq", 1)
    if witness is not None:
        _need(p["witness"]["id"] == witness["id"], "witness.id is not this witness")
        _need(p["witness"]["key_id"] == witness["key_id"], "witness.key_id is not the signer's key")
        _need(p["witness"]["key_list_seq"] == witness["key_list_seq"], "witness.key_list_seq is not the current key list")


def check_claim(stmt, witness=None):
    check_statement(stmt, CLAIM_TYPE, "claim")
    p = stmt["predicate"]
    _need(isinstance(p, dict) and p.get("visibility") in ("public", "private"), "predicate.visibility: public or private")
    if p["visibility"] == "private":
        _keys(p, PRIVATE_KEYS, "private predicate")
        _hex(p["body_commitment"], "body_commitment")
        _common(p, witness)
        return
    _keys(p, PUBLIC_KEYS, "public predicate")
    c = p["claim"]
    _keys(c, ("method", "method_major", "params", "assertion", "statement"), "claim")
    _need(c["method"] == p["method"]["id"], "claim.method must be method.id")
    _int(c["method_major"], "claim.method_major", 1)
    _need(isinstance(c["params"], dict), "claim.params: an object")
    _need(isinstance(c["assertion"], bool), "claim.assertion: true or false")
    _need(c["statement"] is None or isinstance(c["statement"], str), "claim.statement: a string or null")
    _need(stmt["subject"][0]["digest"]["sha256"] == ids.claim_id(c), "subject digest must be the claim id")
    _str(p["statement"], "statement", 8000)
    _need(isinstance(p["evidence"], list), "evidence: a list")
    for e in p["evidence"]:
        _need(isinstance(e, dict) and isinstance(e.get("slot"), str) and e.get("kind") in ("object", "url", "observation", "record"),
              "evidence item: {slot, kind, ...}")
    _need(p["judgment"] is None or isinstance(p["judgment"], dict), "judgment: null or an object")
    _need(isinstance(p["relied_on"], list), "relied_on: a list")
    _need(isinstance(p["submitter"], dict) and isinstance(p["submitter"].get("account"), str), "submitter.account")
    _need(set(p["submitter"]) in ({"account"}, {"account", "agent", "agent_key_id", "agent_sig", "nonce", "agent_time"}),
          "submitter: {account} or the agent fields")
    _common(p, witness)


def check_observation(stmt, witness=None):
    check_statement(stmt, OBSERVATION_TYPE, None)
    p = stmt["predicate"]
    _need(isinstance(p, dict) and p.get("visibility") in ("public", "private"), "predicate.visibility: public or private")
    if p["visibility"] == "private":
        _need(stmt["subject"][0]["name"] == "observation", "a private observation's subject is named observation")
        _keys(p, ("visibility", "body_commitment", "fetched_at", "fetcher"), "private observation")
        _hex(p["body_commitment"], "body_commitment")
        _need(stmt["subject"][0]["digest"]["sha256"] == p["body_commitment"], "subject digest must be the body commitment")
        _time(p["fetched_at"], "fetched_at")
        _fetcher(p["fetcher"], ("id", "version"))
        return
    # render (brief witness-render-video-2026-12-04 part 1): a newer fetcher's {settled_by, settle_ms}; an older
    # observation has none and keeps exactly the old fields
    # video (part 4): a `capture: video` observation's {media_sha256, media_bytes, duration_s, frame_interval_s, frames,
    # transcriber}; every other observation has none
    # shown_as (D143): "text-download" on a capture whose page the fetcher built from a downloaded text body
    optional = tuple(k for k in ("render", "video", "shown_as") if isinstance(p, dict) and k in p)
    _keys(p, OBS_PUBLIC_KEYS + optional, "public observation")
    if "shown_as" in p:
        _need(p["shown_as"] in OBS_SHOWN_AS, f"shown_as: one of {list(OBS_SHOWN_AS)}")
    if "render" in p:
        _keys(p["render"], ("settled_by", "settle_ms"), "render")
        _need(p["render"]["settled_by"] in OBS_SETTLED_BY, f"render.settled_by: one of {list(OBS_SETTLED_BY)}")
        _int(p["render"]["settle_ms"], "render.settle_ms")
    if "video" in p:
        v = p["video"]
        # via (D125): {service "apify", actor, run_id} when the witness had a YouTube video downloaded through Apify
        _keys(v, OBS_VIDEO_KEYS + (("via",) if isinstance(v, dict) and "via" in v else ()), "video")
        if "via" in v:
            _keys(v["via"], ("service", "actor", "run_id"), "video.via")
            _need(v["via"]["service"] in OBS_VIA_SERVICES, f"video.via.service: one of {list(OBS_VIA_SERVICES)}")
            for k in ("actor", "run_id"):
                _need(isinstance(v["via"][k], str) and OBS_VIA_TEXT.fullmatch(v["via"][k]) is not None,
                      f"video.via.{k}: letters, digits, _ . ~ / -, at most 100")
        _hex(v["media_sha256"], "video.media_sha256")
        for k in ("media_bytes", "duration_s", "frames"):
            _int(v[k], f"video.{k}")
        _int(v["frame_interval_s"], "video.frame_interval_s", 1)
        _need(v["frame_interval_s"] <= 30, "video.frame_interval_s: at most 30")
        _keys(v["transcriber"], ("engine", "model", "model_sha256"), "video.transcriber")
        _need(v["transcriber"]["engine"] in OBS_TRANSCRIBERS, f"video.transcriber.engine: one of {list(OBS_TRANSCRIBERS)}")
        _str(v["transcriber"]["model"], "video.transcriber.model", 64)
        _hex(v["transcriber"]["model_sha256"], "video.transcriber.model_sha256")
    _str(p["requested_url"], "requested_url")
    _str(p["final_url"], "final_url")
    _need(stmt["subject"][0]["name"] == p["final_url"], "subject name must be the final URL")
    _need(stmt["subject"][0]["digest"]["sha256"] == ids.sha256_hex(jcs.canonical(p)),
          "subject digest must be H(canonical manifest)")
    _need(p["visibility"] == "public", "visibility")
    _need(p["platform"] is None or isinstance(p["platform"], dict), "platform: null or an object")
    _fetcher(p["fetcher"], ("id", "version", "browser", "viewport"))
    _time(p["fetched_at"], "fetched_at")
    _int(p["fetch_ms"], "fetch_ms")
    _int(p["status"], "status")
    _need(isinstance(p["files"], list), "files: a list")
    for f in p["files"]:
        _need(isinstance(f, dict) and isinstance(f.get("name"), str), "files[]: {name, sha256, ...}")
        _hex(f.get("sha256"), f"files[{f.get('name')}].sha256")
    _need(p["canonicaliser"] == "canon/1", "canonicaliser must be canon/1")


def check_batch_header(header, witness=None):
    # own model key (C2): a header may carry `anchoring` ("public" | "own"); a header without it is public (older seals)
    if isinstance(header, dict) and "anchoring" in header:
        _need(header["anchoring"] in ANCHORING, f"anchoring: one of {list(ANCHORING)}")
        _keys(header, BATCH_KEYS + ("anchoring",), "batch header")
    else:
        _keys(header, BATCH_KEYS, "batch header")
    _str(header["witness"], "witness", 256)
    _hex(header["batch_id"], "batch_id")
    _hex(header["root"], "root")
    _int(header["size"], "size", 1)
    _time(header["opened_at"], "opened_at")
    _time(header["closed_at"], "closed_at")
    _int(header["interval_s"], "interval_s", 1)
    if witness is not None:
        _need(header["witness"] == witness["id"], "witness is not this witness")
        _need(header["key_id"] == witness["key_id"], "key_id is not the signer's key")


def check_action(stmt, witness=None):
    """B1: {action, target, account, agent: null | the five agent fields, at, result, witness}; subject "action" with
    digest H(canonical predicate)."""
    check_statement(stmt, ACTION_TYPE, "action")
    p = stmt["predicate"]
    _keys(p, ACTION_KEYS, "action predicate")
    _need(p["action"] in ACTIONS, f"action: one of {list(ACTIONS)}")
    _str(p["target"], "target", 4096)
    _str(p["account"], "account", 256)
    _str(p["result"], "result", 200)
    _time(p["at"], "at")
    if p["agent"] is not None:
        _keys(p["agent"], AGENT_FIELDS, "agent")
        for k in AGENT_FIELDS:
            _str(p["agent"][k], f"agent.{k}", 512)
    _keys(p["witness"], ("id", "key_id", "key_list_seq"), "witness")
    _int(p["witness"]["key_list_seq"], "witness.key_list_seq", 1)
    if witness is not None:
        _need(p["witness"]["id"] == witness["id"], "witness.id is not this witness")
        _need(p["witness"]["key_id"] == witness["key_id"], "witness.key_id is not the signer's key")
        _need(p["witness"]["key_list_seq"] == witness["key_list_seq"], "witness.key_list_seq is not the current key list")
    _need(stmt["subject"][0]["digest"]["sha256"] == ids.sha256_hex(jcs.canonical(p)), "subject digest must be H(canonical predicate)")


def seal_charge_statement(predicate):
    """Decision 258: the in-toto statement of one record's seal charge; subject "seal-charge" with digest H(canonical
    predicate), as an action receipt's."""
    return {"_type": STATEMENT_TYPE, "subject": [{"name": "seal-charge", "digest": {"sha256": ids.sha256_hex(jcs.canonical(predicate))}}],
            "predicateType": SEAL_CHARGE_TYPE, "predicate": predicate}


def _opt_str(v, where, max_len):
    _need(v is None or (isinstance(v, str) and 0 < len(v) <= max_len), f"{where}: null or a non-empty string")


def check_seal_charge(stmt, witness=None):
    """Decision 258: {record_id, account, batch_id, leaves, chain "base", tx_hash, block, block_time, total_wei, rate, credits >= 1,
    usd, share_wei, reason, at, witness}. Amounts are decimal strings (or null when the reason says why), never numbers."""
    check_statement(stmt, SEAL_CHARGE_TYPE, "seal-charge")
    p = stmt["predicate"]
    _keys(p, SEAL_CHARGE_KEYS, "seal-charge predicate")
    _hex(p["record_id"], "record_id")
    _hex(p["batch_id"], "batch_id")
    _str(p["account"], "account", 256)
    _int(p["leaves"], "leaves", 1)
    _need(p["chain"] == "base", "chain: base (only a Base mainnet seal is charged)")
    _str(p["tx_hash"], "tx_hash", 80)
    _need(p["block"] is None or (isinstance(p["block"], int) and not isinstance(p["block"], bool) and p["block"] >= 0),
          "block: null or an integer >= 0")
    _need(p["block_time"] is None or (isinstance(p["block_time"], str) and TIME.match(p["block_time"])), "block_time: null or a time")
    for k in ("total_wei", "usd", "share_wei"):
        _opt_str(p[k], k, 80)
    _int(p["credits"], "credits", 1)
    _need(p["reason"] in SEAL_CHARGE_REASONS, f"reason: one of {list(SEAL_CHARGE_REASONS)}")
    if p["rate"] is not None:
        _keys(p["rate"], SEAL_RATE_KEYS, "rate")
    _time(p["at"], "at")
    _keys(p["witness"], ("id", "key_id", "key_list_seq"), "witness")
    _int(p["witness"]["key_list_seq"], "witness.key_list_seq", 1)
    if witness is not None:
        _need(p["witness"]["id"] == witness["id"], "witness.id is not this witness")
        _need(p["witness"]["key_id"] == witness["key_id"], "witness.key_id is not the signer's key")
        _need(p["witness"]["key_list_seq"] == witness["key_list_seq"], "witness.key_list_seq is not the current key list")
    _need(stmt["subject"][0]["digest"]["sha256"] == ids.sha256_hex(jcs.canonical(p)), "subject digest must be H(canonical predicate)")


def check(predicate_type, payload, witness=None):
    """Raise SchemaError unless payload is a valid payload of predicate_type (and canonicalisable: integers only)."""
    _need(predicate_type in SIGNABLE, f"predicateType {predicate_type!r} is not signed by this signer")
    try:
        jcs.canonical(payload)
    except jcs.CanonicalError as e:
        raise SchemaError(f"not canonicalisable: {e}") from None
    if predicate_type == CLAIM_TYPE:
        check_claim(payload, witness)
    elif predicate_type == OBSERVATION_TYPE:
        check_observation(payload, witness)
    elif predicate_type == ACTION_TYPE:
        check_action(payload, witness)
    elif predicate_type == SEAL_CHARGE_TYPE:
        check_seal_charge(payload, witness)
    else:
        check_batch_header(payload, witness)
