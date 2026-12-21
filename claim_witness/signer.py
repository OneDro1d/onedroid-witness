"""The signer sidecar (ARCHITECTURE §2 and TB4, SPEC §7.1 and §7.4): the only process holding the witness key.

- It listens on a Unix socket whose path comes from WITNESS_SIGNER_SOCKET only; it has no network listener.
- A request is one JSON line {"op": "sign", "predicateType", "payload"} (or {"op": "info"}); the answer is one JSON line.
- It signs only claim, observation and batch-header payloads that pass their schema (schemas.py), with this witness's id,
  its own key id and the current key list's sequence number, and a time within 300 s of its clock.
- Every signature is appended to the signing log (seq, payload id, predicateType, time) before the answer goes back.
- Key lists are signed only by the operator command (`python -m claim_witness signer keylist init|rotate`), run inside the
  container, with the outgoing and the incoming key; they are logged too.
- M-20261128-SIGNER-KEYS C2: the op {"op": "rotate", "reason"?, "revoke"?} makes a new seed here (os.urandom(32)), stores it
  sealed under the wrap key (WITNESS_SIGNER_WRAP_KEY_FILE, crypto.seal_box(wrap, "signer-key/1|" + key_id)) in signer_keys,
  signs key list n+1 with the outgoing and the incoming key, then switches to it under the lock. The seed never leaves this
  process: it is not in any answer and is never printed. Without a wrap key the op is refused ("rotation is not configured").
- C3: at start, the sealed seed of the latest key list's current key when signer_keys holds it, else WITNESS_SIGNING_KEY_FILE.
- Action receipts (B1, predicateType action/v1) are signed like claims; their `at` follows the 300 s rule.
"""
import argparse
import base64
import calendar
import hashlib
import json
import os
import socketserver
import stat
import sys
import threading
import time

from . import crypto, dsse, ids, jcs, schemas
from .schemas import ACTION_TYPE, BATCH_TYPE, CLAIM_TYPE, KEYLIST_TYPE, OBSERVATION_TYPE, SEAL_CHARGE_TYPE
from .storage import TIERS

BATCH_PAYLOAD_TYPE = "application/vnd.onedroid.witness.batch-header+json"
MAX_REQUEST = 8 << 20
TIME_SKEW = 300


class Refused(Exception):
    pass


class SignerUnavailable(Exception):
    pass


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))


def parse_iso(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


def read_seed(path):
    """A 32-byte Ed25519 seed from a file: standard base64 of 32 bytes (or of 64 bytes seed||public), or the raw bytes."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        raw = base64.b64decode(data.strip(), validate=True)
    except ValueError:
        raw = data
    if len(raw) == 64:
        raw = raw[:32]
    if len(raw) != 32:
        raise SystemExit(f"{path}: not an Ed25519 seed (32 bytes, base64 or raw)")
    return raw


SEALED_CONTEXT = "signer-key/1|"
WRAP_ENV = "WITNESS_SIGNER_WRAP_KEY_FILE"


def read_wrap_key(path):
    """The 32-byte wrap key (standard base64 of 32 bytes) from WITNESS_SIGNER_WRAP_KEY_FILE, or None when the variable is
    empty or the file is absent (an optional Secret that was never made): rotation is then not configured."""
    path = (path or "").strip()
    if not path or not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        data = f.read().strip()
    try:
        raw = base64.b64decode(data, validate=True)
    except ValueError:
        raw = b""
    if len(raw) != 32:
        raise SystemExit(f"{WRAP_ENV}: the file does not hold standard base64 of 32 bytes")
    return raw


def current_key_entry(predicate):
    """The key list's current key: neither ended nor revoked (None when there is none)."""
    live = [k for k in predicate["keys"] if not k.get("valid_to") and not k.get("revoked_at")]
    return live[-1] if live else None


def load_signing_key(storage, witness_id, wrap_key, file_seed, file_key_id):
    """C3: (seed, key_id) the signer starts with. When signer_keys holds the latest key list's current key, its sealed seed
    (which needs the wrap key: without it, or with a wrong one, the signer refuses to start); else the key file's seed and
    WITNESS_KEY_ID, which SignerCore then requires to be current (as before)."""
    latest = storage.latest_key_list()
    if latest is not None:
        pred = _predicate_of(latest["envelope"])
        cur = current_key_entry(pred) if pred.get("witness") == witness_id else None
        row = storage.get_signer_key(cur["key_id"]) if cur is not None else None
        if row is not None:
            if wrap_key is None:
                raise SystemExit(f"the current key {cur['key_id']} of key list {pred['seq']} was made by a rotation and is stored "
                                 f"sealed; the signer needs {WRAP_ENV} (the Secret claim-witness-signer-wrap) to start")
            try:
                seed = crypto.open_box(wrap_key, SEALED_CONTEXT + cur["key_id"], row["sealed"])
            except Exception:
                raise SystemExit(f"the sealed key {cur['key_id']} does not open with {WRAP_ENV}: the wrap key is not the one "
                                 "it was sealed with") from None
            if base64.b64encode(crypto.ed25519_public(seed)).decode() != cur["public"]:
                raise SystemExit(f"the sealed key {cur['key_id']} does not match its key list entry")
            return seed, cur["key_id"]
    if file_seed is None or not file_key_id:
        raise SystemExit("WITNESS_SIGNING_KEY_FILE and WITNESS_KEY_ID are required")
    return file_seed, file_key_id


# --------------------------------------------------------------------------------------------------------------------- key lists


def _keylist_envelope(storage, predicate, signers, now):
    stmt = {"_type": dsse.STATEMENT_TYPE, "subject": [{"name": "key-list", "digest": {"sha256": ids.sha256_hex(jcs.canonical(predicate))}}],
            "predicateType": KEYLIST_TYPE, "predicate": predicate}
    raw = jcs.canonical(stmt)
    env = dsse.sign(raw, signers)
    storage.put_key_list(predicate["seq"], env, ids.sha256_hex(raw), now)
    storage.append_signing_log(ids.record_id(raw), KEYLIST_TYPE, now, leaf=ids.leaf_hash(raw))
    return env


def _predicate_of(env):
    return json.loads(dsse.payload_bytes(env))["predicate"]


def keylist_init(storage, seed, key_id, witness_id, clock=time.time, batch_interval_s=3600, log_keys=None):
    """Key list 1, signed by its one key. Refused (SystemExit) when a key list exists. `log_keys` (decision 273) is added only
    when given, so a key list without a transparency-log key is byte for byte what it was."""
    if storage.latest_key_list() is not None:
        raise SystemExit("a key list exists already: use `keylist rotate`")
    now = int(clock())
    pred = {"witness": witness_id, "seq": 1,
            "keys": [{"key_id": key_id, "alg": "ed25519", "public": base64.b64encode(crypto.ed25519_public(seed)).decode(),
                      "valid_from": iso(now), "valid_to": None, "revoked_at": None, "revoke_reason": None}],
            "sealers": [], "batch_interval_s": int(batch_interval_s)}
    if log_keys is not None:
        try:
            pred["log_keys"] = check_log_keys(log_keys)
        except Refused as e:
            raise SystemExit(str(e)) from None
    return _keylist_envelope(storage, pred, [(key_id, seed)], now)


SEALER_CHAINS = ("base-sepolia", "base", "lab-qbft")  # D6: base (Base mainnet, 8453), so a rotation can name its sealer
SEALER_FIELDS = {"chain", "address", "valid_from", "valid_to"}
MAX_SEALERS = 16


def _utc_text(v):
    if not isinstance(v, str):
        return False
    try:
        return iso(parse_iso(v)) == v
    except (ValueError, OverflowError):
        return False


def check_sealers(sealers):
    """W-9: the key list's `sealers`, who may send an anchor transaction and when. A list (at most 16) of exactly
    {chain, address, valid_from, valid_to}: chain base-sepolia, base or lab-qbft, address 0x + 40 lowercase hex, valid_from a UTC
    time YYYY-MM-DDTHH:MM:SSZ, valid_to null or such a time not before valid_from. Answers a copy; Refused otherwise."""
    if not isinstance(sealers, list) or len(sealers) > MAX_SEALERS:
        raise Refused(f"sealers: a list of at most {MAX_SEALERS} entries")
    out = []
    for i, s in enumerate(sealers):
        where = f"sealers[{i}]"
        if not isinstance(s, dict) or set(s) != SEALER_FIELDS:
            raise Refused(f"{where}: exactly {{chain, address, valid_from, valid_to}}")
        if s["chain"] not in SEALER_CHAINS:
            raise Refused(f"{where}.chain: one of {list(SEALER_CHAINS)}")
        a = s["address"]
        if not (isinstance(a, str) and len(a) == 42 and a.startswith("0x") and all(c in "0123456789abcdef" for c in a[2:])):
            raise Refused(f"{where}.address: 0x and 40 lowercase hex digits")
        if not _utc_text(s["valid_from"]):
            raise Refused(f"{where}.valid_from: a UTC time YYYY-MM-DDTHH:MM:SSZ")
        if s["valid_to"] is not None and (not _utc_text(s["valid_to"]) or s["valid_to"] < s["valid_from"]):
            raise Refused(f"{where}.valid_to: null, or a UTC time YYYY-MM-DDTHH:MM:SSZ not before valid_from")
        out.append({"chain": s["chain"], "address": a, "valid_from": s["valid_from"], "valid_to": s["valid_to"]})
    return out


LOG_KEY_FIELDS = {"purpose", "alg", "public", "log", "valid_from", "valid_to"}
LOG_FIELDS = {"url", "origin", "key"}
LOG_PURPOSE = "rekor-entries"
MAX_LOG_KEYS = 16
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _b64(v, n=None):
    try:
        raw = base64.b64decode(v, validate=True) if isinstance(v, str) else None
    except ValueError:
        return None
    return raw if raw is not None and (n is None or len(raw) == n) else None


def check_log_keys(log_keys):
    """README decision 273 (trilix's option A): the key list's `log_keys`, the keys that sign this witness's transparency-log
    entries. A list (at most 16) of exactly {purpose, alg, public, log, valid_from, valid_to}: purpose rekor-entries, alg
    ecdsa-p256, public a P-256 SubjectPublicKeyInfo (standard base64, 91 bytes), log exactly {url (https://), origin (one
    line), key (the log's Ed25519 SubjectPublicKeyInfo, base64)}, valid_from a UTC time, valid_to null or a UTC time not
    before valid_from. Answers a copy; Refused otherwise."""
    if not isinstance(log_keys, list) or len(log_keys) > MAX_LOG_KEYS:
        raise Refused(f"log_keys: a list of at most {MAX_LOG_KEYS} entries")
    out = []
    for i, k in enumerate(log_keys):
        where = f"log_keys[{i}]"
        if not isinstance(k, dict) or set(k) != LOG_KEY_FIELDS:
            raise Refused(f"{where}: exactly {{purpose, alg, public, log, valid_from, valid_to}}")
        if k["purpose"] != LOG_PURPOSE:
            raise Refused(f"{where}.purpose: {LOG_PURPOSE}")
        if k["alg"] != "ecdsa-p256":
            raise Refused(f"{where}.alg: ecdsa-p256 (Rekor v2 takes Ed25519 only pre-hashed)")
        pub = _b64(k["public"], 91)
        if pub is None or not pub.startswith(P256_SPKI_PREFIX):
            raise Refused(f"{where}.public: a P-256 SubjectPublicKeyInfo in standard base64")
        log = k["log"]
        if not isinstance(log, dict) or set(log) != LOG_FIELDS:
            raise Refused(f"{where}.log: exactly {{url, origin, key}}")
        if not (isinstance(log["url"], str) and log["url"].startswith("https://") and len(log["url"]) <= 512
                and not any(c.isspace() for c in log["url"])):
            raise Refused(f"{where}.log.url: an https:// URL")
        if not (isinstance(log["origin"], str) and 0 < len(log["origin"]) <= 253 and "\n" not in log["origin"]):
            raise Refused(f"{where}.log.origin: the log's checkpoint origin, one line")
        lk = _b64(log["key"], 44)
        if lk is None or lk[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise Refused(f"{where}.log.key: the log's Ed25519 SubjectPublicKeyInfo in standard base64")
        if not _utc_text(k["valid_from"]):
            raise Refused(f"{where}.valid_from: a UTC time YYYY-MM-DDTHH:MM:SSZ")
        if k["valid_to"] is not None and (not _utc_text(k["valid_to"]) or k["valid_to"] < k["valid_from"]):
            raise Refused(f"{where}.valid_to: null, or a UTC time YYYY-MM-DDTHH:MM:SSZ not before valid_from")
        out.append({"purpose": LOG_PURPOSE, "alg": "ecdsa-p256", "public": k["public"],
                    "log": {"url": log["url"], "origin": log["origin"], "key": log["key"]},
                    "valid_from": k["valid_from"], "valid_to": k["valid_to"]})
    return out


def listed_log_key(pred, public_b64, at):
    """The key list's log_keys entry for this public key, valid at `at` (epoch seconds), or None."""
    for k in (pred or {}).get("log_keys") or []:
        if k.get("public") == public_b64 and k.get("purpose") == LOG_PURPOSE and parse_iso(k["valid_from"]) <= at \
                and (k.get("valid_to") is None or at <= parse_iso(k["valid_to"])):
            return k
    return None


def keylist_rotate(storage, out_seed, out_key_id, in_seed, in_key_id, witness_id, clock=time.time, revoke_reason=None,
                   sealers=None, log_keys=None):
    """Key list n+1: the outgoing key ends (valid_to now; revoked_at now with a reason when revoking), the incoming key
    starts. Signed by both (SPEC §7.4)."""
    latest = storage.latest_key_list()
    if latest is None:
        raise SystemExit("no key list yet: use `keylist init`")
    prev = _predicate_of(latest["envelope"])
    if prev["witness"] != witness_id:
        raise SystemExit(f"the current key list is for {prev['witness']}, not {witness_id}")
    keys = [dict(k) for k in prev["keys"]]
    by_id = {k["key_id"]: k for k in keys}
    out = by_id.get(out_key_id)
    out_pub = base64.b64encode(crypto.ed25519_public(out_seed)).decode()
    if out is None or out["public"] != out_pub or out.get("revoked_at") or out.get("valid_to"):
        raise SystemExit(f"{out_key_id}: not the current key of this list, or the key file does not hold it")
    if in_key_id in by_id:
        raise SystemExit(f"{in_key_id}: already in the key list")
    now = int(clock())
    out["valid_to"] = iso(now)
    if revoke_reason:
        out["revoked_at"], out["revoke_reason"] = iso(now), str(revoke_reason)
    keys.append({"key_id": in_key_id, "alg": "ed25519", "public": base64.b64encode(crypto.ed25519_public(in_seed)).decode(),
                 "valid_from": iso(now), "valid_to": None, "revoked_at": None, "revoke_reason": None})
    pred = dict(prev, seq=prev["seq"] + 1, keys=keys)
    if sealers is not None:  # W-9: replaces the list; absent = carried over
        try:
            pred["sealers"] = check_sealers(sealers)
        except Refused as e:
            raise SystemExit(str(e)) from None
    if log_keys is not None:  # decision 273: replaces the list; absent = carried over (dict(prev) copied it)
        try:
            pred["log_keys"] = check_log_keys(log_keys)
        except Refused as e:
            raise SystemExit(str(e)) from None
    return _keylist_envelope(storage, pred, [(out_key_id, out_seed), (in_key_id, in_seed)], now)


# --------------------------------------------------------------------------------------------------------------------- the core


class SignerCore:
    def __init__(self, seed, key_id, witness_id, storage, clock=time.time, wrap_key=None, tlog_key=None):
        self.seed, self.key_id, self.witness_id, self.storage, self.clock = seed, key_id, witness_id, storage, clock
        self.wrap_key = wrap_key  # C2: None = rotation is not configured
        self.tlog_key = tlog_key  # decision 273: the ECDSA P-256 transparency-log key (cryptography), or None
        self.public = crypto.ed25519_public(seed)
        self.lock = threading.Lock()
        self.seq = self._current_seq()

    def __repr__(self):  # never the seed or the wrap key
        return f"SignerCore({self.witness_id}, {self.key_id}, key list {self.seq})"

    def _new_key_id(self, pred):
        day = time.strftime("%Y%m%d", time.gmtime(int(self.clock())))
        have = {k["key_id"] for k in pred["keys"]}
        n = 1
        while f"{self.witness_id}:{day}-{n}" in have or self.storage.get_signer_key(f"{self.witness_id}:{day}-{n}") is not None:
            n += 1
        return f"{self.witness_id}:{day}-{n}"

    def rotate(self, reason=None, revoke=False, sealers=None, log_keys=None):
        """C2: a new key made here, sealed and stored, key list n+1 signed by the outgoing and the incoming key, then the switch,
        all under the lock (a second rotation waits and rotates again). A failure before the key list is stored leaves the old
        key current. The answer names the new key and the new list; never a seed. W-9: `sealers` (checked before anything is
        made) replaces the key list's sealers; None carries them over."""
        if self.wrap_key is None:
            raise Refused("rotation is not configured (WITNESS_SIGNER_WRAP_KEY_FILE is not set on the signer)")
        if reason is not None and (not isinstance(reason, str) or not 0 < len(reason) <= 500):
            raise Refused("reason: 1 to 500 characters")
        if sealers is not None:
            sealers = check_sealers(sealers)
        if log_keys is not None:  # decision 273: checked before anything is made
            log_keys = check_log_keys(log_keys)
        with self.lock:
            try:
                self.seq = self._current_seq()
            except SystemExit as e:
                raise Refused(str(e)) from None
            prev = _predicate_of(self.storage.latest_key_list()["envelope"])
            new_id = self._new_key_id(prev)
            new_seed = os.urandom(32)
            now = int(self.clock())
            self.storage.put_signer_key({"key_id": new_id, "witness_id": self.witness_id, "created_at": now,
                                         "sealed": crypto.seal_box(self.wrap_key, SEALED_CONTEXT + new_id, new_seed)})
            revoke_reason = (reason or "revoked at rotation") if revoke else None
            try:
                env = keylist_rotate(self.storage, self.seed, self.key_id, new_seed, new_id, self.witness_id, clock=self.clock,
                                     revoke_reason=revoke_reason, sealers=sealers, log_keys=log_keys)
            except SystemExit as e:  # the old key stays current
                raise Refused(str(e)) from None
            previous = self.key_id
            self.seed, self.key_id, self.public = new_seed, new_id, crypto.ed25519_public(new_seed)
            self.seq = _predicate_of(env)["seq"]
            return {"key_id": new_id, "previous_key_id": previous, "key_list_seq": self.seq, "key_list": env,
                    "public": base64.b64encode(self.public).decode(), "revoked_previous": bool(revoke)}

    def _current_seq(self):
        latest = self.storage.latest_key_list()
        if latest is None:
            raise SystemExit("no key list: run `python -m claim_witness signer keylist init` first")
        pred = _predicate_of(latest["envelope"])
        k = {x["key_id"]: x for x in pred["keys"]}.get(self.key_id)
        if pred["witness"] != self.witness_id or k is None or k["public"] != base64.b64encode(self.public).decode() \
                or k.get("valid_to") or k.get("revoked_at"):
            raise SystemExit(f"key {self.key_id} is not the current key of {self.witness_id}'s key list {pred['seq']}")
        return pred["seq"]

    def info(self):
        return {"witness_id": self.witness_id, "key_id": self.key_id, "key_list_seq": self.seq,
                "public": base64.b64encode(self.public).decode()}

    def sign(self, predicate_type, payload, tier="public"):
        """Sign and append to the signing log under `tier` (own model key, C2): "own" for what is signed while serving an
        own-key request, else "public". A batch header's `anchoring` must be its tier (absent = public)."""
        if tier not in TIERS:
            raise Refused(f"tier: one of {list(TIERS)}")
        if predicate_type == BATCH_TYPE and isinstance(payload, dict) and payload.get("anchoring", "public") != tier:
            raise Refused(f"a batch header with anchoring {payload.get('anchoring', 'public')!r} is signed in tier "
                          f"{payload.get('anchoring', 'public')!r} only, not {tier!r}")
        with self.lock:
            try:
                self.seq = self._current_seq()
            except SystemExit as e:
                raise Refused(str(e)) from None
            witness = {"id": self.witness_id, "key_id": self.key_id, "key_list_seq": self.seq}
            try:
                schemas.check(predicate_type, payload, witness)
            except schemas.SchemaError as e:
                raise Refused(str(e)) from None
            now = int(self.clock())
            if predicate_type in (CLAIM_TYPE, OBSERVATION_TYPE, ACTION_TYPE, SEAL_CHARGE_TYPE):
                p = payload["predicate"]
                t = {CLAIM_TYPE: "witnessed_at", OBSERVATION_TYPE: "fetched_at", ACTION_TYPE: "at",
                     SEAL_CHARGE_TYPE: "at"}[predicate_type]
                t = p.get(t)
                if abs(parse_iso(t) - now) > TIME_SKEW:
                    raise Refused(f"the payload's time {t} is more than {TIME_SKEW} s from the signer's clock")
            raw = jcs.canonical(payload)
            pid = ids.record_id(raw)
            if predicate_type == BATCH_TYPE:
                sig = crypto.ed25519_sign(self.seed, dsse.pae(BATCH_PAYLOAD_TYPE, raw))
                seq = self.storage.append_signing_log(pid, predicate_type, now, leaf=ids.leaf_hash(raw), tier=tier)
                return {"keyid": self.key_id, "sig": base64.b64encode(sig).decode(), "payload_id": pid, "log_seq": seq,
                        "payloadType": BATCH_PAYLOAD_TYPE, "tier": tier}
            env = dsse.sign(raw, [(self.key_id, self.seed)])
            seq = self.storage.append_signing_log(pid, predicate_type, now, leaf=ids.leaf_hash(raw), tier=tier)
            return {"envelope": env, "payload_id": pid, "log_seq": seq, "tier": tier}

    def tlog_sign(self, header):
        """Decision 273: the transparency-log signature of a signed batch header: ECDSA P-256 over sha256(canonical header,
        `sig` included), the digest Rekor's hashedrekord entry names. Only for a header carrying a valid batch-header signature
        by a key of this witness's key list, and only while the log key is in the key list's log_keys with purpose
        rekor-entries. Answers {digest (hex), signature (DER, base64), public (SPKI, base64)}; Refused otherwise."""
        if self.tlog_key is None:
            raise Refused("no transparency-log key (WITNESS_TLOG_KEY_FILE is not set on the signer)")
        if not isinstance(header, dict) or not isinstance(header.get("sig"), str) or not isinstance(header.get("key_id"), str):
            raise Refused("a signed batch header {…, key_id, sig}")
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        with self.lock:
            latest = self.storage.latest_key_list()
            pred = _predicate_of(latest["envelope"]) if latest else {}
            if pred.get("witness") != self.witness_id or header.get("witness") != self.witness_id:
                raise Refused("the header is not this witness's")
            key = {k["key_id"]: k for k in pred.get("keys", [])}.get(header["key_id"])
            unsigned = {k: v for k, v in header.items() if k != "sig"}
            try:
                sig = base64.b64decode(header["sig"], validate=True)
                ok = key is not None and crypto.ed25519_verify(base64.b64decode(key["public"]), sig,
                                                               dsse.pae(BATCH_PAYLOAD_TYPE, jcs.canonical(unsigned)))
            except (ValueError, TypeError):
                ok = False
            if not ok:
                raise Refused("the header's signature is not a batch-header signature of this witness's key list")
            public = base64.b64encode(self.tlog_key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
            if listed_log_key(pred, public, int(self.clock())) is None:
                raise Refused("the transparency-log key is not in the key list's log_keys (purpose rekor-entries) now")
            digest = hashlib.sha256(jcs.canonical(header)).digest()
            der = self.tlog_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return {"digest": digest.hex(), "signature": base64.b64encode(der).decode(), "public": public}

    def handle(self, req):
        """One request object to one answer object (the socket protocol)."""
        if not isinstance(req, dict):
            return {"error": "bad-request", "detail": "a JSON object"}
        op = req.get("op", "sign")
        if op == "info":
            return self.info()
        if op == "tlog_sign":
            if set(req) != {"op", "header"}:
                return {"error": "bad-request", "detail": "tlog_sign: {header}"}
            try:
                return self.tlog_sign(req["header"])
            except Refused as e:
                return {"error": "refused", "detail": str(e)}
        if op == "rotate":
            if set(req) - {"op", "reason", "revoke", "sealers", "log_keys"} or not isinstance(req.get("revoke", False), bool) \
                    or not (req.get("reason") is None or isinstance(req.get("reason"), str)):
                return {"error": "bad-request",
                        "detail": "rotate: {reason?: text, revoke?: true|false, sealers?: [...], log_keys?: [...]}"}
            try:
                return self.rotate(req.get("reason"), req.get("revoke", False), req.get("sealers"), req.get("log_keys"))
            except Refused as e:
                return {"error": "refused", "detail": str(e)}
            except Exception as e:  # noqa: BLE001 - storage failed: the old key is still current; name the type only
                return {"error": "rotate-failed", "detail": f"{type(e).__name__}; the old key is still current"}
        if op != "sign":
            return {"error": "bad-request", "detail": f"unknown op {op!r}"}
        try:
            return self.sign(req.get("predicateType"), req.get("payload"), req.get("tier", "public"))
        except Refused as e:
            return {"error": "refused", "detail": str(e)}


class LocalSignerClient:
    """The client interface over an in-process core (tests); answers pass through JSON as they would over the socket."""

    def __init__(self, core):
        self.core = core

    def _call(self, req):
        out = json.loads(json.dumps(self.core.handle(json.loads(json.dumps(req)))))
        if out.get("error") == "refused":
            raise Refused(out.get("detail"))
        if "error" in out:
            raise SignerUnavailable(out.get("detail"))
        return out

    def info(self):
        return self._call({"op": "info"})

    def tlog_sign(self, header):
        """Decision 273: the transparency-log signature of a signed batch header (SignerCore.tlog_sign)."""
        return self._call({"op": "tlog_sign", "header": header})

    def rotate(self, reason=None, revoke=False, sealers=None, log_keys=None):
        """C2: the signer makes, seals and switches to a new key; the answer names it (never a seed). W-9: `sealers` replaces
        the key list's sealers (None carries them over); decision 273: `log_keys` likewise."""
        req = {"op": "rotate", "revoke": bool(revoke)}
        if reason is not None:
            req["reason"] = reason
        if sealers is not None:
            req["sealers"] = sealers
        if log_keys is not None:
            req["log_keys"] = log_keys
        return self._call(req)

    def sign(self, predicate_type, payload, tier="public"):
        req = {"op": "sign", "predicateType": predicate_type, "payload": payload}
        if tier != "public":
            req["tier"] = tier
        out = self._call(req)
        if out.get("tier", "public") != tier:  # a signer that does not know tiers logged the row as public: never pass it off
            raise SignerUnavailable(f"the signer logged tier {out.get('tier', 'public')!r}, not {tier!r}")
        return out


class SocketSignerClient(LocalSignerClient):
    TIMEOUT = 10

    def __init__(self, path):
        self.path = path

    def _call(self, req):
        import socket
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self.TIMEOUT)
                s.connect(self.path)
                s.sendall(json.dumps(req).encode("utf-8") + b"\n")
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        except OSError as e:
            raise SignerUnavailable(f"the signer socket does not answer: {type(e).__name__}") from None
        try:
            out = json.loads(buf)
        except ValueError:
            raise SignerUnavailable("the signer's answer is not JSON") from None
        if out.get("error") == "refused":
            raise Refused(out.get("detail"))
        if "error" in out:
            raise SignerUnavailable(out.get("detail"))
        return out


# --------------------------------------------------------------------------------------------------------------------- the socket


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(MAX_REQUEST + 1)
        if len(line) > MAX_REQUEST:
            out = {"error": "bad-request", "detail": "request too large"}
        else:
            try:
                out = self.server.core.handle(json.loads(line))
            except ValueError:
                out = {"error": "bad-request", "detail": "not JSON"}
        self.wfile.write(json.dumps(out).encode("utf-8") + b"\n")


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def make_socket_server(path, core):
    if os.path.exists(path):
        if not stat.S_ISSOCK(os.stat(path).st_mode):
            raise SystemExit(f"{path} exists and is not a socket")
        os.unlink(path)
    old = os.umask(0o117)
    try:
        srv = _Server(path, _Handler)
    finally:
        os.umask(old)
    os.chmod(path, 0o660)
    srv.core = core
    return srv


def socket_path_from_env(env):
    path = (env.get("WITNESS_SIGNER_SOCKET") or "").strip()
    if not path:
        raise SystemExit("WITNESS_SIGNER_SOCKET: the signer's Unix socket path is required")
    if not path.startswith("/"):
        raise SystemExit("WITNESS_SIGNER_SOCKET: an absolute filesystem path (the signer has no network listener)")
    return path


# --------------------------------------------------------------------------------------------------------------------- CLI


def read_tlog_key(path):
    """Decision 273: the ECDSA P-256 transparency-log key (PEM, unencrypted) from WITNESS_TLOG_KEY_FILE, or None when the
    variable is empty or the file is absent (an optional Secret that was never made). Any other key is a SystemExit."""
    path = (path or "").strip()
    if not path or not os.path.isfile(path):
        return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    with open(path, "rb") as f:
        data = f.read()
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise SystemExit("WITNESS_TLOG_KEY_FILE: not an unencrypted PEM private key") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise SystemExit("WITNESS_TLOG_KEY_FILE: an ECDSA P-256 key (Rekor v2 takes Ed25519 only pre-hashed)")
    return key


def start_core(env, st, witness_id, say=lambda env_: None):
    """The core `signer serve` (and `dev`) runs: the bootstrap key list when asked and none exists, then C3's key choice."""
    key_file = (env.get("WITNESS_SIGNING_KEY_FILE") or "").strip()
    key_id = (env.get("WITNESS_KEY_ID") or "").strip()
    file_seed = read_seed(key_file) if key_file else None
    wrap_key = read_wrap_key(env.get(WRAP_ENV))
    if env.get("WITNESS_SIGNER_BOOTSTRAP") == "1" and st.latest_key_list() is None:
        if file_seed is None or not key_id:
            raise SystemExit("WITNESS_SIGNING_KEY_FILE and WITNESS_KEY_ID are required")
        say(keylist_init(st, file_seed, key_id, witness_id, batch_interval_s=int(env.get("WITNESS_BATCH_INTERVAL_S") or 3600)))
    seed, kid = load_signing_key(st, witness_id, wrap_key, file_seed, key_id)
    return SignerCore(seed, kid, witness_id, st, wrap_key=wrap_key, tlog_key=read_tlog_key(env.get("WITNESS_TLOG_KEY_FILE")))


def main(argv, env=None):
    from . import storage as storage_mod
    env = dict(os.environ) if env is None else env
    ap = argparse.ArgumentParser(prog="claim_witness signer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="serve the Unix socket (env: WITNESS_SIGNER_SOCKET, WITNESS_SIGNING_KEY_FILE, WITNESS_KEY_ID, WITNESS_ID)")
    kl = sub.add_parser("keylist", help="operator commands: sign a new key list")
    ks = kl.add_subparsers(dest="kcmd", required=True)
    i = ks.add_parser("init")
    i.add_argument("--key-file", required=True)
    i.add_argument("--key-id", required=True)
    i.add_argument("--batch-interval-s", type=int, default=3600)
    r = ks.add_parser("rotate")
    r.add_argument("--outgoing-key-file", required=True)
    r.add_argument("--outgoing-key-id", required=True)
    r.add_argument("--incoming-key-file", required=True)
    r.add_argument("--incoming-key-id", required=True)
    r.add_argument("--revoke", metavar="REASON", help="also revoke the outgoing key, with this reason")
    ks.add_parser("show")
    ro = sub.add_parser("rotate", help="operator command, run inside the pod: ask the RUNNING signer (WITNESS_SIGNER_SOCKET) to "
                                       "rotate its key; --sealers-file replaces the key list's sealers (W-9)")
    ro.add_argument("--sealers-file", help="a JSON list of {chain, address, valid_from, valid_to}")
    ro.add_argument("--log-keys-file", help="decision 273: a JSON list of {purpose, alg, public, log, valid_from, valid_to}; "
                                            "replaces the key list's log_keys")
    ro.add_argument("--reason")
    a = ap.parse_args(argv)
    witness_id = env.get("WITNESS_ID") or "witness:onedroid"
    if a.cmd == "rotate":
        sealers = log_keys = None
        if a.sealers_file:
            with open(a.sealers_file, encoding="utf-8") as f:
                sealers = json.load(f)
        if a.log_keys_file:
            with open(a.log_keys_file, encoding="utf-8") as f:
                log_keys = json.load(f)
        out = SocketSignerClient(socket_path_from_env(env)).rotate(a.reason, False, sealers, log_keys)
        pred = _predicate_of(out["key_list"])
        print(f"key list {out['key_list_seq']} of {pred['witness']}: key {out['key_id']} (was {out['previous_key_id']}); "
              f"sealers {json.dumps(pred.get('sealers', []))}; log_keys "
              f"{json.dumps([{'purpose': k['purpose'], 'origin': k['log']['origin']} for k in pred.get('log_keys', [])])}",
              flush=True)
        return 0
    st = storage_mod.from_env(env)

    def say(env_):
        pred = _predicate_of(env_)
        signers = ", ".join(s["keyid"] for s in env_["signatures"])
        print(f"key list seq {pred['seq']} of {pred['witness']} signed by {signers}; "
              f"sha256 {ids.sha256_hex(dsse.payload_bytes(env_))}", flush=True)

    if a.cmd == "keylist":
        if a.kcmd == "init":
            say(keylist_init(st, read_seed(a.key_file), a.key_id, witness_id, batch_interval_s=a.batch_interval_s))
        elif a.kcmd == "rotate":
            say(keylist_rotate(st, read_seed(a.outgoing_key_file), a.outgoing_key_id, read_seed(a.incoming_key_file),
                               a.incoming_key_id, witness_id, revoke_reason=a.revoke))
        else:
            latest = st.latest_key_list()
            if latest is None:
                print("no key list", flush=True)
                return 1
            print(json.dumps(latest["envelope"]), flush=True)
        return 0
    path = socket_path_from_env(env)
    core = start_core(env, st, witness_id, say)
    srv = make_socket_server(path, core)
    print(f"signer: {witness_id} key {core.key_id}, key list {core.seq}, rotation "
          f"{'configured' if core.wrap_key is not None else 'not configured (no ' + WRAP_ENV + ')'}, on {path}", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
