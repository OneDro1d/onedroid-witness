"""The witness's storage interface (BD7): jobs (with Idempotency-Key and the object-only idempotency fingerprint), the
signing log, agent keys, nonces, attempts, key lists, and (B2b) observations with their files and the per-account daily
count of fresh observations. Times are integer epoch seconds. Two implementations of one
contract: MemoryStorage (unit tests; FileStorage persists it to a JSON file for the operator CLI on a laptop) and
pg.PostgresStorage (the deployed one)."""
import base64
import copy
import json
import os
import threading

OUTCOMES = ("SUPPORTED", "NOT_SUPPORTED", "CANNOT_WITNESS")
# Own model key (C2): the tier of a signing-log row. 'own' rows (signed while serving an own-key request) are sealed only in
# own batches, anchored on OneDroid's own chain; every other row, and every row from before migration 008, is 'public'.
TIERS = ("public", "own")
JOB_FIELDS = ("id", "account", "state", "created_at", "idem_key", "request_sha256", "auto_fp", "http_status", "answer", "error",
              "record_id")
OBS_FIELDS = ("id", "account", "visibility", "lookup_tag", "fetched_at", "created_at", "envelope", "body_box", "signer", "kept")
# B3: batches and proofs (SPEC §7.2), kept records with the BD1 custody, the owner index, share tokens
BATCH_FIELDS = ("id", "first_seq", "last_seq", "size", "root", "header", "notary", "state", "created_at", "tlog")
KEPT_FIELDS = ("record_id", "account", "visibility", "method", "outcome", "witnessed_at", "envelope", "wrapped_key", "body_box",
               "evidence_key_box", "evidence_expires_at", "evidence_deleted_at", "kept_at", "deleted_at", "taken_down_at",
               "takedown_by", "ndim")
# decision 281: what a list of kept records holds. Never the contents (an envelope or a body can be megabytes): a caller that
# needs them opens one record at a time with get_kept
KEPT_ROW_FIELDS = tuple(k for k in KEPT_FIELDS if k not in ("envelope", "wrapped_key", "body_box", "evidence_key_box"))
SHARE_FIELDS = ("token_id", "token_hash", "record_id", "account", "evidence", "created_at", "expires_at", "revoked_at")
# B3W: one n-dim claimant chain per owner, keyed by owner_tag = HMAC(key, account) (never the account itself)
NDIM_CHAIN_FIELDS = ("owner_tag", "case_id", "claimant_id", "state", "attempts", "next_try_at", "last_error", "created_at",
                     "updated_at")


class Conflict(Exception):
    pass


class EvidenceStoreUnavailable(Exception):
    """P3: a kept file that lives in the blob store could not be read back as stored (store unreachable, blob missing, or
    its bytes differ from the sha256 recorded at the move), or its blobs could not be deleted. The API answers 503
    evidence-store-unavailable naming the file; a reply never leaves the file out silently."""

    def __init__(self, what, action="read"):
        self.what, self.action = what, action
        super().__init__(f"{action} {what}")


class Storage:
    """The interface. Every method is safe to call from several threads."""

    def create_job(self, job): raise NotImplementedError
    def update_job(self, job_id, **fields): raise NotImplementedError
    def get_job(self, job_id): raise NotImplementedError
    def answered_jobs(self): raise NotImplementedError  # [(id, record_id)] of the jobs that hold an answer, never the answers (281)
    def all_jobs(self): raise NotImplementedError  # every answer at once: for tests only (281)
    def find_job_by_idem(self, account, idem_key, since): raise NotImplementedError
    def find_job_by_auto(self, account, auto_fp, since): raise NotImplementedError
    def append_signing_log(self, payload_id, predicate_type, at, leaf=None, tier="public"): raise NotImplementedError
    def signing_log(self): raise NotImplementedError
    def log_tier(self, payload_id): raise NotImplementedError  # "public" | "own" | None (not in the log)
    # decision 258, the seal charge (migration 012): the account of a claim record's log row until its charge is signed
    def set_log_account(self, seq, account): raise NotImplementedError
    def clear_log_account(self, seq): raise NotImplementedError
    def uncharged_rows(self, limit): raise NotImplementedError  # rows with an account whose batch is no longer pending, oldest first
    def put_seal_charge(self, charge_id, record_id, batch_id, envelope, at): raise NotImplementedError  # True when new
    def has_seal_charge(self, charge_id): raise NotImplementedError
    def seal_charges(self, after, limit): raise NotImplementedError  # [{seq, charge_id, envelope}] with seq > after
    def add_agent_key(self, row): raise NotImplementedError
    def get_agent_key(self, agent_key_id): raise NotImplementedError
    def use_nonce(self, agent_key_id, nonce, at, window): raise NotImplementedError
    def free_nonce(self, agent_key_id, nonce): raise NotImplementedError  # decision 280: its request got no answer (busy)
    # M-20261128-SIGNER-KEYS: agent key list and revocation (A3), sealed signer keys (C2), action receipts (B)
    def agent_keys_of(self, account): raise NotImplementedError  # newest first, revoked included
    def revoke_agent_key(self, agent_key_id, at): raise NotImplementedError  # True when it was active
    def put_signer_key(self, row): raise NotImplementedError  # Conflict when the key id exists
    def get_signer_key(self, key_id): raise NotImplementedError
    def add_action_receipt(self, row): raise NotImplementedError
    def action_receipts(self, subject_kind, subject): raise NotImplementedError  # envelopes, oldest first
    def add_attempt(self, tag, outcome, at): raise NotImplementedError
    def count_attempts(self, tag, since): raise NotImplementedError
    def put_key_list(self, seq, envelope, sha256, at): raise NotImplementedError
    def get_key_list(self, seq): raise NotImplementedError
    def latest_key_list(self): raise NotImplementedError
    def add_judge_output(self, row): raise NotImplementedError
    def judge_outputs(self, record_id=None): raise NotImplementedError
    def purge(self, jobs_before, nonces_before, attempts_before, outputs_expired_at=None, observations_before=None):
        raise NotImplementedError
    # observations (SPEC §2.3, §8 retention): a row per signed observation, its files beside it (sealed when private)
    def put_observation(self, row, files): raise NotImplementedError
    def get_observation(self, obs_id): raise NotImplementedError
    def find_observation(self, tags, since): raise NotImplementedError
    def bump_fresh(self, account, day): raise NotImplementedError
    def fresh_count(self, account, day): raise NotImplementedError
    def set_observation_kept(self, obs_id, kept): raise NotImplementedError
    # P3 (migration 011): each file row is {data: bytes | None, sha256, size, in_blob}. A kept observation's files move to the
    # blob store (self.blobs, set by the Witness; None = no store, files stay here as before). The four methods below are the
    # backend primitives; get_observation_files, delete_observation and the moves are written once, here.
    # keep_db_copy (WITNESS_BLOB_KEEP_DB_COPY, set by the Witness; README_CLAIM decision 246): a move keeps the database copy
    # (in_blob true AND data), reads try the store first and fall back to it; `blobs drop-db-copies` drops it later.
    blobs = None
    keep_db_copy = False
    def observation_file_rows(self, obs_id): raise NotImplementedError  # {name: row}, {} when none
    # {name: (sha256, size)}: in_blob true; data -> NULL unless keep_data
    def mark_observation_files_in_blob(self, obs_id, marks, keep_data=False): raise NotImplementedError
    def kept_observations_with_data(self, limit): raise NotImplementedError  # ids of kept observations with a file not moved
    def delete_observation_row(self, obs_id): raise NotImplementedError  # the row and its file rows
    def count_blob_files(self): raise NotImplementedError  # file rows with in_blob true
    def count_blob_only_files(self): raise NotImplementedError  # in_blob and no database copy (blobs.require_store)
    def blob_files_with_db_copy(self): raise NotImplementedError  # [(obs_id, name, sha256)] in_blob with data, sorted
    # [(obs_id, name, sha256)]: data -> NULL where in_blob, data is there and sha256 still matches; the count dropped
    def drop_observation_db_copies(self, items): raise NotImplementedError

    def get_observation_files(self, obs_id, names=None):
        """{name: stored bytes} (sealed boxes for a private observation). A file in the blob store is read from there and
        checked against the sha256 recorded when it moved. When the store does not give those bytes back (down, missing,
        altered, or no store) and the row still holds its database copy (decision 246, keep-db-copy) with the same sha256,
        the database copy answers. Anything else raises EvidenceStoreUnavailable naming the file."""
        import hashlib
        from .blobs import BlobError, obs_key
        out = {}
        for name, r in self.observation_file_rows(obs_id).items():
            if names is not None and name not in names:
                continue
            if not r["in_blob"]:
                out[name] = r["data"]
                continue
            data = None
            if self.blobs is not None:
                try:
                    data = self.blobs.get(obs_key(obs_id, name))
                except BlobError:
                    data = None
            if data is not None and hashlib.sha256(data).hexdigest() == r["sha256"]:
                out[name] = data
                continue
            if r["data"] is not None and hashlib.sha256(r["data"]).hexdigest() == r["sha256"]:
                print(f"blobs: {name} of observation {obs_id[:12]} read from its database copy (the store did not give "
                      "it back)", flush=True)
                out[name] = r["data"]
                continue
            raise EvidenceStoreUnavailable(name)
        return out

    def move_observation_files_to_blobs(self, obs_id):
        """Put each file still held here, read it back, compare sha256, then mark the rows in one write: the bytes here are
        dropped, or kept when keep_db_copy is on (decision 246). True when something moved. BlobError propagates (the
        caller keeps going: the files stay here and the sweep retries)."""
        import hashlib
        from .blobs import BlobError, obs_key
        if self.blobs is None:
            return False
        todo = {n: r for n, r in self.observation_file_rows(obs_id).items() if not r["in_blob"]}
        if not todo:
            return False
        marks = {}
        for name, r in todo.items():
            sha = hashlib.sha256(r["data"]).hexdigest()
            key = obs_key(obs_id, name)
            self.blobs.put(key, r["data"])
            back = self.blobs.get(key)
            if back is None or hashlib.sha256(back).hexdigest() != sha:
                raise BlobError(f"read-back of {name} differs")
            marks[name] = (sha, len(r["data"]))
        self.mark_observation_files_in_blob(obs_id, marks, keep_data=bool(self.keep_db_copy))
        return True

    def delete_observation(self, obs_id):
        """Blobs first, then the row: a crash between leaves a row whose files read as unavailable, never a blob that no
        row names (the orphan sweep would still find one). A blob delete that fails raises; the row stays."""
        self.delete_observation_blobs(obs_id)
        self.delete_observation_row(obs_id)

    def delete_observation_blobs(self, obs_id):
        """An observation's blobs only (no store: nothing to do). A failure raises EvidenceStoreUnavailable; a retry after a
        partial delete lists only what is left."""
        from .blobs import BlobError
        if self.blobs is None:
            return
        try:
            for key in self.blobs.list(f"obs/{obs_id}/"):
                self.blobs.delete(key)
        except BlobError:
            raise EvidenceStoreUnavailable(f"obs/{obs_id}", action="delete") from None

    def sweep_kept_to_blobs(self, limit=200):
        from .blobs import BlobError
        moved = 0
        for oid in self.kept_observations_with_data(limit):
            try:
                moved += bool(self.move_observation_files_to_blobs(oid))
            except BlobError:
                pass
        return moved

    ORPHAN_MIN_AGE = 86400  # a younger blob may belong to a move whose database write has not committed yet
    ORPHAN_MAX_SHARE, ORPHAN_FLOOR = 0.05, 10  # never delete more than 5% of obs/ (at least 10 keys) in one run

    def sweep_blob_orphans(self, now):
        """Delete blobs under obs/ whose observation row is gone (a put whose row write failed, a crash mid-delete), with
        trilix's limits (change B): only blobs older than 24 h; every key deleted is logged; if more would go than 5% of
        obs/ (or 10 keys, whichever is larger) nothing is deleted and the run says "stopped", since that many orphans
        means something else is wrong (a wrong container, a restored database)."""
        import math
        found = []
        listed = self.blobs.list_modified("obs/")
        rows = {}
        for key, modified in sorted(listed.items()):
            parts = key.split("/")
            if len(parts) < 3 or modified is None or now - modified < self.ORPHAN_MIN_AGE:
                continue
            oid = parts[1]
            if oid not in rows:
                rows[oid] = self.get_observation(oid) is not None
            if not rows[oid]:
                found.append(key)
        limit = max(self.ORPHAN_FLOOR, math.ceil(len(listed) * self.ORPHAN_MAX_SHARE))
        if len(found) > limit:
            print(f"blob sweep: {len(found)} orphan blob(s) of {len(listed)} is over the limit of {limit}; deleted none",
                  flush=True)
            return {"orphan_sweep": "stopped", "orphans_found": len(found), "orphans_deleted": 0}
        for key in found:
            self.blobs.delete(key)
            print(f"blob sweep: deleted orphan {key}", flush=True)
        return {"orphan_sweep": "ok", "orphans_found": len(found), "orphans_deleted": len(found)}
    # B3, the sealer: append_signing_log(..., leaf=H(0x00 || payload)); leaves not yet in a batch; a batch and its proofs
    def log_has(self, payload_id): raise NotImplementedError
    def pending_leaves(self, limit, max_seq=None, tier=None): raise NotImplementedError
    def write_batch(self, batch, proofs): raise NotImplementedError
    def update_batch(self, batch_id, **fields): raise NotImplementedError
    def get_batch(self, batch_id): raise NotImplementedError
    def batches(self, state=None, created_after=None): raise NotImplementedError
    def watch_numbers(self, since, tlog_max_attempts):
        """What /metrics measures (decision 283): {oldest_unsealed_at, waiting, oldest_waiting_at, unanchored, log_given_up,
        copies_failed, chains_failed}. `since`: public batches closed unanchored, and log entries given up, after it."""
        raise NotImplementedError
    def batches_tlog_due(self, max_attempts, limit): raise NotImplementedError  # decision 273: pending + failed under the cap, newest first
    def get_seal(self, payload_id): raise NotImplementedError
    # B3, kept records (BD1): ciphertext and wrapped keys only, the owner index as keyed tokens, share tokens as hashes
    def put_kept(self, row): raise NotImplementedError
    def get_kept(self, record_id): raise NotImplementedError
    def update_kept(self, record_id, **fields): raise NotImplementedError
    def kept_rows(self, account=None, visibility=None): raise NotImplementedError  # KEPT_ROW_FIELDS and has_evidence_key
    def put_kept_evidence(self, record_id, rows): raise NotImplementedError
    def get_kept_evidence(self, record_id): raise NotImplementedError
    def delete_kept_evidence(self, record_id): raise NotImplementedError
    def put_index(self, record_id, account, tokens): raise NotImplementedError
    def find_index(self, account, tokens): raise NotImplementedError
    def delete_index(self, record_id): raise NotImplementedError
    def put_share(self, row): raise NotImplementedError
    def get_share(self, token_hash): raise NotImplementedError
    def shares_of(self, record_id): raise NotImplementedError
    def update_share(self, token_id, **fields): raise NotImplementedError
    def delete_shares(self, record_id): raise NotImplementedError
    def delete_jobs_for_record(self, record_id): raise NotImplementedError
    # B3W, n-dim: the claimant chain of each owner (state pending | ready | failed), created in the background with backoff
    def get_ndim_chain(self, owner_tag): raise NotImplementedError
    def put_ndim_chain(self, row): raise NotImplementedError
    def update_ndim_chain(self, owner_tag, **fields): raise NotImplementedError
    def ndim_chains(self): raise NotImplementedError
    # B7, the record graph: nodes (public ones hold no account), PROV-O edges with the visibility of their most private end
    def put_nodes(self, rows): raise NotImplementedError
    def get_nodes(self, ids): raise NotImplementedError
    def delete_node(self, node_id): raise NotImplementedError
    def put_edges(self, rows): raise NotImplementedError
    def edges_touching(self, ids): raise NotImplementedError
    def delete_edges_touching(self, node_id): raise NotImplementedError
    def clear_graph(self): raise NotImplementedError
    # B7, search: the text (and optional embedding) of public kept records; the query joins the kept rows
    def put_search_doc(self, record_id, body, tokens, embedding=None): raise NotImplementedError
    def get_search_doc(self, record_id): raise NotImplementedError
    def delete_search_doc(self, record_id): raise NotImplementedError
    def set_embedding(self, record_id, embedding): raise NotImplementedError
    def docs_missing_embedding(self, limit): raise NotImplementedError  # record ids only: a text is opened with get_search_doc (281)
    def search_records(self, tokens, method, outcome, since, account, limit, offset, only=None): raise NotImplementedError
    def semantic_docs(self, method, outcome, since, limit): raise NotImplementedError
    # Decision 224: a vector index of dimension vector_dim (None: none; only PostgresStorage.ensure_vector turns it on), and the
    # same candidates as semantic_docs, nearest to qvec first
    vector_dim = None
    def semantic_docs_near(self, qvec, method, outcome, since, limit): raise NotImplementedError
    # NS-4A, browse (migration 009_browse.sql): subjects, each public kept record's subjects (with the URL as written),
    # keywords and type, in their order; unlisted_records. browse_snapshot reads LISTED records only (V34).
    def put_browse(self, record_id, subjects, links, words, rtype): raise NotImplementedError
    def delete_browse(self, record_id): raise NotImplementedError
    def has_browse(self, record_id): raise NotImplementedError
    def get_browse(self, record_id): raise NotImplementedError
    def get_subjects(self, sids): raise NotImplementedError
    def browse_snapshot(self): raise NotImplementedError
    def unlist(self, record_id, at, reason): raise NotImplementedError
    def get_unlisted(self, record_id): raise NotImplementedError
    def unlisted_ids(self): raise NotImplementedError


SUBJECT_FIELDS = ("sid", "kind", "key", "display", "platform", "parent_sid")
NODE_FIELDS = ("id", "kind", "visibility", "account", "method", "outcome", "witnessed_at")
EDGE_FIELDS = ("src", "dst", "rel", "visibility", "src_account", "dst_account", "at")
OUTPUT_FIELDS = ("record_id", "model", "provider", "served_model", "raw", "created_at", "expires_at")


class MemoryStorage(Storage):
    def __init__(self):
        self.lock = threading.RLock()
        self.jobs, self.log, self.agent_keys, self.nonces, self.attempts, self.key_lists = {}, [], {}, {}, [], {}
        self.outputs = []
        self.observations, self.obs_files, self.fresh = {}, {}, {}
        self.batch_rows, self.seal_rows, self.kept, self.kept_ev, self.index, self.shares = {}, {}, {}, {}, set(), {}
        self.ndim_chain_rows = {}
        self.signer_keys, self.receipts = {}, []
        self.charges = []  # decision 258: signed seal-charge statements, oldest first
        self.nodes, self.edges, self.docs = {}, {}, {}
        from .unlisted_seed import SEED_UNLISTED
        self.br_subjects, self.br_links, self.br_words, self.br_types = {}, {}, {}, {}
        self.unlisted_rows = {rid: {"at": 0, "reason": "test"} for rid in SEED_UNLISTED}

    def _changed(self):
        pass

    def create_job(self, job):
        with self.lock:
            if job["id"] in self.jobs:
                raise Conflict("job id exists")
            self.jobs[job["id"]] = {k: job.get(k) for k in JOB_FIELDS}
            self._changed()

    def update_job(self, job_id, **fields):
        with self.lock:
            self.jobs[job_id].update(fields)
            self._changed()

    def get_job(self, job_id):
        with self.lock:
            j = self.jobs.get(job_id)
            return dict(j) if j else None

    def answered_jobs(self):
        with self.lock:
            return [(j["id"], j["record_id"]) for j in self.jobs.values()
                    if j["state"] == "done" and j.get("answer") and j.get("record_id")]

    def all_jobs(self):
        with self.lock:
            return [dict(j) for j in self.jobs.values()]

    def find_job_by_idem(self, account, idem_key, since):
        with self.lock:
            for j in sorted(self.jobs.values(), key=lambda j: j["created_at"]):
                if j["account"] == account and j["idem_key"] == idem_key and j["created_at"] >= since:
                    return dict(j)
        return None

    def find_job_by_auto(self, account, auto_fp, since):
        with self.lock:
            for j in sorted(self.jobs.values(), key=lambda j: j["created_at"]):
                if j["account"] == account and j["auto_fp"] == auto_fp and j["created_at"] >= since and j["state"] == "done":
                    return dict(j)
        return None

    def append_signing_log(self, payload_id, predicate_type, at, leaf=None, tier="public"):
        if tier not in TIERS:
            raise ValueError(f"tier: one of {TIERS}")
        with self.lock:
            seq = len(self.log) + 1
            self.log.append({"seq": seq, "payload_id": payload_id, "predicate_type": predicate_type, "at": int(at), "leaf": leaf,
                             "batch_id": None, "tier": tier, "account": None})
            self._changed()
            return seq

    def set_log_account(self, seq, account):
        with self.lock:
            for r in self.log:
                if r["seq"] == seq:
                    r["account"] = account
            self._changed()

    def clear_log_account(self, seq):
        self.set_log_account(seq, None)

    def uncharged_rows(self, limit):
        with self.lock:
            return [dict(r) for r in self.log if r.get("account") and r.get("batch_id")
                    and (self.batch_rows.get(r["batch_id"]) or {}).get("state") not in (None, "pending")][:limit]

    def put_seal_charge(self, charge_id, record_id, batch_id, envelope, at):
        with self.lock:
            if any(c["charge_id"] == charge_id for c in self.charges):
                return False
            self.charges.append({"seq": len(self.charges) + 1, "charge_id": charge_id, "record_id": record_id, "batch_id": batch_id,
                            "envelope": copy.deepcopy(envelope), "created_at": int(at)})
            self._changed()
            return True

    def has_seal_charge(self, charge_id):
        with self.lock:
            return any(c["charge_id"] == charge_id for c in self.charges)

    def seal_charges(self, after, limit):
        with self.lock:
            return [{"seq": c["seq"], "charge_id": c["charge_id"], "envelope": copy.deepcopy(c["envelope"])}
                    for c in self.charges if c["seq"] > after][:limit]

    def signing_log(self):
        with self.lock:
            return [dict(r, tier=r.get("tier") or "public") for r in self.log]

    def log_tier(self, payload_id):
        with self.lock:
            for r in self.log:
                if r["payload_id"] == payload_id:
                    return r.get("tier") or "public"
        return None

    def add_agent_key(self, row):
        with self.lock:
            self.agent_keys.setdefault(row["agent_key_id"], dict(row, label=row.get("label"), revoked_at=None))
            self._changed()

    def get_agent_key(self, agent_key_id):
        with self.lock:
            r = self.agent_keys.get(agent_key_id)
            return dict(r, label=r.get("label"), revoked_at=r.get("revoked_at")) if r else None

    def agent_keys_of(self, account):
        with self.lock:
            rows = [self.get_agent_key(k) for k, r in self.agent_keys.items() if r["account"] == account]
        return sorted(rows, key=lambda r: (-r["created_at"], r["agent_key_id"]))

    def revoke_agent_key(self, agent_key_id, at):
        with self.lock:
            r = self.agent_keys.get(agent_key_id)
            if r is None or r.get("revoked_at") is not None:
                return False
            r["revoked_at"] = int(at)
            self._changed()
            return True

    def put_signer_key(self, row):
        with self.lock:
            if row["key_id"] in self.signer_keys:
                raise Conflict(f"signer key {row['key_id']} exists")
            self.signer_keys[row["key_id"]] = {"key_id": row["key_id"], "witness_id": row["witness_id"],
                                               "sealed": bytes(row["sealed"]), "created_at": int(row["created_at"])}
            self._changed()

    def get_signer_key(self, key_id):
        with self.lock:
            r = self.signer_keys.get(key_id)
            return dict(r) if r else None

    def add_action_receipt(self, row):
        with self.lock:
            self.receipts.append({"receipt_id": row["receipt_id"], "action": row["action"], "subject_kind": row["subject_kind"],
                                  "subject": row["subject"], "envelope": copy.deepcopy(row["envelope"]), "at": int(row["at"])})
            self._changed()

    def action_receipts(self, subject_kind, subject):
        with self.lock:
            return [copy.deepcopy(r["envelope"]) for r in self.receipts
                    if r["subject_kind"] == subject_kind and r["subject"] == subject]

    def use_nonce(self, agent_key_id, nonce, at, window):
        with self.lock:
            k = (agent_key_id, nonce)
            prev = self.nonces.get(k)
            if prev is not None and at - prev <= window:
                return False
            self.nonces[k] = int(at)
            self._changed()
            return True

    def free_nonce(self, agent_key_id, nonce):
        with self.lock:
            self.nonces.pop((agent_key_id, nonce), None)
            self._changed()

    def add_attempt(self, tag, outcome, at):
        with self.lock:
            self.attempts.append((tag, outcome, int(at)))
            self._changed()

    def count_attempts(self, tag, since):
        with self.lock:
            out = {o: 0 for o in OUTCOMES}
            for t, o, at in self.attempts:
                if t == tag and at >= since:
                    out[o] += 1
            return out

    def put_key_list(self, seq, envelope, sha256, at):
        with self.lock:
            if seq in self.key_lists:
                raise Conflict(f"key list {seq} exists")
            self.key_lists[seq] = {"seq": seq, "envelope": copy.deepcopy(envelope), "sha256": sha256, "at": int(at)}
            self._changed()

    def get_key_list(self, seq):
        with self.lock:
            r = self.key_lists.get(seq)
            return copy.deepcopy(r["envelope"]) if r else None

    def latest_key_list(self):
        with self.lock:
            if not self.key_lists:
                return None
            return copy.deepcopy(self.key_lists[max(self.key_lists)])

    def add_judge_output(self, row):
        with self.lock:
            self.outputs.append({k: row.get(k) for k in OUTPUT_FIELDS})
            self._changed()

    def judge_outputs(self, record_id=None):
        with self.lock:
            return [dict(r) for r in self.outputs if record_id is None or r["record_id"] == record_id]

    def purge(self, jobs_before, nonces_before, attempts_before, outputs_expired_at=None, observations_before=None):
        with self.lock:
            self.jobs = {k: j for k, j in self.jobs.items() if j["created_at"] >= jobs_before}
            self.nonces = {k: at for k, at in self.nonces.items() if at >= nonces_before}
            self.attempts = [a for a in self.attempts if a[2] >= attempts_before]
            if outputs_expired_at is not None:
                self.outputs = [r for r in self.outputs if r["expires_at"] >= outputs_expired_at]
            if observations_before is not None:
                gone = [k for k, o in self.observations.items() if o["created_at"] < observations_before and not o.get("kept")]
                for k in gone:
                    self.observations.pop(k, None)
                    self.obs_files.pop(k, None)
                self.fresh = {k: n for k, n in self.fresh.items() if k[1] * 86400 >= observations_before - 2 * 86400}
            self._changed()

    def put_observation(self, row, files):
        with self.lock:
            if row["id"] in self.observations:
                raise Conflict("observation exists")
            self.observations[row["id"]] = {k: copy.deepcopy(row.get(k)) for k in OBS_FIELDS}
            self.observations[row["id"]]["kept"] = bool(row.get("kept"))
            self.obs_files[row["id"]] = {n: {"data": bytes(b), "sha256": None, "size": len(b), "in_blob": False}
                                         for n, b in files.items()}
            self._changed()

    def get_observation(self, obs_id):
        with self.lock:
            o = self.observations.get(obs_id)
            return copy.deepcopy(o) if o else None

    def observation_file_rows(self, obs_id):
        with self.lock:
            return {n: dict(r) for n, r in (self.obs_files.get(obs_id) or {}).items()}

    def mark_observation_files_in_blob(self, obs_id, marks, keep_data=False):
        with self.lock:
            rows = self.obs_files.get(obs_id) or {}
            for name, (sha, size) in marks.items():
                if name in rows:
                    rows[name] = {"data": rows[name]["data"] if keep_data else None, "sha256": sha, "size": int(size),
                                  "in_blob": True}
            self._changed()

    def count_blob_files(self):
        with self.lock:
            return sum(1 for rows in self.obs_files.values() for r in rows.values() if r["in_blob"])

    def count_blob_only_files(self):
        with self.lock:
            return sum(1 for rows in self.obs_files.values() for r in rows.values() if r["in_blob"] and r["data"] is None)

    def blob_files_with_db_copy(self):
        with self.lock:
            return sorted((oid, n, r["sha256"]) for oid, rows in self.obs_files.items() for n, r in rows.items()
                          if r["in_blob"] and r["data"] is not None)

    def drop_observation_db_copies(self, items):
        n = 0
        with self.lock:
            for oid, name, sha in items:
                r = (self.obs_files.get(oid) or {}).get(name)
                if r and r["in_blob"] and r["data"] is not None and r["sha256"] == sha:
                    r["data"] = None
                    n += 1
            self._changed()
        return n

    def kept_observations_with_data(self, limit):
        with self.lock:
            ids = [oid for oid, o in self.observations.items()
                   if o["kept"] and any(not r["in_blob"] for r in (self.obs_files.get(oid) or {}).values())]
            return sorted(ids)[:int(limit)]

    def find_observation(self, tags, since):
        with self.lock:
            rows = [o for o in self.observations.values() if o["lookup_tag"] in set(tags) and o["fetched_at"] >= since]
            if not rows:
                return None
            return copy.deepcopy(max(rows, key=lambda o: (o["fetched_at"], o["created_at"])))

    def bump_fresh(self, account, day):
        with self.lock:
            k = (account, int(day))
            self.fresh[k] = self.fresh.get(k, 0) + 1
            self._changed()
            return self.fresh[k]

    def fresh_count(self, account, day):
        with self.lock:
            return self.fresh.get((account, int(day)), 0)


    def set_observation_kept(self, obs_id, kept):
        with self.lock:
            if obs_id in self.observations:
                self.observations[obs_id]["kept"] = bool(kept)
                self._changed()

    def delete_observation_row(self, obs_id):
        with self.lock:
            self.observations.pop(obs_id, None)
            self.obs_files.pop(obs_id, None)
            self._changed()

    # ------------------------------------------------------------------------------------------------- B3: the sealer

    def log_has(self, payload_id):
        with self.lock:
            return any(r["payload_id"] == payload_id for r in self.log)

    def pending_leaves(self, limit, max_seq=None, tier=None):
        with self.lock:
            rows = [dict(r, tier=r.get("tier") or "public") for r in self.log if r.get("leaf") and r.get("batch_id") is None
                    and (max_seq is None or r["seq"] <= max_seq) and (tier is None or (r.get("tier") or "public") == tier)]
            return rows[:limit]

    def write_batch(self, batch, proofs):
        with self.lock:
            by_seq = {r["seq"]: r for r in self.log}
            if batch["id"] in self.batch_rows or any(by_seq[p["seq"]].get("batch_id") for p in proofs):
                raise Conflict("a leaf is already in a batch")
            self.batch_rows[batch["id"]] = copy.deepcopy({k: batch.get(k) for k in BATCH_FIELDS})
            for p in proofs:
                by_seq[p["seq"]]["batch_id"] = batch["id"]
                self.seal_rows.setdefault(p["payload_id"], {"batch_id": batch["id"], "leaf_index": p["leaf_index"],
                                                            "path": list(p["path"])})
            self._changed()

    def update_batch(self, batch_id, **fields):
        with self.lock:
            self.batch_rows[batch_id].update(copy.deepcopy(fields))
            self._changed()

    def get_batch(self, batch_id):
        with self.lock:
            b = self.batch_rows.get(batch_id)
            return copy.deepcopy(b) if b else None

    def batches(self, state=None, created_after=None):
        with self.lock:
            return [copy.deepcopy(b) for b in self.batch_rows.values() if (state is None or b["state"] == state)
                    and (created_after is None or b["created_at"] > created_after)]

    def watch_numbers(self, since, tlog_max_attempts):
        with self.lock:
            open_at = [r["at"] for r in self.log if r.get("leaf") and r.get("batch_id") is None]
            waiting = [b["created_at"] for b in self.batch_rows.values() if b["state"] == "pending"]
            recent = [b for b in self.batch_rows.values() if b["created_at"] > since]
            return {"oldest_unsealed_at": min(open_at, default=None), "waiting": len(waiting),
                    "oldest_waiting_at": min(waiting, default=None),
                    "unanchored": sum(b["state"] == "unanchored" and b["header"].get("anchoring", "public") == "public" for b in recent),
                    "log_given_up": sum((b.get("tlog") or {}).get("state") == "failed"
                                        and int(b["tlog"].get("attempts") or 0) >= tlog_max_attempts for b in recent),
                    "copies_failed": sum(bool((r["ndim"] or {}).get("failed")) for r in self.kept.values()),
                    "chains_failed": sum(c["state"] == "failed" for c in self.ndim_chains())}

    def batches_tlog_due(self, max_attempts, limit):
        with self.lock:
            rows = [b for b in self.batch_rows.values() if (b.get("tlog") or {}).get("state") == "pending"
                    or ((b.get("tlog") or {}).get("state") == "failed" and int(b["tlog"].get("attempts") or 0) < max_attempts)]
            rows.sort(key=lambda b: b["first_seq"], reverse=True)
            return [copy.deepcopy(b) for b in rows[:limit]]

    def get_seal(self, payload_id):
        with self.lock:
            s = self.seal_rows.get(payload_id)
            return copy.deepcopy(s) if s else None

    # ------------------------------------------------------------------------------------------------- B3: kept records

    def put_kept(self, row):
        with self.lock:
            if row["record_id"] in self.kept:
                raise Conflict("kept already")
            self.kept[row["record_id"]] = copy.deepcopy({k: row.get(k) for k in KEPT_FIELDS})
            self._changed()

    def get_kept(self, record_id):
        with self.lock:
            r = self.kept.get(record_id)
            return copy.deepcopy(r) if r else None

    def update_kept(self, record_id, **fields):
        with self.lock:
            for k in fields:
                if k not in KEPT_FIELDS or k == "record_id":
                    raise KeyError(k)
            self.kept[record_id].update(copy.deepcopy(fields))
            self._changed()

    def kept_rows(self, account=None, visibility=None):
        with self.lock:
            rows = [dict(copy.deepcopy({k: r[k] for k in KEPT_ROW_FIELDS}), has_evidence_key=r["evidence_key_box"] is not None)
                    for r in self.kept.values()
                    if (account is None or r["account"] == account) and (visibility is None or r["visibility"] == visibility)]
            return sorted(rows, key=lambda r: (r["kept_at"], r["record_id"]))

    def put_kept_evidence(self, record_id, rows):
        with self.lock:
            for r in rows:
                self.kept_ev[(record_id, r["sha256"])] = bytes(r["box"])
            self._changed()

    def get_kept_evidence(self, record_id):
        with self.lock:
            return [{"sha256": s, "box": b} for (rid, s), b in sorted(self.kept_ev.items()) if rid == record_id]

    def delete_kept_evidence(self, record_id):
        with self.lock:
            gone = [k for k in self.kept_ev if k[0] == record_id]
            for k in gone:
                del self.kept_ev[k]
            self._changed()
            return len(gone)

    def put_index(self, record_id, account, tokens):
        with self.lock:
            for t in tokens:
                self.index.add((record_id, account, t))
            self._changed()

    def find_index(self, account, tokens):
        with self.lock:
            tokens = set(tokens)
            have = {}
            for rid, acct, t in self.index:
                if acct == account and t in tokens:
                    have.setdefault(rid, set()).add(t)
            return {rid for rid, ts in have.items() if ts == tokens}

    def delete_index(self, record_id):
        with self.lock:
            gone = {x for x in self.index if x[0] == record_id}
            self.index -= gone
            self._changed()
            return len(gone)

    def put_share(self, row):
        with self.lock:
            self.shares[row["token_id"]] = {k: row.get(k) for k in SHARE_FIELDS}
            self._changed()

    def get_share(self, token_hash):
        with self.lock:
            for r in self.shares.values():
                if r["token_hash"] == token_hash:
                    return dict(r)
            return None

    def shares_of(self, record_id):
        with self.lock:
            return sorted((dict(r) for r in self.shares.values() if r["record_id"] == record_id),
                          key=lambda r: (r["created_at"], r["token_id"]))

    def update_share(self, token_id, **fields):
        with self.lock:
            self.shares[token_id].update(fields)
            self._changed()

    def delete_shares(self, record_id):
        with self.lock:
            gone = [k for k, r in self.shares.items() if r["record_id"] == record_id]
            for k in gone:
                del self.shares[k]
            self._changed()
            return len(gone)

    def delete_jobs_for_record(self, record_id):
        with self.lock:
            gone = [k for k, j in self.jobs.items() if j.get("record_id") == record_id]
            for k in gone:
                del self.jobs[k]
            self._changed()
            return len(gone)

    def get_ndim_chain(self, owner_tag):
        with self.lock:
            r = self.ndim_chain_rows.get(owner_tag)
            return dict(r) if r else None

    def put_ndim_chain(self, row):
        with self.lock:
            if row["owner_tag"] in self.ndim_chain_rows:
                raise Conflict("chain exists")
            self.ndim_chain_rows[row["owner_tag"]] = {k: row.get(k) for k in NDIM_CHAIN_FIELDS}
            self._changed()

    def update_ndim_chain(self, owner_tag, **fields):
        with self.lock:
            for k in fields:
                if k not in NDIM_CHAIN_FIELDS or k == "owner_tag":
                    raise KeyError(k)
            self.ndim_chain_rows[owner_tag].update(fields)
            self._changed()

    def ndim_chains(self):
        with self.lock:
            return [dict(r) for r in sorted(self.ndim_chain_rows.values(), key=lambda r: (r["created_at"], r["owner_tag"]))]

    # ------------------------------------------------------------------------------------------------- B7: graph and search

    def put_nodes(self, rows):
        with self.lock:
            for r in rows:
                self.nodes.setdefault(r["id"], {k: r.get(k) for k in NODE_FIELDS})  # a node's visibility never changes
            self._changed()

    def get_nodes(self, ids):
        with self.lock:
            return {i: dict(self.nodes[i]) for i in ids if i in self.nodes}

    def delete_node(self, node_id):
        with self.lock:
            self.nodes.pop(node_id, None)
            self._changed()

    def put_edges(self, rows):
        with self.lock:
            for r in rows:
                self.edges.setdefault((r["src"], r["dst"], r["rel"]), {k: r.get(k) for k in EDGE_FIELDS})
            self._changed()

    def edges_touching(self, ids):
        with self.lock:
            ids = set(ids)
            return [dict(e) for e in self.edges.values() if e["src"] in ids or e["dst"] in ids]

    def delete_edges_touching(self, node_id):
        with self.lock:
            gone = [k for k, e in self.edges.items() if node_id in (e["src"], e["dst"])]
            for k in gone:
                del self.edges[k]
            self._changed()
            return len(gone)

    def clear_graph(self):
        with self.lock:
            self.nodes.clear()
            self.edges.clear()
            self._changed()

    def put_search_doc(self, record_id, body, tokens, embedding=None):
        with self.lock:
            self.docs[record_id] = {"body": body, "tokens": set(tokens), "embedding": list(embedding) if embedding else None}
            self._changed()

    def get_search_doc(self, record_id):
        with self.lock:
            d = self.docs.get(record_id)
            if d is None:
                return None
            return {"record_id": record_id, "body": d["body"], "embedding": list(d["embedding"]) if d["embedding"] else None}

    def delete_search_doc(self, record_id):
        with self.lock:
            self.docs.pop(record_id, None)
            self._changed()

    def set_embedding(self, record_id, embedding):
        with self.lock:
            if record_id in self.docs:
                self.docs[record_id]["embedding"] = list(embedding)
                self._changed()

    def docs_missing_embedding(self, limit):
        with self.lock:
            return [rid for rid, d in sorted(self.docs.items()) if d["embedding"] is None][:int(limit)]

    def _search_rows(self, method, outcome, since):
        for k in self.kept.values():
            if (method is None or k["method"] == method) and (outcome is None or k["outcome"] == outcome) \
                    and (since is None or k["witnessed_at"] >= since):
                yield k

    def search_records(self, tokens, method, outcome, since, account, limit, offset, only=None):
        """Record ids, newest kept first: the public kept records not taken down whose indexed words include every token;
        with no tokens, every such record and, for `account`, that account's own live private ones (listed, never matched).
        only (NS-4A, a set of record ids): just those."""
        with self.lock:
            want, rows = set(tokens), []
            for k in self._search_rows(method, outcome, since):
                if k["taken_down_at"] is not None or (only is not None and k["record_id"] not in only):
                    continue
                public = k["visibility"] == "public"
                mine = (not want and account is not None and k["visibility"] == "private" and k["account"] == account
                        and k["deleted_at"] is None)
                if not (public or mine):
                    continue
                if want:
                    d = self.docs.get(k["record_id"])
                    if d is None or not want <= d["tokens"]:
                        continue
                rows.append(k)
            rows.sort(key=lambda k: (-k["kept_at"], k["record_id"]))
            return [k["record_id"] for k in rows[int(offset):int(offset) + int(limit)]]

    def semantic_docs(self, method, outcome, since, limit):
        with self.lock:
            rows = [k for k in self._search_rows(method, outcome, since)
                    if k["visibility"] == "public" and k["taken_down_at"] is None
                    and (self.docs.get(k["record_id"]) or {}).get("embedding")]
            rows.sort(key=lambda k: (-k["kept_at"], k["record_id"]))
            return [(k["record_id"], list(self.docs[k["record_id"]]["embedding"])) for k in rows[:int(limit)]]

    # ------------------------------------------------------------------------------------------------- NS-4A: browse

    def put_browse(self, record_id, subjects, links, words, rtype):
        with self.lock:
            for s in subjects:
                self.br_subjects.setdefault(s["sid"], {k: s.get(k) for k in SUBJECT_FIELDS})  # first write wins, as ON CONFLICT
            self.br_links[record_id] = [(s, h) for s, h in links]
            self.br_words[record_id] = list(words)
            self.br_types[record_id] = rtype
            self._changed()

    def delete_browse(self, record_id):
        with self.lock:
            for d in (self.br_links, self.br_words, self.br_types):
                d.pop(record_id, None)
            self._changed()

    def has_browse(self, record_id):
        with self.lock:
            return record_id in self.br_types

    def get_browse(self, record_id):
        with self.lock:
            if record_id not in self.br_types:
                return None
            return {"type": self.br_types[record_id], "links": list(self.br_links.get(record_id, [])),
                    "words": list(self.br_words.get(record_id, []))}

    def get_subjects(self, sids):
        with self.lock:
            return {s: dict(self.br_subjects[s]) for s in sids if s in self.br_subjects}

    def _listed(self, k):
        return (k["visibility"] == "public" and k["taken_down_at"] is None and k["deleted_at"] is None
                and k["record_id"] not in self.unlisted_rows)

    def browse_snapshot(self):
        with self.lock:
            listed = {rid for rid, k in self.kept.items() if self._listed(k) and rid in self.br_types}
            records = {rid: {"account": self.kept[rid]["account"], "outcome": self.kept[rid]["outcome"],
                             "witnessed_at": self.kept[rid]["witnessed_at"], "kept_at": self.kept[rid]["kept_at"],
                             "method": self.kept[rid]["method"], "type": self.br_types[rid]} for rid in listed}
            links = [(rid, s, h, i) for rid in listed for i, (s, h) in enumerate(self.br_links.get(rid, []))]
            words = [(rid, w, i) for rid in listed for i, w in enumerate(self.br_words.get(rid, []))]
            subjects = {s: dict(self.br_subjects[s]) for _r, s, _h, _i in links if s in self.br_subjects}
            return {"records": records, "links": links, "words": words, "subjects": subjects}

    def unlist(self, record_id, at, reason):
        if reason not in ("test", "operator"):
            raise ValueError("reason: test or operator")
        with self.lock:
            self.unlisted_rows.setdefault(record_id, {"at": int(at), "reason": reason})
            self._changed()

    def get_unlisted(self, record_id):
        with self.lock:
            u = self.unlisted_rows.get(record_id)
            return dict(u) if u else None

    def unlisted_ids(self):
        with self.lock:
            return sorted(self.unlisted_rows)


class FileStorage(MemoryStorage):
    """MemoryStorage saved to one JSON file after every change: for the operator CLI and single-process local runs only."""

    def __init__(self, path):
        super().__init__()
        self.path = path
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            self.log = doc.get("log", [])
            self.agent_keys = doc.get("agent_keys", {})
            self.attempts = [tuple(a) for a in doc.get("attempts", [])]
            self.key_lists = {int(k): v for k, v in doc.get("key_lists", {}).items()}
            self.nonces = {tuple(k.split("\x00", 1)): v for k, v in doc.get("nonces", {}).items()}
            self.jobs = {k: dict(v, answer=base64.b64decode(v["answer"]) if v.get("answer") else None)
                         for k, v in doc.get("jobs", {}).items()}
            self.outputs = doc.get("judge_outputs", [])
            self.signer_keys = {k: dict(v, sealed=base64.b64decode(v["sealed"])) for k, v in doc.get("signer_keys", {}).items()}
            self.receipts = doc.get("action_receipts", [])

    def _changed(self):
        jobs = {k: dict(v, answer=base64.b64encode(bytes(v["answer"])).decode() if v.get("answer") else None)
                for k, v in self.jobs.items()}
        doc = {"log": self.log, "agent_keys": self.agent_keys, "attempts": self.attempts,
               "key_lists": {str(k): v for k, v in self.key_lists.items()},
               "nonces": {"\x00".join(k): v for k, v in self.nonces.items()}, "jobs": jobs,
               "judge_outputs": getattr(self, "outputs", []),
               # the sealed bytes only (AES-256-GCM under the wrap key), never a seed
               "signer_keys": {k: dict(v, sealed=base64.b64encode(bytes(v["sealed"])).decode())
                               for k, v in getattr(self, "signer_keys", {}).items()},
               "action_receipts": getattr(self, "receipts", [])}
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        os.replace(tmp, self.path)


def from_env(env):
    """WITNESS_DATABASE_URL (Postgres: the first connection retried for up to WITNESS_DB_START_TIMEOUT_S, default 120 s, then
    migrated), else WITNESS_STORAGE_FILE (a JSON file), else memory."""
    url = (env.get("WITNESS_DATABASE_URL") or "").strip()
    if url:
        from .pg import PostgresStorage, connect_with_retry
        st = PostgresStorage(url)
        st.conn = connect_with_retry(url, max_wait_s=int(env.get("WITNESS_DB_START_TIMEOUT_S") or 120))
        st.migrate()
        return st
    path = (env.get("WITNESS_STORAGE_FILE") or "").strip()
    if path:
        return FileStorage(path)
    return MemoryStorage()
