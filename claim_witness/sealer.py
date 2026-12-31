"""The sealer (SPEC §2.5, §7.1, §7.2; DECISIONS BD4). It runs in the API process as one background thread.

Each tick:
  1. closes batches. A batch is the signing-log leaves not yet in a batch, in log order, at most `batch_max_leaves`
     (100,000). It closes when it is full or when its oldest leaf is `batch_interval_s` old (3,600 s on dev), so every leaf is
     batched within the interval plus one poll. Leaves signed during the tick (its own batch headers) wait for the next tick;
  2. per batch: the Merkle tree (merkle.py, RFC 9162), the header {witness, batch_id, root, size, opened_at, closed_at,
     interval_s, key_id} signed by the signer sidecar (predicateType batch-header/v1, PAE over the canonical header), the
     proofs written, then the notary: over = "sha256:" + H(canonical signed header), key = that hex (NotaryClient);
  3. repeats the notary for batches whose seal has not landed or is not final on every chain (the same key and bytes, so the
     same request; B3W: the real notary answers final:false on base-sepolia at write time). A PUBLIC batch whose public-chain
     anchors (verify.PUBLIC_CHAINS) are all landed and final settles on them although another chain (lab-qbft) has not landed
     (settle_public; trilix, 21 Dec 2026: witness-verify SKIPs lab-qbft, so holding the batch for it adds no proof a reader
     can check). The chains still out are named in the result's `pending_chains`; such a settled batch is asked again at
     most every SETTLED_RETRY_S, and only an answer with every chain landed replaces its result (it never goes back);
  4. brings each kept record's n-dim object up to date (records.Records.ndim_sync_all). In start() this runs in its own
     thread ("ndim"), because the first create of an owner's claimant chain can take minutes and must not hold up sealing;
  5. decision 273: logs each public batch marked pending at close in Rekor v2 (tlog_tick). In start() this too runs in its
     own thread ("tlog") under its own lock: a log that never answers must not hold up sealing (trilix's #81 gate).

batch_id = H(canonical {witness, first_seq, last_seq, root}). opened_at is the time of the batch's first leaf, closed_at the
tick's time. Without a notary a batch is closed and proved but never anchored (state "unanchored"; its seal stays pending).

Own model key (C2): the signing log's rows have a tier (public | own). Batches are formed per tier and never mix them; the
header says `anchoring` (signed), and its own leaf takes the batch's tier. Public batches go to `cfg.notary` (hash/1); own
batches only to `cfg.notary_own` when its profile is not hash/1, else they close unanchored; an own answer naming any chain but
lab-qbft is a failed seal (own_seal_guard)."""
import hashlib
import sys
import threading
import time

from . import ids, jcs, merkle, notary as notary_mod, schemas, seal_charge, verify
from .schemas import BATCH_TYPE, CLAIM_TYPE
from .storage import TIERS

CHARGE_SWEEP_ROWS = 500  # decision 258: log rows a tick reads for the seal charge
SETTLED_RETRY_S = 600  # a batch settled on its public chain asks the notary again at most this often for the chains still out
SETTLED_RETRY_BATCHES = 5  # at most this many settled batches asked per round, the least recently asked first, ONE attempt each
SETTLED_RETRY_DAYS = 7  # a settled batch is no longer asked this many days after it closed (its chains out stay named)


def settle_public(res, tier):
    """The notary result, settled on its public chain when it can be (see the module text, step 3), else unchanged. Settled:
    status "landed", reason null, and `pending_chains` = the other chains not landed with a transaction. Only for a public
    batch, only when it names at least one public chain and one other, and only when EVERY public-chain anchor is landed with a
    transaction and a block and final: true."""
    if tier == "own" or not isinstance(res, dict) or res.get("status") == "landed":
        return res
    anchors = [a for a in res.get("anchors") or [] if isinstance(a, dict)]
    public = [a for a in anchors if a.get("chain") in verify.PUBLIC_CHAINS]
    out_chains = sorted({a.get("chain") for a in anchors if a.get("chain") not in verify.PUBLIC_CHAINS
                         and not (a.get("state") == "landed" and a.get("tx_hash"))})
    if not public or not out_chains:
        return res
    if not all(a.get("state") == "landed" and a.get("tx_hash") and a.get("block") is not None and a.get("final") is True
               for a in public):
        return res
    return dict(res, status="landed", reason=None, pending_chains=out_chains)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))


def over_of(signed_header):
    """The hex the notary seals: H(canonical signed batch header), the header with its `sig`."""
    return hashlib.sha256(jcs.canonical(signed_header)).hexdigest()


def batch_id_of(witness_id, first_seq, last_seq, root):
    return hashlib.sha256(jcs.canonical({"witness": witness_id, "first_seq": int(first_seq), "last_seq": int(last_seq),
                                         "root": root})).hexdigest()


def header_of(witness_id, key_id, rows, root, closed_at, interval_s, anchoring=None):
    """The batch header. `anchoring` ("public" | "own", own model key C2) is added when given; the sealer always gives it, and a
    header without it (every seal before C2, and the B3 vectors) is public."""
    out = {"witness": witness_id, "batch_id": batch_id_of(witness_id, rows[0]["seq"], rows[-1]["seq"], root), "root": root,
           "size": len(rows), "opened_at": iso(rows[0]["at"]), "closed_at": iso(closed_at), "interval_s": int(interval_s),
           "key_id": key_id}
    if anchoring is not None:
        out["anchoring"] = anchoring
    return out


def anchoring_of(header):
    return (header or {}).get("anchoring", "public")


def own_seal_guard(res, signed_header, public_profile=notary_mod.PROFILE):
    """Own model key (C2): a notary answer for an own batch that names any chain other than lab-qbft (base and base-sepolia
    included, D6) or answers for a public profile (hash/1, or the configured `public_profile`, e.g. hash/1-base) is a failed
    seal, never an anchor: status failed, no anchors kept, the reason naming the chain. The batch stays pending and is asked
    again on the next tick, with the own client only."""
    if not isinstance(res, dict):
        return res
    anchors = res.get("anchors") or []
    other = sorted({str(a.get("chain")) for a in anchors if isinstance(a, dict) and a.get("chain") != notary_mod.OWN_CHAIN})
    public = res.get("profile") in (notary_mod.PROFILE, public_profile)
    if not other and not public:
        return res
    why = (f"own_chain: the notary answered {', '.join(other)} for an own batch; an own batch is anchored on "
           f"{notary_mod.OWN_CHAIN} only") if other else (f"own_chain: the notary answered for the public profile "
                                                         f"{res.get('profile')} for an own batch")
    return {"status": "failed", "profile": res.get("profile"), "over": res.get("over") or "sha256:" + over_of(signed_header),
            "key": res.get("key") or over_of(signed_header), "anchors": [], "reason": why}


def seal_of(batch, proof):
    """The seal object of SPEC §2.5 for one leaf of a stored batch. Decision 273: `tlog` is always there, the batch's Rekor v2
    result ({state: logged, url, entry} or {state: failed, reason, attempts}) or {state: off} when none was made."""
    return {"state": "anchored" if batch["state"] == "anchored" else "pending", "leaf_index": proof["leaf_index"],
            "path": list(proof["path"]), "batch_header": batch["header"], "notary": batch["notary"],
            "tlog": batch.get("tlog") or {"state": "off"}}


TLOG_MAX_ATTEMPTS = 48  # a failed submission is tried again on later ticks, at most this many times in all
TLOG_RETRY_ROWS = 20  # failed batches a tick tries again, newest first


class Sealer:
    def __init__(self, witness):
        self.w = witness
        self.lock = threading.Lock()
        self.ndim_lock = threading.Lock()
        self.tlog_lock = threading.Lock()
        self._stop = threading.Event()
        self.thread = None
        self.ndim_thread = None
        self.tlog_thread = None
        self._settled_asked_at = float("-inf")  # the last time settled batches asked again (SETTLED_RETRY_S); a restart asks
        self._settled_last = {}  # batch id -> when it was last asked (in memory: a restart starts the rotation again)

    # ------------------------------------------------------------------------------------------------------- reads

    def seal_view(self, payload_id):
        """The seal of any payload id in the signing log ({"state": "pending"} until its batch closes), or None."""
        st = self.w.storage
        proof = st.get_seal(payload_id)
        if proof is None:
            return {"state": "pending"} if st.log_has(payload_id) else None
        batch = st.get_batch(proof["batch_id"])
        seal = seal_of(batch, proof)
        try:  # decision 257: what this leaf's seal costs on Base mainnet (none elsewhere); never holds the seal back
            charge = seal_charge.charge_of(batch)
        except Exception as e:  # noqa: BLE001
            print(f"sealer: seal charge not computed ({type(e).__name__})", file=sys.stderr, flush=True)
            charge = None
        if charge is not None:
            seal["charge"] = charge
        return seal

    # ------------------------------------------------------------------------------------------------------- the tick

    def tick(self, ndim=True, tlog=True):
        """Close what is due, repeat unlanded or not-yet-final notary calls, then (outside the sealer lock) sync n-dim and run
        a log round, unless ndim=False / tlog=False: in start() their own threads do that. The sealer lock never covers a
        Rekor call (trilix's #81 gate: a log that accepts and never answers held every close for (batches + 20) x 30 s).
        Returns the ids of the batches closed."""
        with self.lock:
            closed = self._close_due()
            self._retry_notary()
            self._charge_sweep()
        if ndim:
            self.ndim_tick()
        if tlog:
            self.tlog_tick()
        return closed

    def ndim_tick(self):
        with self.ndim_lock:
            try:
                self.w.records.ndim_sync_all()
                self.w.metrics.loop("ndim", self.w.now())
            except Exception as e:  # noqa: BLE001 - n-dim never stops the sealing
                self.w.metrics.loop("ndim", self.w.now(), ok=False)
                print(f"sealer: n-dim sync failed ({type(e).__name__})", file=sys.stderr, flush=True)

    def _close_due(self):
        """Own model key (C2): batches are formed per tier, public first, and never mix tiers. The headers signed in this tick
        (of either tier) wait for the next one."""
        cfg, st = self.w.cfg, self.w.storage
        now = self.w.now()
        closed, max_seq = [], None
        for tier in TIERS:
            while True:
                rows = st.pending_leaves(cfg.batch_max_leaves, max_seq=max_seq, tier=tier)
                if not rows or (len(rows) < cfg.batch_max_leaves and now - rows[0]["at"] < cfg.batch_interval_s):
                    break
                bid, header_seq = self._close(rows, now, tier)
                closed.append(bid)
                if max_seq is None:
                    max_seq = header_seq - 1  # the header signed now waits for the next tick
        return closed

    def notary_for(self, tier):
        """The notary client for a tier, or None (the batch closes unanchored). Public: WITNESS_NOTARY_* (hash/1). Own: only the
        own client, and only when its profile is not hash/1 (a client without a profile counts as hash/1): an own batch is
        never sent with the public profile."""
        cfg = self.w.cfg
        if tier != "own":
            return cfg.notary
        own = getattr(cfg, "notary_own", None)
        if own is None or own is cfg.notary or getattr(own, "profile", notary_mod.PROFILE) in (notary_mod.PROFILE,
                                                                                               self.public_profile()):
            return None
        return own

    def public_profile(self):
        """D6: the profile of the public notary client (WITNESS_NOTARY_PROFILE, default hash/1)."""
        return getattr(getattr(self.w.cfg, "notary", None), "profile", None) or notary_mod.PROFILE

    def _close(self, rows, now, tier="public"):
        cfg, st = self.w.cfg, self.w.storage
        if any((r.get("tier") or "public") != tier for r in rows):
            raise RuntimeError("a batch never mixes tiers")
        client = self.notary_for(tier)
        leaves = [r["leaf"] for r in rows]
        root, paths = merkle.root(leaves), merkle.paths(leaves)
        info = self.w.signer.info()
        header = header_of(cfg.witness_id, info["key_id"], rows, root, now, cfg.batch_interval_s, anchoring=tier)
        signed = self.w.signer.sign(BATCH_TYPE, header, tier=tier)  # the header's own leaf joins the next batch of its tier
        full = dict(header, sig=signed["sig"])
        batch = {"id": header["batch_id"], "first_seq": rows[0]["seq"], "last_seq": rows[-1]["seq"], "size": len(rows),
                 "root": root, "header": full, "notary": None if client is not None else notary_mod.off_result(),
                 "state": "pending" if client is not None else "unanchored", "created_at": now}
        st.write_batch(batch, [{"seq": r["seq"], "payload_id": r["payload_id"], "leaf_index": i, "path": paths[i]}
                               for i, r in enumerate(rows)])
        if client is not None:
            self._notarize(batch["id"], full, client)
        if tier == "public" and getattr(cfg, "tlog", None) is not None:
            st.update_batch(batch["id"], tlog={"state": "pending"})  # the log round (tlog_tick) submits it
        return batch["id"], signed["log_seq"]

    # ------------------------------------------------------------------------------------------------------- the log entry

    def tlog_tick(self):
        """One log round, under its own lock (never the sealer's): each public batch marked pending at close, or failed under
        TLOG_MAX_ATTEMPTS, newest first, at most TLOG_RETRY_ROWS. The round stops at the first `unreachable` answer (a refused
        connection or a timeout): the log is down, and the rest would each wait the full timeout and spend an attempt. A batch
        closed with no log client has no mark and is never submitted."""
        client = getattr(self.w.cfg, "tlog", None)
        if client is None:
            return
        with self.tlog_lock:
            try:
                due = self.w.storage.batches_tlog_due(TLOG_MAX_ATTEMPTS, TLOG_RETRY_ROWS)
            except Exception as e:  # noqa: BLE001 - the next round reads again
                self.w.metrics.step("tlog", False)
                print(f"sealer: tlog batches not read ({type(e).__name__})", file=sys.stderr, flush=True)
                return
            for b in due:
                if anchoring_of(b["header"]) != "public":
                    continue
                t = b.get("tlog") or {}
                res = self._tlog(b["id"], b["header"], attempts=int(t.get("attempts") or 0) if t.get("state") == "failed"
                                 else 0)
                if res is not None and str(res.get("reason") or "").startswith("unreachable"):
                    break

    def _tlog(self, batch_id, signed_header, attempts=0):
        """Decision 273: log the signed header in Rekor v2 (cfg.tlog), best-effort. Never raises and never touches the anchor:
        any failure, the signer's included, is kept as {state: failed, reason, attempts} for a later round. Returns the result
        kept (None without a client)."""
        client = getattr(self.w.cfg, "tlog", None)
        if client is None:
            return None
        try:
            s = self.w.signer.tlog_sign(signed_header)
            res = client.submit(s["digest"], s["signature"], s["public"])
        except Exception as e:  # noqa: BLE001 - a Refused names its rule; anything else names its type only
            detail = str(e) if type(e).__name__ == "Refused" else type(e).__name__
            res = {"state": "failed", "reason": f"signer: {detail}"[:400]}
        self.w.metrics.step("tlog", res.get("state") == "logged")
        if res.get("state") != "logged":
            res = {"state": "failed", "reason": str(res.get("reason"))[:400], "attempts": attempts + 1}
        try:
            self.w.storage.update_batch(batch_id, tlog=res)
        except Exception as e:  # noqa: BLE001 - the entry is tried again next round
            print(f"sealer: tlog result not stored ({type(e).__name__})", file=sys.stderr, flush=True)
        return res

    def _notarize(self, batch_id, signed_header, client, settled=False):
        """Ask the notary and store its result. `settled`: the batch is already anchored on its public chain with chains
        still out; only an answer with every chain landed replaces its result, anything else leaves it as it is."""
        tier = anchoring_of(signed_header)
        try:
            res = client.seal(over_of(signed_header), max_attempts=1) if settled else client.seal(over_of(signed_header))
        except Exception as e:  # noqa: BLE001 - a notary failure leaves the seal pending, retried next tick
            res = {"status": "failed", "profile": getattr(client, "profile", notary_mod.PROFILE),
                   "over": "sha256:" + over_of(signed_header), "key": over_of(signed_header), "anchors": [],
                   "reason": f"error: {type(e).__name__}"}
        if tier == "own":
            res = own_seal_guard(res, signed_header, self.public_profile())
        res = settle_public(res, tier)
        self.w.metrics.step("notary", isinstance(res, dict) and res.get("status") != "failed")
        if settled and not (notary_mod.all_final(res) and not res.get("pending_chains")):
            return  # a settled batch never goes back, and keeps its result until every chain has landed
        if res.get("pending_chains") and not settled:
            self._settled_last[batch_id] = self.w.now()  # it settled just now: the next ask waits SETTLED_RETRY_S
        res = self._add_receipts(batch_id, res)
        self.w.storage.update_batch(batch_id, notary=res, state="anchored" if notary_mod.all_final(res) else "pending")

    def _add_receipts(self, batch_id, res):
        """D6 seal charge input (trilix 3f13d5de): each landed public anchor's receipt (receipts.py), kept with the seal. A receipt
        read on an earlier ask of this batch is kept; any failure here leaves the answer as the notary gave it."""
        reader = getattr(self.w.cfg, "receipts", None)
        if reader is None or not isinstance(res, dict) or res.get("status") != "landed":
            return res
        try:
            previous = (self.w.storage.get_batch(batch_id) or {}).get("notary")
            return reader.add_receipts(res, previous)
        except Exception as e:  # noqa: BLE001 - a receipt never holds the seal back
            print(f"sealer: anchor receipts failed ({type(e).__name__})", file=sys.stderr, flush=True)
            return res

    # ------------------------------------------------------------------------------------------------------- the seal charge

    def _charge_sweep(self):
        """Decision 258 (WITNESS_SEAL_CHARGE): each claim record whose log row still holds its account, once its batch is no
        longer pending, gets ONE signed seal-charge statement when the batch has a landed Base mainnet anchor (stored once per
        charge_id = H(batch_id + record_id)), and the row's account is cleared either way. A row without an account (a
        seal-charge statement, a header, a receipt, an observation, a row from before migration 012) is never charged, so the
        statements cannot loop. A failure leaves the account in place and is tried again next tick."""
        cfg, st = self.w.cfg, self.w.storage
        if not getattr(cfg, "seal_charge", False):
            return
        batches = {}
        for r in st.uncharged_rows(CHARGE_SWEEP_ROWS):
            bid = r["batch_id"]
            if bid not in batches:
                batches[bid] = st.get_batch(bid)
            b = batches[bid]
            if b is None or b["state"] == "pending":
                continue  # the receipt and rate are final only once every anchor is
            try:
                charge = seal_charge.charge_of(b) if r["predicate_type"] == CLAIM_TYPE else None
                if charge is not None:
                    cid = ids.sha256_hex((bid + r["payload_id"]).encode())
                    if not st.has_seal_charge(cid):
                        env = self._sign_charge(r, b, charge)
                        st.put_seal_charge(cid, r["payload_id"], bid, env, self.w.now())
                        self.w.metrics.step("charge", True)
                st.clear_log_account(r["seq"])
            except Exception as e:  # noqa: BLE001 - a charge never stops the sealing; tried again next tick
                self.w.metrics.step("charge", False)
                print(f"sealer: seal charge of log row {r['seq']} not signed ({type(e).__name__})", file=sys.stderr, flush=True)

    def _sign_charge(self, row, batch, charge):
        a = seal_charge._anchor(batch)
        rec = a.get("receipt") if isinstance(a.get("receipt"), dict) else {}
        total = rec.get("total_wei")
        bt = a.get("block_time")
        r = charge["rate"]
        info = self.w.signer.info()
        pred = {"record_id": row["payload_id"], "account": row["account"], "batch_id": batch["id"],
                "leaves": seal_charge._size(batch), "chain": charge["chain"], "tx_hash": charge["tx_hash"],
                "block": charge["block"], "block_time": bt if isinstance(bt, str) and schemas.TIME.match(bt) else None,
                "total_wei": total if isinstance(total, str) and 0 < len(total) <= 80 else None,
                "rate": r if isinstance(r, dict) and set(r) == set(schemas.SEAL_RATE_KEYS) else None,
                "credits": charge["credits"], "usd": charge["usd"], "share_wei": charge["share_wei"], "reason": charge["reason"],
                "at": iso(self.w.now()), "witness": {"id": self.w.cfg.witness_id, "key_id": info["key_id"],
                                                     "key_list_seq": info["key_list_seq"]}}
        return self.w.signer.sign(schemas.SEAL_CHARGE_TYPE, schemas.seal_charge_statement(pred))["envelope"]

    def _retry_notary(self):
        for b in self.w.storage.batches("pending"):
            client = self.notary_for(anchoring_of(b["header"]))
            if client is not None:
                self._notarize(b["id"], b["header"], client)
        now = self.w.now()
        if now - self._settled_asked_at < SETTLED_RETRY_S:
            return
        self._settled_asked_at = now
        recent = self.w.storage.batches("anchored", created_after=now - SETTLED_RETRY_DAYS * 86400)
        due = [b for b in recent if (b.get("notary") or {}).get("pending_chains")
               and now - self._settled_last.get(b["id"], float("-inf")) >= SETTLED_RETRY_S]
        due.sort(key=lambda b: (self._settled_last.get(b["id"], float("-inf")), b["id"]))
        for b in due[:SETTLED_RETRY_BATCHES]:
            self._settled_last[b["id"]] = now
            client = self.notary_for(anchoring_of(b["header"]))
            if client is not None:
                self._notarize(b["id"], b["header"], client, settled=True)

    # ------------------------------------------------------------------------------------------------------- the loop

    def start(self, poll_s=None):
        poll = float(poll_s if poll_s is not None else self.w.cfg.sealer_poll_s)
        self._stop.clear()
        if self.w.cfg.armarium is not None:
            self.w.records.ndim_rearm()  # what failed before a restart is tried again, once

        def loop():
            while not self._stop.wait(poll):
                try:
                    self.tick(ndim=False, tlog=False)
                    self.w.metrics.loop("sealer", self.w.now())
                except Exception as e:  # noqa: BLE001 - the loop keeps going; the next tick retries
                    self.w.metrics.loop("sealer", self.w.now(), ok=False)
                    print(f"sealer: tick failed ({type(e).__name__})", file=sys.stderr, flush=True)

        def ndim_loop():
            while not self._stop.wait(poll):
                self.ndim_tick()

        def tlog_loop():
            while not self._stop.wait(poll):
                try:
                    self.tlog_tick()
                    self.w.metrics.loop("tlog", self.w.now())
                except Exception as e:  # noqa: BLE001 - the next round retries
                    self.w.metrics.loop("tlog", self.w.now(), ok=False)
                    print(f"sealer: tlog round failed ({type(e).__name__})", file=sys.stderr, flush=True)

        self.w.metrics.loop("sealer", self.w.now())  # from the start, so a loop that hangs in its first round shows
        self.thread = threading.Thread(target=loop, daemon=True, name="sealer")
        self.thread.start()
        if self.w.cfg.armarium is not None:
            self.w.metrics.loop("ndim", self.w.now())
            self.ndim_thread = threading.Thread(target=ndim_loop, daemon=True, name="ndim")
            self.ndim_thread.start()
        if getattr(self.w.cfg, "tlog", None) is not None:
            self.w.metrics.loop("tlog", self.w.now())
            self.tlog_thread = threading.Thread(target=tlog_loop, daemon=True, name="tlog")
            self.tlog_thread.start()
        return self.thread

    def stop(self):
        self._stop.set()
        for t in (self.thread, self.ndim_thread, self.tlog_thread):
            if t is not None:
                t.join(timeout=10)
