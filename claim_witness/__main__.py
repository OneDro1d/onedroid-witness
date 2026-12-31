"""python3 -m claim_witness api | signer ... | dev | blobs move --to URL | blobs drop-db-copies

  api      the HTTP API. Env: WITNESS_ID, WITNESS_SIGNER_SOCKET (the signer sidecar's Unix socket), WITNESS_DATABASE_URL
           (Postgres, first connection retried up to WITNESS_DB_START_TIMEOUT_S = 120, then migrated), WITNESS_ATTEMPT_KEY_FILE,
           WITNESS_MASTER_KEY_FILE, WITNESS_REDACT_BIN, WITNESS_DEV_KEYS_FILE (optional), WITNESS_CALLER_KEYS_URL (optional),
           WITNESS_HOST (0.0.0.0), WITNESS_PORT (8080), WITNESS_METRICS_PORT (2112: GET /metrics, on a port of its own; `off`
           for none; a bad or taken port stops the start). judge.supports: WITNESS_JUDGE_BASE_URL, WITNESS_JUDGE_API_KEY_FILE,
           WITNESS_JUDGE_MODELS_FILE (all three, else judge.supports answers 503), optionally WITNESS_JUDGE_MAX_TOKENS and
           WITNESS_PRICE_LIST_FILE (claim_witness/judge.py). Observations: FETCHER_URL and FETCHER_SECRET_FILE (url evidence),
           WITNESS_RESOLVERS (1.1.1.1,8.8.8.8), WITNESS_CONFIRM_DELAY_S (60), WITNESS_OBSERVATION_PRICE (unset: the price
           list's observation, 5; every fresh observation pays it, decision 265), WITNESS_HOST_FETCHES_PER_MINUTE (6),
           WITNESS_IMAGE_DIGEST and WITNESS_TESSERACT_BIN (match.screenshot). B3: WITNESS_BATCH_INTERVAL_S (3600), WITNESS_BATCH_MAX_LEAVES (100000), WITNESS_SEALER
           (1; 0 runs no sealer in this process), WITNESS_SEALER_POLL_S (30), WITNESS_NOTARY_URL, WITNESS_NOTARY_TOKEN_FILE,
           WITNESS_NOTARY_CA_FILE, WITNESS_NOTARY_TIMEOUT_S (no token file: batches are closed but never anchored),
           WITNESS_NOTARY_PROFILE (hash/1: lab-qbft + Base Sepolia; prod hash/1-base: lab-qbft + Base mainnet, D6),
           WITNESS_NOTARY_OWN_PROFILE (hash/1-own; "" or off: own-key batches close unanchored; hash/1 or the public
           profile is refused),
           WITNESS_NOTARY_OWN_TOKEN_FILE (required for own anchoring; unset: own-key batches close unanchored),
           WITNESS_CHAIN_RPC (CHAIN=URL comma list for base and base-sepolia: each landed public anchor's receipt, gas and
           l1 fee in wei, is kept with the seal, D6 seal charge input; unset: no receipts),
           WITNESS_SEAL_CHARGE (0; 1: keep each claim record's account until its Base mainnet seal charge is signed, sign
           one seal-charge statement per record, serve them at GET /v1/seal-charges, decision 258),
           ARMARIUM_URL, ARMARIUM_TOKEN_FILE, ARMARIUM_CA_FILE, ARMARIUM_CASE (no URL: nothing is written to n-dim),
           NDIM_STORE_EVIDENCE (0), WITNESS_LINK_BASE (https://evidence.onedroid.ai), WITNESS_OPERATOR_ACCOUNTS (comma list).
           B7: WITNESS_EMBEDDER_URL (an OpenAI-compatible /v1/embeddings endpoint; unset: GET /v1/search mode=semantic answers
           503 and mode=hybrid answers keyword results flagged degraded), WITNESS_EMBEDDER_MODEL, WITNESS_EMBEDDER_KEY_FILE,
           WITNESS_EMBEDDER_DIM (1536: the embedding length of the pgvector HNSW index ensured at start when the database
           offers pgvector; README_CLAIM decision 224).
           NS-4A: WITNESS_KEYWORD_DENYLIST_FILE (one word a line: never a listed browse keyword; unset: none).
           NS-11: WITNESS_IMAGE_TEXT_MODELS_FILE (match.image-text's ordered transcriber list, with WITNESS_JUDGE_BASE_URL and
           WITNESS_JUDGE_API_KEY_FILE; unset: the method answers 503), WITNESS_IMAGE_TEXT_MAX_TOKENS (8192).
           P3: WITNESS_BLOB_URL (unset: kept files stay in the database; https://<account>.blob.core.windows.net/<container>
           with the workload identity; s3+https://host:port/bucket with WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE,
           WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE, WITNESS_BLOB_S3_CA_FILE, WITNESS_BLOB_S3_REGION (us-east-1); file:///path),
           WITNESS_BLOB_RECOVERY_DAYS (7), WITNESS_BLOB_KEEP_DB_COPY (0; 1 keeps the database copy of every moved file
           and reads try the store first, then that copy). README_CLAIM decisions 232 and 246.
           D125: WITNESS_APIFY_TOKEN_FILE (unset: a YouTube video is method-not-applicable; set: it is downloaded through
           the Apify actor streamers/youtube-video-downloader, the run's charge a `video-download` price line),
           WITNESS_APIFY_MAX_CHARGE_USD (0.50; clamped to 0.50-3.00, the run's maxTotalChargeUsd), WITNESS_APIFY_TIMEOUT_S
           (180), WITNESS_APIFY_BASE_URL (https://api.apify.com).
  blobs    `blobs move --to URL [--prefix P]`: copy the WITNESS_BLOB_URL store into another (every blob the target lacks),
           verify count and sha256 of every blob on both sides, print counts only; safe to re-run (decision 246).
           `blobs drop-db-copies`: only when WITNESS_BLOB_URL is the Azure store; checks every kept database copy against
           it (listed, same sha256) and drops them only when all match (WITNESS_DATABASE_URL); counts only, safe to re-run.
  signer   the signer sidecar (`signer serve`) and the operator key-list commands (`signer keylist init|rotate|show`); see
           claim_witness/signer.py. WITNESS_SIGNER_WRAP_KEY_FILE (optional): the wrap key that lets the admin route rotate
           the witness key inside the signer (M-20261128-SIGNER-KEYS C2); unset or absent, rotation answers 503.
  dev      API and signer in one process for a laptop: memory storage unless WITNESS_DATABASE_URL is set, a throwaway
           signing key unless WITNESS_SIGNING_KEY_FILE is set, throwaway attempt and master keys. Never for a cluster.
"""
import os
import sys


def _env_key(env, name):
    from .service import read_key_file
    path = (env.get(name) or "").strip()
    if not path:
        raise SystemExit(f"{name} is required (a file holding standard base64 of 32 bytes)")
    return read_key_file(path, name)


def _auth(env):
    from . import api, reqauth
    dev = (env.get("WITNESS_DEV_KEYS_FILE") or "").strip()
    url = (env.get("WITNESS_CALLER_KEYS_URL") or "").strip()
    return api.Auth(dev_keys=api.DevKeys.from_file(dev) if dev else None,
                    caller_keys=reqauth.CallerKeys(url, log=lambda line: print(line, flush=True)) if url else None)


def metrics_port(env):
    """WITNESS_METRICS_PORT: the port of /metrics (default 2112), or None for `off`. SystemExit when it is no port or the API's."""
    raw = (env.get("WITNESS_METRICS_PORT") or "2112").strip()
    if raw == "off":
        return None
    if not (raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535):
        raise SystemExit("WITNESS_METRICS_PORT: a port from 1 to 65535, or `off`")
    if int(raw) == int(env.get("WITNESS_PORT") or 8080):
        raise SystemExit("WITNESS_METRICS_PORT: not the API's own port, callers reach that one")
    return int(raw)


def observation_price_from_env(env):
    """WITNESS_OBSERVATION_PRICE as an int, or None when it is unset or blank: the price list's `observation` then applies
    (service.Config). It used to fall back to 5 here, so a price list file's observation never applied."""
    raw = (env.get("WITNESS_OBSERVATION_PRICE") or "").strip()
    return int(raw) if raw else None


def run_api(env, signer_client, storage, attempt_key, master_key):
    import shutil

    from . import api, apify, blobs, browse, dns, fetcher, judge, metrics, ndim, notary, receipts, search, service, tlog, transcribe
    log = lambda line: print(line, flush=True)  # noqa: E731
    armarium, case = ndim.from_env(env)
    cfg = service.Config(witness_id=env.get("WITNESS_ID") or "witness:onedroid", attempt_key=attempt_key, master_key=master_key,
                         redact_bin=(env.get("WITNESS_REDACT_BIN") or "").strip() or None,
                         rate_per_minute=int(env.get("WITNESS_RATE_PER_MINUTE") or 60),
                         judge=judge.from_env(env, log=log), price=judge.price_from_env(env),
                         fetcher=fetcher.FetcherClient.from_env(env), resolvers=dns.resolvers_from_env(env),
                         confirm_delay_s=int(env.get("WITNESS_CONFIRM_DELAY_S") or 60),
                         observation_price=observation_price_from_env(env),
                         image_digest=(env.get("WITNESS_IMAGE_DIGEST") or "").strip() or None,
                         tesseract_bin=(env.get("WITNESS_TESSERACT_BIN") or "").strip() or shutil.which("tesseract"),
                         host_fetches_per_minute=int(env.get("WITNESS_HOST_FETCHES_PER_MINUTE") or 6),
                         notary=notary.from_env(env), notary_own=notary.own_from_env(env), armarium=armarium, ndim_case=case,
                         ndim_store_evidence=(env.get("NDIM_STORE_EVIDENCE") or "0").strip() == "1",
                         batch_interval_s=int(env.get("WITNESS_BATCH_INTERVAL_S") or 3600),
                         batch_max_leaves=int(env.get("WITNESS_BATCH_MAX_LEAVES") or 100000),
                         sealer_poll_s=float(env.get("WITNESS_SEALER_POLL_S") or 30),
                         link_base=(env.get("WITNESS_LINK_BASE") or "").strip() or "https://evidence.onedroid.ai",
                         operator_accounts=[a.strip() for a in (env.get("WITNESS_OPERATOR_ACCOUNTS") or "").split(",") if a.strip()],
                         embedder=search.embedder_from_env(env), keyword_denylist=browse.denylist_from_env(env),
                         image_text=transcribe.from_env(env, log=log), blobs=blobs.from_env(env, log=log),
                         blob_recovery_days=int(env.get("WITNESS_BLOB_RECOVERY_DAYS") or 7),
                         blob_keep_db_copy=blobs.keep_db_copy_from_env(env), receipts=receipts.from_env(env),
                         seal_charge=(env.get("WITNESS_SEAL_CHARGE") or "0").strip() == "1",
                         apify=apify.ApifyYouTube.from_env(env), tlog=tlog.from_env(env))
    print(f"claim-witness: transparency log {('Rekor v2 ' + cfg.tlog.origin + ', best-effort') if cfg.tlog else 'off (no WITNESS_REKOR_URL)'}",
          flush=True)
    print(f"claim-witness: YouTube video {'through Apify, ' + repr(cfg.apify) if cfg.apify else 'method-not-applicable (no WITNESS_APIFY_TOKEN_FILE)'}",
          flush=True)
    print(f"claim-witness: fetcher {'configured' if cfg.fetcher else 'not configured (url evidence answers 503)'}; "
          f"match.screenshot {'ready' if cfg.image_digest and cfg.tesseract_bin else 'unavailable (needs WITNESS_IMAGE_DIGEST and tesseract)'}; "
          f"match.image-text {('transcribes with ' + ', '.join(m.id for m in cfg.image_text.models)) if cfg.image_text else 'unavailable (needs WITNESS_IMAGE_TEXT_MODELS_FILE)'}",
          flush=True)
    print(f"claim-witness: notary {'configured' if cfg.notary else 'not configured (batches close, never anchored)'}; "
          f"n-dim {('claimant chain per owner under case ' + case) if armarium else 'not configured (nothing is written)'}"
          f"{' with kept evidence' if armarium and cfg.ndim_store_evidence else ''}", flush=True)
    print(f"claim-witness: own-key batches "
          f"{('notarized with profile ' + cfg.notary_own.profile) if cfg.notary_own else 'close unanchored (no own notary profile)'}; "
          f"anchor receipts {('read on ' + ', '.join(cfg.receipts.chains)) if cfg.receipts else 'not read (no WITNESS_CHAIN_RPC)'}; "
          f"seal charge {'on (statements at GET /v1/seal-charges)' if cfg.seal_charge else 'off (WITNESS_SEAL_CHARGE=0)'}",
          flush=True)
    witness = service.Witness(storage, signer_client, cfg)
    host, mport = env.get("WITNESS_HOST") or "0.0.0.0", metrics_port(env)
    if mport is not None:
        metrics.serve(witness, host, mport)  # before the backfills: a slow start is seen too
    print(f"claim-witness: metrics {f'on {host}:{mport}/metrics' if mport is not None else 'OFF (WITNESS_METRICS_PORT=off), nobody can watch this service'}",
          flush=True)
    print(search.vector_start(storage, env), flush=True)  # decision 224: before the backfills, so their writes fill the index
    try:  # B7: edges and search rows for records signed or kept before this version; idempotent, never fatal
        g, s = witness.graph.backfill(), witness.search.backfill()
        print(f"claim-witness: graph backfill {g['records']} record(s), {g['edges']} edge(s); search index +{s}; "
              f"embedder {'configured' if cfg.embedder else 'not configured (semantic search answers 503, hybrid is keyword)'}",
              flush=True)
        if cfg.embedder:
            witness.search.embed_missing(1000)
    except Exception as e:
        print(f"claim-witness: graph/search backfill failed ({type(e).__name__}); the API still starts", flush=True)
    try:  # NS-4A: browse rows (subjects, keywords, types) for public records kept before this version; idempotent, never fatal
        print(f"claim-witness: browse index +{witness.browse.backfill()}; keyword denylist {len(cfg.keyword_denylist)} word(s)",
              flush=True)
    except Exception as e:
        print(f"claim-witness: browse backfill failed ({type(e).__name__}); the API still starts", flush=True)
    if cfg.judge is not None:  # D122 (trilix e13bc97e): say whether judge.supports runs its exception check
        print(judge.check_model_line(cfg.judge.check_model), flush=True)
        print(judge.agree_model_line(getattr(cfg.judge, "agree_model", None)), flush=True)  # judge.supports 1.16.0 (D135)
        print(judge.contradicted_check_line(getattr(cfg.judge, "contradicted_check_on", False)), flush=True)  # 1.17.0
        dl_line = judge.deadline_line(cfg.judge.deadline_s)  # trilix's review of #19 (c): a deadline under the start floor
        if dl_line:
            print(dl_line, flush=True)
    blobs.require_store(storage, cfg.blobs)  # trilix's change A: files only in the store and no store = refuse to start
    print(blobs.mode_line(cfg.blobs, cfg.blob_keep_db_copy), flush=True)  # decision 246: the store and the mode
    if cfg.blobs is not None:
        try:  # P3: kept files still in the database (kept before this version, or a failed move) go now; never fatal
            out = witness.blob_sweep()
            witness.last_blob_sweep = witness.now()
            print(f"claim-witness: blob store {type(cfg.blobs).__name__}; moved {out['moved']} kept observation(s), "
                  f"deleted {out['orphans_deleted']} orphan blob(s)", flush=True)
        except Exception as e:
            print(f"claim-witness: blob sweep at start failed ({type(e).__name__}); the API still starts", flush=True)
    if (env.get("WITNESS_SEALER") or "1").strip() != "0":
        witness.sealer.start()
        print(f"claim-witness: sealer every {cfg.sealer_poll_s:g} s, batches of {cfg.batch_interval_s} s or "
              f"{cfg.batch_max_leaves} leaves", flush=True)
    port = int(env.get("WITNESS_PORT") or 8080)
    srv = api.make_server(witness, _auth(env), host, port)
    print(f"claim-witness api {cfg.witness_id} on {host}:{port}", flush=True)
    srv.serve_forever()
    return 0


def run_blobs(argv, env):
    """`blobs move --to URL [--prefix P]`: copy the store WITNESS_BLOB_URL names into the store URL names (same URL rules
    and key settings as WITNESS_BLOB_URL), then verify count and sha256 of every blob on both sides. Prints counts only.
    Exit 0 when every source blob is in the target with the same bytes, 1 when not (or a store failed), 2 on bad input."""
    import argparse

    from . import blobs
    p = argparse.ArgumentParser(prog="python -m claim_witness blobs")
    sub = p.add_subparsers(dest="action", required=True)
    mv = sub.add_parser("move", help="copy every blob the target lacks, then verify both sides")
    mv.add_argument("--to", required=True, help="the target store, as a WITNESS_BLOB_URL value")
    mv.add_argument("--prefix", default="", help="only keys under this prefix (default: every key)")
    sub.add_parser("drop-db-copies", help="after the move to Azure: verify every kept database copy, then drop them")
    a = p.parse_args(argv)
    if a.action == "drop-db-copies":
        return run_drop_db_copies(env)
    src_url, dst_url = (env.get("WITNESS_BLOB_URL") or "").strip(), a.to.strip()
    if not src_url:
        print("blobs move: WITNESS_BLOB_URL (the source store) is not set", file=sys.stderr)
        return 2
    if src_url.rstrip("/").lower() == dst_url.rstrip("/").lower():
        print("blobs move: the target is the source", file=sys.stderr)
        return 2
    try:
        src, dst = blobs.from_env(env), blobs.from_env(dict(env, WITNESS_BLOB_URL=dst_url))
    except SystemExit as e:
        print(f"blobs move: {e}", file=sys.stderr)
        return 2
    if src is None or dst is None:
        print(f"blobs move: the {'source' if src is None else 'target'} store is not configured (its key files are absent)",
              file=sys.stderr)
        return 2
    try:
        out = blobs.move(src, dst, a.prefix)
    except blobs.BlobError as e:
        print(f"blobs move: a store failed ({e}); nothing was overwritten, run it again", file=sys.stderr)
        return 1
    print("blobs move: " + " ".join(f"{k}={out[k]}" for k in blobs.MOVE_COUNTS), flush=True)
    return 0 if out["ok"] else 1


def run_drop_db_copies(env):
    """`blobs drop-db-copies` (decision 246): the store is WITNESS_BLOB_URL and must be Azure (the store the API reads from
    once the homelab files have moved there); the database is WITNESS_DATABASE_URL. Every kept database copy is checked
    against the store (listed, same sha256) before any is dropped. Exit 0 when every copy verified (and was dropped, or
    there was none), 1 when one did not or the store failed (nothing dropped), 2 on bad input or a store that is not Azure."""
    from . import blobs, storage as storage_mod
    if not (env.get("WITNESS_BLOB_URL") or "").strip():
        print("blobs drop-db-copies: WITNESS_BLOB_URL (the Azure store that now holds the files) is not set", file=sys.stderr)
        return 2
    try:
        store = blobs.from_env(env)
    except SystemExit as e:
        print(f"blobs drop-db-copies: {e}", file=sys.stderr)
        return 2
    if not isinstance(store, blobs.AzureBlobStore):
        print(f"blobs drop-db-copies: refused, the store is {type(store).__name__ if store else 'not configured'}: the "
              "database copies are dropped only when WITNESS_BLOB_URL is the Azure store", file=sys.stderr)
        return 2
    if not (env.get("WITNESS_DATABASE_URL") or "").strip():
        print("blobs drop-db-copies: WITNESS_DATABASE_URL (the database that holds the copies) is not set", file=sys.stderr)
        return 2
    st = storage_mod.from_env(env)
    try:
        out = blobs.drop_db_copies(st, store)
    except blobs.BlobError as e:
        print(f"blobs drop-db-copies: the store failed ({e}); nothing was dropped, run it again", file=sys.stderr)
        return 1
    print("blobs drop-db-copies: " + " ".join(f"{k}={out[k]}" for k in blobs.DROP_COUNTS), flush=True)
    return 0 if out["ok"] else 1


def main(argv, env=None):
    env = dict(os.environ) if env is None else env
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "signer":
        from . import signer
        return signer.main(rest, env)
    if cmd == "blobs":
        return run_blobs(rest, env)
    from . import signer, storage as storage_mod
    if cmd == "api":
        st = storage_mod.from_env(env)
        client = signer.SocketSignerClient(signer.socket_path_from_env(env))
        return run_api(env, client, st, _env_key(env, "WITNESS_ATTEMPT_KEY_FILE"), _env_key(env, "WITNESS_MASTER_KEY_FILE"))
    if cmd == "dev":
        st = storage_mod.from_env(env)
        witness_id = env.get("WITNESS_ID") or "witness:dev"
        env = dict(env, WITNESS_ID=witness_id)
        key_file = (env.get("WITNESS_SIGNING_KEY_FILE") or "").strip()
        seed = signer.read_seed(key_file) if key_file else os.urandom(32)
        key_id = env.get("WITNESS_KEY_ID") or f"{witness_id}:dev"
        if st.latest_key_list() is None:
            signer.keylist_init(st, seed, key_id, witness_id)
        wrap_key = signer.read_wrap_key(env.get(signer.WRAP_ENV))  # rotation (C2) only with a wrap key
        seed, key_id = signer.load_signing_key(st, witness_id, wrap_key, seed, key_id)
        core = signer.SignerCore(seed, key_id, witness_id, st, wrap_key=wrap_key)
        return run_api(env, signer.LocalSignerClient(core), st, os.urandom(32), os.urandom(32))
    print(f"unknown command {cmd!r}\n{__doc__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
