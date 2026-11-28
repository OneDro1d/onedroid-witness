-- M-20261128-SIGNER-KEYS (SPEC A3, B, C2): agent key labels and revocation, the witness's sealed signing keys, and the signed
-- receipt of every witness action. All IF NOT EXISTS, so a database that has 001 to 009 gains this file alone and keeps its rows.

-- A3: a label the person typed (1-64 printable characters, or null) and the revocation time (epoch seconds, or null).
-- Re-registering a key never changes either (ON CONFLICT DO NOTHING in pg.py).
ALTER TABLE agent_keys ADD COLUMN IF NOT EXISTS label text;
ALTER TABLE agent_keys ADD COLUMN IF NOT EXISTS revoked_at bigint;
CREATE INDEX IF NOT EXISTS agent_keys_account ON agent_keys (account, created_at);

-- C2: a witness signing key made by the signer's `rotate` op. `sealed` is crypto.seal_box(wrap key, "signer-key/1|" + key_id,
-- seed): AES-256-GCM under a key derived from WITNESS_SIGNER_WRAP_KEY_FILE, which only the signer container mounts. The seed is
-- never stored in the clear.
CREATE TABLE IF NOT EXISTS signer_keys (
    key_id      text PRIMARY KEY,
    witness_id  text NOT NULL,
    sealed      bytea NOT NULL,
    created_at  bigint NOT NULL
);

-- B1/B3: each signed action receipt (predicateType https://onedroid.ai/witness/action/v1) by what it is about: a record (its
-- id), an agent key (its id) or a witness key (the witness id). The receipt's own signing-log row and leaf are in signing_log.
CREATE TABLE IF NOT EXISTS action_receipts (
    seq           bigserial PRIMARY KEY,
    receipt_id    text NOT NULL,          -- H(canonical payload), the signing log's payload_id
    action        text NOT NULL,
    subject_kind  text NOT NULL CHECK (subject_kind IN ('record', 'agent-key', 'witness-key')),
    subject       text NOT NULL,
    envelope      text NOT NULL,          -- the DSSE envelope, exact JSON text
    at            bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS action_receipts_subject ON action_receipts (subject_kind, subject, seq);
