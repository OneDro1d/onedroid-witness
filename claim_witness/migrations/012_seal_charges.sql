-- Decision 258, the seal charge (trilix 9329449f, 625371fa). With WITNESS_SEAL_CHARGE on, a claim record's signing-log row keeps
-- the account it was signed for, taken at sign time, until the record's seal-charge statement is signed; then it is NULL (the
-- statement holds it). Rows from before this migration, and rows signed while the switch is off, have none and are never charged.
-- seal_charges holds each signed statement once per charge_id = H(batch_id + record_id); seq is the feed's order.

ALTER TABLE signing_log ADD COLUMN IF NOT EXISTS account text;
CREATE INDEX IF NOT EXISTS signing_log_uncharged ON signing_log (seq) WHERE account IS NOT NULL AND batch_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS seal_charges (
    seq        bigserial PRIMARY KEY,
    charge_id  text NOT NULL UNIQUE,
    record_id  text NOT NULL,
    batch_id   text NOT NULL,
    envelope   text NOT NULL,                -- the DSSE envelope, exact JSON text
    created_at bigint NOT NULL
);
