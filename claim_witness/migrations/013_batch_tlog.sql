-- Decision 273, the transparency-log entry beside the anchor (trilix's option A, 21 Dec 2026). Each batch may keep the result
-- of its Rekor v2 submission as exact JSON text: {"state": "logged", "url", "entry": {...}} or {"state": "failed", "reason",
-- "attempts"}. NULL means no submission was made (no log configured, or a batch from before this migration).

ALTER TABLE batches ADD COLUMN IF NOT EXISTS tlog text;
