-- P3 (pin spec D107, "storage first"): a kept observation's files move to the blob store (key obs/<observation_id>/<name>).
-- The row stays: sha256 and size of the stored bytes (ciphertext for a private observation), in_blob true, data NULL.
-- Rows written before this migration keep their data; in_blob false; sha256 and size are filled when they move.

ALTER TABLE observation_files ADD COLUMN IF NOT EXISTS sha256 text;
ALTER TABLE observation_files ADD COLUMN IF NOT EXISTS size bigint;
ALTER TABLE observation_files ADD COLUMN IF NOT EXISTS in_blob boolean NOT NULL DEFAULT false;
ALTER TABLE observation_files ALTER COLUMN data DROP NOT NULL;
DO $$ BEGIN
    ALTER TABLE observation_files ADD CONSTRAINT observation_files_held CHECK (in_blob OR data IS NOT NULL);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
CREATE INDEX IF NOT EXISTS observation_files_here ON observation_files (observation_id) WHERE NOT in_blob;
