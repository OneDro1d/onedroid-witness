"""The transparency-log entry beside the Base anchor (trilix's option A, 21 Dec 2026; README decision 272b): one Rekor v2
hashedrekord entry per sealed batch, signed by the witness's dedicated ECDSA P-256 log key, best-effort.

The offline check lives in verify.py (witness-verify runs on the standard library alone) and is re-exported here:
log_key_from_spki, from_log_entry, verify_entry. Rekor v2 gives no time (no SignedEntryTimestamp): the Base anchor keeps the
time; the entry shows the batch header is in an independent public append-only log."""
from .verify import TLOG_FIELDS  # noqa: F401
from .verify import tlog_from_log_entry as from_log_entry  # noqa: F401
from .verify import tlog_log_key_from_spki as log_key_from_spki  # noqa: F401
from .verify import tlog_verify_entry as verify_entry  # noqa: F401
