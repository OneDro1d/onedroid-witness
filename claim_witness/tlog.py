"""The transparency-log entry beside the Base anchor (trilix's option A, 21 Dec 2026; README decision 273): one Rekor v2
hashedrekord entry per sealed batch, signed by the witness's dedicated ECDSA P-256 log key (the signer's tlog_sign), best-effort.

The offline check lives in verify.py (witness-verify runs on the standard library alone) and is re-exported here:
log_key_from_spki, from_log_entry, verify_entry. Rekor v2 gives no time (no SignedEntryTimestamp): the Base anchor keeps the
time; the entry shows the batch header is in an independent public append-only log.

RekorClient.submit never raises: it answers {"state": "logged", "url", "entry"} only for an answer that verifies offline
against the pinned log key, the batch's own digest and the witness's log key, else {"state": "failed", "reason"}. Rekor v2
asks clients to wait at least 20 s for a write (rekor-tiles CLIENTS.md); the default timeout is 30 s."""
import base64
import json
import ssl
import urllib.error
import urllib.request

from .verify import TLOG_FIELDS  # noqa: F401
from .verify import tlog_from_log_entry as from_log_entry
from .verify import tlog_log_key_from_spki as log_key_from_spki  # noqa: F401
from .verify import tlog_verify_entry as verify_entry

ENTRIES_PATH = "/api/v2/log/entries"
DEFAULT_TIMEOUT_S = 30.0
ANSWER_MAX = 1 << 20
KEY_DETAILS = "PKIX_ECDSA_P256_SHA_256"


def _post_json(url, request_json, timeout):
    """The default transport: POST the JSON with TLS verified; the parsed answer (a dict), or an exception."""
    data = json.dumps(request_json, separators=(",", ":")).encode("ascii")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "onedroid-claim-witness"})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
        out = json.loads(resp.read(ANSWER_MAX))
    if not isinstance(out, dict):
        raise ValueError("not a JSON object")
    return out


def request_body(digest_hex, signature_b64, public_b64):
    """Rekor v2's hashedRekordRequestV002 for a sha256 digest, a DER ECDSA signature and the key's SPKI (all base64)."""
    return {"hashedRekordRequestV002": {
        "digest": base64.b64encode(bytes.fromhex(digest_hex)).decode(),
        "signature": {"content": signature_b64,
                      "verifier": {"publicKey": {"rawBytes": public_b64}, "keyDetails": KEY_DETAILS}}}}


class RekorClient:
    def __init__(self, url, log_key, timeout_s=DEFAULT_TIMEOUT_S, transport=None):
        self.url = url.rstrip("/")
        self.log_key = log_key  # {origin, ed25519} pinned (log_key_from_spki)
        self.timeout_s = float(timeout_s)
        self.transport = transport or _post_json

    @property
    def origin(self):
        return self.log_key["origin"]

    def submit(self, digest_hex, signature_b64, public_b64):
        try:
            answer = self.transport(self.url + ENTRIES_PATH, request_body(digest_hex, signature_b64, public_b64),
                                    self.timeout_s)
        except urllib.error.HTTPError as e:
            code = e.code
            e.close()
            return {"state": "failed", "reason": f"http_{code}"}
        except urllib.error.URLError as e:
            return {"state": "failed", "reason": f"unreachable ({type(e.reason).__name__})"}
        except (OSError, TimeoutError) as e:
            return {"state": "failed", "reason": f"unreachable ({type(e).__name__})"}
        except Exception as e:  # noqa: BLE001 - a log failure never fails the sealer
            return {"state": "failed", "reason": f"bad_answer ({type(e).__name__})"}
        try:
            entry = from_log_entry(answer, self.origin)
        except (KeyError, TypeError, ValueError):
            return {"state": "failed", "reason": "bad_answer (not a TransparencyLogEntry)"}
        ok, reasons, _ = verify_entry(entry, self.log_key, expect_digest_hex=digest_hex,
                                      expect_key_der=base64.b64decode(public_b64))
        if not ok:
            return {"state": "failed", "reason": "unverified: " + ", ".join(reasons)}
        return {"state": "logged", "url": self.url, "entry": entry}
