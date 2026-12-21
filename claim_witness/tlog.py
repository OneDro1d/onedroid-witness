"""The transparency-log entry beside the Base anchor (trilix's option A, 21 Dec 2026; README decision 273): one Rekor v2
hashedrekord entry per sealed batch, signed by the witness's dedicated ECDSA P-256 log key (the signer's tlog_sign), best-effort.

The offline check lives in verify.py (witness-verify runs on the standard library alone) and is re-exported here:
log_key_from_spki, from_log_entry, verify_entry. Rekor v2 gives no time (no SignedEntryTimestamp): the Base anchor keeps the
time; the entry shows the batch header is in an independent public append-only log.

RekorClient.submit never raises: it answers {"state": "logged", "url", "entry"} only for an answer that verifies offline
against the pinned log key, the batch's own digest and the witness's log key, else {"state": "failed", "reason"}. Rekor v2
asks clients to wait at least 20 s for a write (rekor-tiles CLIENTS.md); the default timeout is 30 s."""
import base64
import http.client
import json
import socket
import ssl
import threading
import urllib.error
import urllib.parse

from .verify import TLOG_FIELDS  # noqa: F401
from .verify import tlog_from_log_entry as from_log_entry
from .verify import tlog_log_key_from_spki as log_key_from_spki  # noqa: F401
from .verify import tlog_verify_entry as verify_entry

ENTRIES_PATH = "/api/v2/log/entries"
DEFAULT_TIMEOUT_S = 30.0
ANSWER_MAX = 1 << 20
KEY_DETAILS = "PKIX_ECDSA_P256_SHA_256"


def _post_json(url, request_json, timeout):
    """The default transport: POST the JSON with TLS verified; the parsed answer (a dict), or an exception.

    ONE deadline for the whole submit (trilix's #81 re-gate F1): a socket timeout only bounds each read, so a log that trickles
    a byte at a time would hold the log round forever. A watchdog shuts the socket down at `timeout` seconds, and the submit
    then raises TimeoutError, which RekorClient.submit answers as unreachable. A non-2xx answer raises urllib's HTTPError, as
    urlopen did."""
    data = json.dumps(request_json, separators=(",", ":")).encode("ascii")
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("an https URL")
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ssl.create_default_context())
    fired = threading.Event()

    def kill():
        fired.set()
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(timeout, kill)
    watchdog.daemon = True
    watchdog.start()
    try:
        # The name lookup and the TCP connect run before conn.sock exists, so a watchdog that fires then shuts nothing
        # (trilix's #81 H7). Connect first, and give up at once when the deadline passed meanwhile.
        conn.connect()
        if fired.is_set():
            raise TimeoutError(f"no complete answer within {timeout} s")
        conn.request("POST", (u.path or "/") + (f"?{u.query}" if u.query else ""), body=data,
                     headers={"Content-Type": "application/json", "Accept": "application/json",
                              "User-Agent": "onedroid-claim-witness"})
        resp = conn.getresponse()
        body = resp.read(ANSWER_MAX)
        if not 200 <= resp.status < 300:
            raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
    except Exception:
        if fired.is_set():
            raise TimeoutError(f"no complete answer within {timeout} s") from None
        raise
    finally:
        watchdog.cancel()
        conn.close()
    if fired.is_set():
        raise TimeoutError(f"no complete answer within {timeout} s")
    out = json.loads(body)
    if not isinstance(out, dict):
        raise ValueError("not a JSON object")
    return out


def request_body(digest_hex, signature_b64, public_b64):
    """Rekor v2's hashedRekordRequestV002 for a sha256 digest, a DER ECDSA signature and the key's SPKI (all base64)."""
    return {"hashedRekordRequestV002": {
        "digest": base64.b64encode(bytes.fromhex(digest_hex)).decode(),
        "signature": {"content": signature_b64,
                      "verifier": {"publicKey": {"rawBytes": public_b64}, "keyDetails": KEY_DETAILS}}}}


def from_env(env):
    """The RekorClient for WITNESS_REKOR_URL (https), WITNESS_REKOR_ORIGIN (the log's checkpoint origin) and
    WITNESS_REKOR_LOG_KEY (the log's Ed25519 SubjectPublicKeyInfo, standard base64, from Sigstore's LIVE trusted_root.json),
    with WITNESS_REKOR_TIMEOUT_S (default 30); None when WITNESS_REKOR_URL is unset or empty. ValueError when the URL is set
    and the rest is missing or malformed: a half-configured log never runs silently off."""
    url = (env.get("WITNESS_REKOR_URL") or "").strip()
    if not url:
        return None
    if not url.startswith("https://") or any(c.isspace() for c in url):
        raise ValueError("WITNESS_REKOR_URL: an https:// URL")
    origin = (env.get("WITNESS_REKOR_ORIGIN") or "").strip()
    raw = (env.get("WITNESS_REKOR_LOG_KEY") or "").strip()
    try:
        key = log_key_from_spki(origin, base64.b64decode(raw, validate=True))
    except ValueError as e:
        raise ValueError(f"WITNESS_REKOR_ORIGIN / WITNESS_REKOR_LOG_KEY: {e}") from None
    t = (env.get("WITNESS_REKOR_TIMEOUT_S") or "").strip()
    try:
        timeout = float(t) if t else DEFAULT_TIMEOUT_S
    except ValueError:
        raise ValueError("WITNESS_REKOR_TIMEOUT_S: a number of seconds") from None
    if not 20 <= timeout <= 120:
        raise ValueError("WITNESS_REKOR_TIMEOUT_S: 20 to 120 seconds (Rekor v2 asks clients to wait at least 20 s)")
    return RekorClient(url, key, timeout_s=timeout)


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
