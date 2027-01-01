"""The HTTP API (SPEC §3), slice B1 routes, in the standard library's ThreadingHTTPServer (the onedroid_witness/server.py
style): one JSON answer per request, one log line per request with no bodies and no keys.

    POST /v1/witness              check one claim (JSON, or multipart: a part "request" plus one part per object, named by
                                  its sha256)
    GET  /v1/jobs/{id}            job status (the caller's own jobs only)
    POST /v1/agent-keys           register an agent's Ed25519 public key for the calling account
    POST /v1/observe              fetch a URL and sign an observation, with no claim (B2b)
    GET  /v1/observations/{id}    an observation's envelope and file names: public ones open, private ones to their account
    GET  /v1/observations/{id}/files/{name}   one file's bytes, same rule
    GET  /v1/methods              the method registry, the methods tarball's code_sha256, the judge's models and the price list
    GET  /v1/price                the price list in credits (BD3) with each model run's price, listed and unlisted rules
    GET  /v1/models               the ranked model list (M-20261127-WITNESS-MODELS WM-1): rank, kind, credits_per_run, rank_note
    GET  /.well-known/witness.json
    GET  /v1/key-lists/{seq}
    GET  /healthz

B3 (kept records, SPEC §3 and DECISIONS BD1; claim_witness/records.py, sealer.py):

    GET    /v1/records/{id}/seal              the seal of any record or observation id (open)
    POST   /v1/records/{id}/keep              keep a record: {envelope, disclosure? (private), keep_evidence_days?, evidence?}
                                              as JSON, or multipart (part "request" plus one part per evidence object)
    GET    /v1/records/{id}                   a kept record: the envelope and seal to anyone; a private record's disclosure to
                                              its owner (API key) and to a share-token holder (?token= or X-Witness-Share-Token)
    GET    /v1/records/{id}/bundle            the tar for witness-verify --bundle (same reader rule)
    GET    /v1/records/{id}/evidence/{sha}    one kept evidence file (public record: anyone; private: owner, evidence token)
    POST   /v1/records/{id}/shares            owner: a share token {days?, evidence?}; GET lists; DELETE .../shares/{token_id}
    GET    /v1/records?q=&method=&outcome=&since=   owner search over the caller's own kept private records
    GET    /v1/records/{id}/graph?depth=2     (B7) the PROV-O nodes and edges this reader may see (claim_witness/graph.py)
    GET    /v1/search?q=&mode=&outcome=&method=&since=&limit=&offset=   (B7) public records plus the reader's own (claim_witness/search.py)
    DELETE /v1/records/{id}                   owner delete (private records)
    DELETE /v1/records/{id}/evidence          owner: delete the kept evidence
    POST   /v1/records/{id}/takedown          owner or operator: hide the record and its bundle (the seal stays)
    POST   /v1/records/{id}/unlist            (NS-4A) operator: the record leaves every browse list and count

M-20261128-SIGNER-KEYS (README_CLAIM.md "Agent keys, action receipts and witness key rotation"):

    GET    /v1/agent-keys                     the caller's agent keys, newest first, revoked included
    POST   /v1/agent-keys/{id}/revoke         owner: revoke a key {reason?}
    GET    /v1/agent-keys/{id}                open: {agent_key_id, agent, public_key, created_at, revoked_at}
    GET    /v1/agent-keys/{id}/actions        owner: the key's register and revoke receipts
    GET    /v1/records/{id}/actions           the record's signed action receipts (reader rule of GET /v1/records/{id})
    GET    /v1/admin/witness-keys             operator: the witness agent type, its current key and key list
    POST   /v1/admin/witness-keys/rotate      operator: a new witness key made inside the signer {reason?, revoke?, sealers?}
    GET    /v1/seal-charges?after&limit       operator: the signed seal-charge statements, oldest first (decision 258)
    X-OneDroid-Agent (or the JSON body field `agent`): the agent block on checks, observe, keep, shares, share revoke, takedown,
    delete and delete-evidence; never logged.

NS-4A browse (claim_witness/browse.py), public, GET only, no credential read: /v1/browse/subjects, /v1/browse/subjects/{sid},
/v1/browse/keywords, /v1/browse/keywords/{word}, /v1/browse/categories, /v1/browse/records/{id}.

Auth (BD8) for the first three: `Authorization: Bearer <dev key>` (WITNESS_DEV_KEYS_FILE, each key mapped to an account; any
X-Witness-Account header is ignored), or the BFF's onedroid-req/1 signature (X-Store-Key, X-Store-Time, X-Store-Signature,
verified against the key list at WITNESS_CALLER_KEYS_URL) plus X-Witness-Account naming the account; POST /v1/observe the
same. GET /v1/observations authenticates when credentials are sent (to read the account's private ones). The other routes
are open.
"""
import email.parser
import email.policy
import hmac
import json
import re
import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, jcs, metrics as metrics_mod, reqauth
from .service import MODEL_KEY_HEADER, WitnessError
from .storage import EvidenceStoreUnavailable

ACCOUNT = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")
JOB_PATH = re.compile(r"^/v1/jobs/([A-Za-z0-9_-]{1,64})$")
KEYLIST_PATH = re.compile(r"^/v1/key-lists/([0-9]{1,9})$")
OBS_PATH = re.compile(r"^/v1/observations/([0-9a-f]{64})$")
OBS_FILE_PATH = re.compile(r"^/v1/observations/([0-9a-f]{64})/files/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$")
REC_PATH = re.compile(r"^/v1/records/([0-9a-f]{64})$")
REC_SUB = re.compile(r"^/v1/records/([0-9a-f]{64})/(seal|bundle|shares|keep|takedown|evidence|graph|unlist|actions)$")
AK_PATH = re.compile(r"^/v1/agent-keys/(ak_[0-9a-f]{32})$")
AK_SUB = re.compile(r"^/v1/agent-keys/(ak_[0-9a-f]{32})/(revoke|actions)$")
AGENT_HEADER = "X-OneDroid-Agent"  # A4: never logged (log_message prints method, path and status only)
REC_EVIDENCE = re.compile(r"^/v1/records/([0-9a-f]{64})/evidence/([0-9a-f]{64})$")
REC_SHARE = re.compile(r"^/v1/records/([0-9a-f]{64})/shares/(tok_[0-9a-f]{16})$")


class DevKeys:
    """Static dev API keys (BD8, dev only until B4): a JSON file, either {"<key>": "<account>"} or
    {"keys": [{"key": "<key>", "account": "<account>"}]}."""

    def __init__(self, mapping):
        self.mapping = {}
        for k, a in mapping.items():
            if isinstance(k, str) and len(k) >= 16 and isinstance(a, str) and ACCOUNT.match(a):
                self.mapping[k] = a

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        if isinstance(doc, dict) and isinstance(doc.get("keys"), list):
            doc = {e.get("key"): e.get("account") for e in doc["keys"] if isinstance(e, dict)}
        if not isinstance(doc, dict):
            raise SystemExit(f"{path}: not a dev key file")
        return cls(doc)

    def account(self, key):
        found = None
        for k, a in self.mapping.items():  # compare every key, in constant time each
            if hmac.compare_digest(k.encode("utf-8"), key.encode("utf-8")):
                found = a
        return found


class Auth:
    def __init__(self, dev_keys=None, caller_keys=None):
        self.dev_keys, self.caller_keys = dev_keys, caller_keys

    def account(self, method, path, body, headers):
        """The calling account, or WitnessError 401 (503 when the caller key list cannot be had)."""
        authz = headers.get("Authorization") or ""
        if authz:
            if not authz.startswith("Bearer ") or self.dev_keys is None:
                raise WitnessError(401, "unauthorized", "send Authorization: Bearer <api key>")
            acct = self.dev_keys.account(authz[len("Bearer "):].strip())
            if acct is None:
                raise WitnessError(401, "unauthorized", "unknown API key")
            return acct
        if headers.get("X-Store-Signature") and self.caller_keys is not None:
            try:
                who = self.caller_keys.verify_request(method, path, body, headers)
            except reqauth.KeyServiceUnavailable:
                raise WitnessError(503, "caller-keys-unavailable", "the caller key list cannot be read") from None
            if who is None:
                raise WitnessError(401, "unauthorized", "the onedroid-req/1 signature does not verify")
            acct = headers.get("X-Witness-Account") or ""
            if not ACCOUNT.match(acct):
                raise WitnessError(401, "unauthorized", "a signed BFF request names its account in X-Witness-Account")
            return acct
        raise WitnessError(401, "unauthorized", "send Authorization: Bearer <api key>, or a signed onedroid-req/1 request")


def parse_body(content_type, raw):
    """(request object, {sha256: bytes}) from a JSON or multipart body; WitnessError 400 otherwise."""
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct == "multipart/form-data":
        msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
            b"Content-Type: " + content_type.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
        if not msg.is_multipart():
            raise WitnessError(400, "malformed", "the multipart body does not parse")
        req, parts = None, {}
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            data = part.get_payload(decode=True) or b""
            if name == "request":
                req = data
            elif isinstance(name, str) and re.match(r"^[0-9a-f]{64}$", name):
                parts[name] = data
            else:
                raise WitnessError(400, "malformed", "multipart parts are \"request\" and one per object, named by its sha256")
        if req is None:
            raise WitnessError(400, "malformed", "a multipart request has a part named \"request\" holding the JSON")
        return _json(req), parts
    if ct in ("application/json", ""):
        return _json(raw), {}
    raise WitnessError(400, "malformed", "send application/json or multipart/form-data")


def _json(raw):
    try:
        return jcs.loads_strict(raw)
    except jcs.CanonicalError as e:
        raise WitnessError(400, "malformed", f"the body is not JSON with integers only: {e}") from None


def answered(do):
    """A handler's do_<verb> that always answers (README decision 284): an error nobody caught is a 503 while the database can't
    be reached, else a 500, and the connection ends. The answer never says what happened, the log does. A caller who hung up, or
    an answer that has begun, gets no second one."""
    def run(handler):
        try:
            return do(handler)
        except Exception as e:  # noqa: BLE001 - whatever it is, the caller is told that it failed
            if handler.answered is not None or isinstance(e, (ConnectionError, TimeoutError)):
                raise
            handler.close_connection = True  # the body may not have been read
            psycopg = sys.modules.get("psycopg")  # not loaded: no database is used
            if psycopg is not None and isinstance(e, psycopg.OperationalError):
                print(f"{handler.command}: the database can't be reached ({type(e).__name__})", file=sys.stderr, flush=True)
                handler._error(WitnessError(503, "database-unavailable", "the service can't reach its database; try again later",
                                            {"Connection": "close"}))
            else:
                traceback.print_exc()
                handler._error(WitnessError(500, "internal", "the service failed on this request", {"Connection": "close"}))
    return run


def make_handler(witness, auth):
    max_body = witness.cfg.max_body_bytes

    class Handler(BaseHTTPRequestHandler):
        server_version = f"claim-witness/{__version__}"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            print(f"{self.address_string()} {self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}", flush=True)

        def send_response(self, code, message=None):
            self.answered = code  # what metrics.counted reads
            super().send_response(code, message)

        def _send(self, code, obj, headers=None):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, code, data, content_type="application/octet-stream"):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _maybe_account(self, path):
            if self.headers.get("Authorization") or self.headers.get("X-Store-Signature"):
                return auth.account("GET", path, b"", self.headers)
            return None

        def _error(self, e):
            self._send(e.status, e.body(), e.headers)

        def _read_body(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise WitnessError(400, "malformed", "Content-Length is not a number") from None
            if n < 0:
                raise WitnessError(400, "malformed", "Content-Length is negative")
            if n > max_body:
                self.close_connection = True
                raise WitnessError(413, "too-large", f"a request is at most {max_body} bytes")
            return self.rfile.read(n) if n else b""

        def _query(self):
            q = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "", keep_blank_values=True)
            return {k: v[0] for k, v in q.items()}

        def _token(self):
            return self._query().get("token") or self.headers.get("X-Witness-Share-Token") or None

        def _records_get(self, path):
            """The B3 read routes, or None when the path is not one of them."""
            rec = witness.records
            if path == "/v1/records":
                acct = auth.account("GET", path, b"", self.headers)
                q = self._query()
                return self._send(200, rec.search(acct, q.get("q"), q.get("method"), q.get("outcome"), q.get("since")))
            m = REC_PATH.match(path)
            if m:
                return self._send(200, rec.view(self._maybe_account(path), m.group(1), self._token()))
            m = REC_EVIDENCE.match(path)
            if m:
                return self._send_bytes(200, rec.evidence_file(self._maybe_account(path), m.group(1), m.group(2), self._token()))
            m = REC_SUB.match(path)
            if m and m.group(2) == "seal":
                seal = witness.sealer.seal_view(m.group(1))
                if seal is None:
                    raise WitnessError(404, "not-found", "this witness signed no payload with this id")
                return self._send(200, seal)
            if m and m.group(2) == "bundle":
                return self._send_bytes(200, rec.bundle(self._maybe_account(path), m.group(1), self._token()), "application/x-tar")
            if m and m.group(2) == "graph":  # B7: the nodes and edges this reader may see
                return self._send(200, witness.graph.view(self._maybe_account(path), m.group(1), self._query().get("depth"),
                                                          self._token()))
            if m and m.group(2) == "shares":
                return self._send(200, rec.share_list(auth.account("GET", path, b"", self.headers), m.group(1)))
            if m and m.group(2) == "actions":  # B3: the record's signed action receipts (reader rule of GET /v1/records/{id})
                return self._send(200, rec.actions_view(self._maybe_account(path), m.group(1), self._token()))
            if path.startswith("/v1/records/"):
                raise WitnessError(404, "not-found", f"no route GET {path}")
            return None

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            try:
                if path == "/v1/records" or path.startswith("/v1/records/"):
                    return self._records_get(path)
                if path == "/v1/search":  # B7: public records, plus the reader's own listed (key optional)
                    return self._send(200, witness.search.query(self._maybe_account(path), self._query()))
                if path.startswith("/v1/browse/"):  # NS-4A: public, and no credential is ever read (V27)
                    status, out, headers = witness.browse.route(path, self._query())
                    return self._send(status, out, headers)
                if path == "/healthz":
                    ok, out = witness.health()
                    return self._send(200 if ok else 503, out)
                if path == "/v1/methods":
                    return self._send(200, witness.methods_registry())
                if path == "/v1/price":
                    return self._send(200, witness.price_view())
                if path == "/v1/models":  # WM-1: the ranked model list (public, no key)
                    return self._send(200, witness.models_view())
                if path == "/.well-known/witness.json":
                    return self._send(200, witness.well_known())
                if path == "/v1/agent-keys":  # A3: the caller's own keys
                    return self._send(200, witness.list_agent_keys(auth.account("GET", path, b"", self.headers)))
                m = AK_PATH.match(path)
                if m:  # A3: open, so any verifier can fetch a key
                    return self._send(200, witness.agent_key_view(m.group(1)))
                m = AK_SUB.match(path)
                if m and m.group(2) == "actions":
                    return self._send(200, witness.agent_key_actions(auth.account("GET", path, b"", self.headers), m.group(1)))
                if path == "/v1/admin/witness-keys":  # C4: operator accounts only
                    return self._send(200, witness.witness_keys_view(auth.account("GET", path, b"", self.headers)))
                if path == "/v1/seal-charges":  # decision 258: operator accounts only (the BFF's settler)
                    acct = auth.account("GET", path, b"", self.headers)
                    q = self._query()
                    after, limit = q.get("after", "0"), q.get("limit", "100")
                    if not (after.isdigit() and len(after) <= 18 and limit.isdigit() and 1 <= int(limit) <= 500):
                        raise WitnessError(422, "invalid-request", "after: an integer >= 0; limit: 1 to 500")
                    return self._send(200, witness.seal_charges_view(acct, int(after), int(limit)))
                m = KEYLIST_PATH.match(path)
                if m:
                    return self._send(200, witness.key_list(int(m.group(1))))
                if path.startswith("/v1/key-lists/"):
                    raise WitnessError(404, "not-found", "no such key list")
                m = OBS_PATH.match(path)
                if m:
                    return self._send(200, witness.observation_view(self._maybe_account(path), m.group(1)))
                m = OBS_FILE_PATH.match(path)
                if m:
                    return self._send_bytes(200, witness.observation_file(self._maybe_account(path), m.group(1), m.group(2)))
                if path.startswith("/v1/observations/"):
                    raise WitnessError(404, "not-found", "no such observation")
                m = JOB_PATH.match(path)
                if m or path.startswith("/v1/jobs/"):
                    acct = auth.account("GET", path, b"", self.headers)
                    if not m:
                        raise WitnessError(404, "not-found", "no such job")
                    return self._send(200, witness.job_view(acct, m.group(1)))
                raise WitnessError(404, "not-found", f"no route GET {path}")
            except WitnessError as e:
                self._error(e)
            except EvidenceStoreUnavailable as e:  # P3: a kept file in the blob store could not be read or deleted
                self._error(WitnessError(503, "evidence-store-unavailable",
                                         f"kept file {e.what}: {e.action} failed; try again later"))

        def _json_or_empty(self, raw):
            return _json(raw) if raw.strip() else {}

        def do_DELETE(self):
            path = self.path.split("?", 1)[0]
            try:
                raw = self._read_body()
                acct = auth.account("DELETE", path, raw, self.headers)
                agent = self.headers.get(AGENT_HEADER)  # A4: a DELETE carries the agent block in the header
                m = REC_PATH.match(path)
                if m:
                    return self._send(200, witness.records.delete(acct, m.group(1), agent_header=agent))
                m = REC_SUB.match(path)
                if m and m.group(2) == "evidence":
                    return self._send(200, witness.records.delete_evidence(acct, m.group(1), agent_header=agent))
                m = REC_SHARE.match(path)
                if m:
                    return self._send(200, witness.records.share_revoke(acct, m.group(1), m.group(2), agent_header=agent))
                raise WitnessError(404, "not-found", f"no route DELETE {path}")
            except WitnessError as e:
                self._error(e)
            except EvidenceStoreUnavailable as e:  # P3: a kept file in the blob store could not be read or deleted
                self._error(WitnessError(503, "evidence-store-unavailable",
                                         f"kept file {e.what}: {e.action} failed; try again later"))

        def _records_post(self, path):
            m = REC_SUB.match(path)
            if not m or m.group(2) not in ("keep", "shares", "takedown", "unlist"):
                return False
            raw = self._read_body()
            acct = auth.account("POST", path, raw, self.headers)
            rid, what = m.group(1), m.group(2)
            agent = self.headers.get(AGENT_HEADER)  # A4: or the body field `agent`, never both
            if what == "keep":
                body, parts = parse_body(self.headers.get("Content-Type"), raw)
                self._send(200, witness.records.keep(acct, rid, body, parts, agent_header=agent))
            elif what == "shares":
                self._send(200, witness.records.share_create(acct, rid, self._json_or_empty(raw), agent_header=agent))
            elif what == "unlist":  # NS-4A: an operator account only (V37)
                witness.no_agent(agent, "unlist")
                self._send(200, witness.browse.unlist(acct, rid, self._json_or_empty(raw)))
            else:
                self._send(200, witness.records.takedown(acct, rid, self._json_or_empty(raw), agent_header=agent))
            return True

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            try:
                if path.startswith("/v1/records/") and self._records_post(path):
                    return
                ak = AK_SUB.match(path)
                if path not in ("/v1/witness", "/v1/agent-keys", "/v1/observe", "/v1/admin/witness-keys/rotate") \
                        and not (ak and ak.group(2) == "revoke"):
                    self._read_body()
                    raise WitnessError(404, "not-found", f"no route POST {path}")
                raw = self._read_body()
                acct = auth.account("POST", path, raw, self.headers)
                agent = self.headers.get(AGENT_HEADER)
                if path == "/v1/agent-keys":  # A3: a person adds a key; no agent block
                    witness.no_agent(agent, "agent-key-register")
                    return self._send(200, witness.register_agent_key(acct, _json(raw)))
                if ak:
                    witness.no_agent(agent, "agent-key-revoke")
                    return self._send(200, witness.revoke_agent_key(acct, ak.group(1), self._json_or_empty(raw)))
                if path == "/v1/admin/witness-keys/rotate":  # C4: operator accounts only
                    witness.no_agent(agent, "witness-key-rotate")
                    return self._send(200, witness.rotate_witness_key(acct, self._json_or_empty(raw)))
                # own model key (C1): X-Witness-Model-Key is read on these two routes only and handed to the service, which
                # uses it only with options.billing own-key; it is never logged (log_message prints method, path, status)
                model_key = self.headers.get(MODEL_KEY_HEADER)
                # an error these two RETURN is a job's, counted when the job failed; one they raise is the request's own
                if path == "/v1/observe":
                    status, out, headers = witness.observe(acct, _json(raw), model_key=model_key, agent_header=agent)
                    self.of_job = True
                    return self._send(status, out, headers)
                body, parts = parse_body(self.headers.get("Content-Type"), raw)
                status, out, headers = witness.submit(acct, body, parts, self.headers.get("Idempotency-Key"), model_key=model_key,
                                                      agent_header=agent)
                self.of_job = True
                self._send(status, out, headers)
            except WitnessError as e:
                self._error(e)
            except EvidenceStoreUnavailable as e:  # P3: a kept file in the blob store could not be read or deleted
                self._error(WitnessError(503, "evidence-store-unavailable",
                                         f"kept file {e.what}: {e.action} failed; try again later"))

    for verb in ("do_GET", "do_POST", "do_DELETE"):
        setattr(Handler, verb, metrics_mod.counted(witness.metrics, answered(getattr(Handler, verb))))
    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True


def make_server(witness, auth, host="0.0.0.0", port=8080):
    return Server((host, port), make_handler(witness, auth))
