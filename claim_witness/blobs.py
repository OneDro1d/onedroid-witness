"""P3: the blob store for kept observation files (pin spec D107, "storage first").

A file moves here when its observation is kept (Storage.move_observation_files_to_blobs); unkept files stay in the database
and go after 24 h. The bytes are exactly what the database held: sealed boxes for a private observation, the fetched bytes for
a public one, so custody (BD1) does not change. Key: obs/<observation id>/<file name>.

Four implementations of one contract: MemoryBlobStore (tests), DirBlobStore (a laptop), AzureBlobStore (deployed: the Blob
REST API over urllib with an Entra ID bearer token from the pod's workload identity; no SDK, no account key), S3BlobStore
(an S3-compatible store, path-style, AWS SigV4 over urllib, no SDK; the homelab store until Azure roles exist, README_CLAIM
decision 246). move() copies one store into another (`python -m claim_witness blobs move --to URL`); with
WITNESS_BLOB_KEEP_DB_COPY=1 a moved file keeps its database copy, and drop_db_copies() (`blobs drop-db-copies`) drops those
copies once the store is Azure and every one is verified."""
import datetime
import email.utils
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API_VERSION = "2023-11-03"
STORAGE_SCOPE = "https://storage.azure.com/.default"
S3_REGION = "us-east-1"
S3_KEY_ENV = ("WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE", "WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE")
_S3_KEY = re.compile(r"[\x21-\x7e]{1,512}")


class BlobError(Exception):
    """The store could not be reached or refused the request (not: the blob is absent, which is None)."""


def obs_key(obs_id, name):
    return f"obs/{obs_id}/{name}"


class BlobStore:
    def put(self, key, data): raise NotImplementedError
    def get(self, key): raise NotImplementedError  # bytes, or None when absent
    def delete(self, key): raise NotImplementedError  # absent is not an error
    def list(self, prefix): raise NotImplementedError  # every key starting with prefix

    def list_modified(self, prefix):
        """{key: last-modified epoch seconds, or None when the store does not say} for every key under prefix. The orphan
        sweep treats None as young (never deleted)."""
        return {k: None for k in self.list(prefix)}


def require_store(storage, store):
    """trilix's change A: once any kept file lives ONLY in the blob store, starting without one would turn every kept bundle
    into 503. Refuse to start instead, naming the count. A file whose database copy was kept (WITNESS_BLOB_KEEP_DB_COPY,
    decision 246) reads from the database without a store, so it does not count; in drop mode every moved file counts."""
    if store is None:
        n = storage.count_blob_only_files()
        if n:
            raise SystemExit(f"{n} kept observation file(s) live only in the blob store but no store is configured "
                             "(WITNESS_BLOB_URL is not set, or its S3 key files are absent): refusing to start (every kept "
                             "bundle would answer 503). Set WITNESS_BLOB_URL to the store that holds them.")


KEEP_DB_COPY_ENV = "WITNESS_BLOB_KEEP_DB_COPY"


def keep_db_copy_from_env(env=os.environ):
    """WITNESS_BLOB_KEEP_DB_COPY: 1/true/yes/on keeps the database copy of every moved file (decision 246); unset, 0,
    false, no, off drops it after a verified move (decision 232). Anything else stops the start."""
    v = (env.get(KEEP_DB_COPY_ENV) or "").strip().lower()
    if v in ("", "0", "false", "no", "off"):
        return False
    if v in ("1", "true", "yes", "on"):
        return True
    raise SystemExit(f"{KEEP_DB_COPY_ENV} must be 1 or 0")


def mode_line(store, keep_db_copy):
    """The start-up line: the store type and what a move does with the database copy."""
    if store is None:
        return ("claim-witness: blob store not configured (kept observation files stay in the database)"
                + (f"; {KEEP_DB_COPY_ENV}=1 has nothing to keep" if keep_db_copy else ""))
    mode = (f"database copy kept ({KEEP_DB_COPY_ENV}=1: reads try the store first, then the database copy)" if keep_db_copy
            else "database copy dropped after a verified move")
    return f"claim-witness: blob store {type(store).__name__}, {mode}"


class MemoryBlobStore(BlobStore):
    """Tests. fail_puts = True makes every put raise BlobError. clock stamps each put (the orphan sweep's age rule)."""

    def __init__(self, clock=time.time):
        self.lock = threading.Lock()
        self.data, self.modified = {}, {}
        self.clock = clock
        self.fail_puts = False

    def put(self, key, data):
        if self.fail_puts:
            raise BlobError("put refused (test)")
        with self.lock:
            self.data[key] = bytes(data)
            self.modified[key] = self.clock()

    def get(self, key):
        with self.lock:
            return self.data.get(key)

    def delete(self, key):
        with self.lock:
            self.data.pop(key, None)
            self.modified.pop(key, None)

    def list(self, prefix):
        with self.lock:
            return sorted(k for k in self.data if k.startswith(prefix))

    def list_modified(self, prefix):
        with self.lock:
            return {k: self.modified.get(k) for k in self.data if k.startswith(prefix)}

    def keys(self):
        return self.list("")


class DirBlobStore(BlobStore):
    """A directory on disk (the operator CLI on a laptop). Keys are relative paths; '..' is refused."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key):
        parts = key.split("/")
        if not key or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"bad blob key {key!r}")
        return self.root.joinpath(*parts)

    def put(self, key, data):
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".part")
        tmp.write_bytes(bytes(data))
        os.replace(tmp, p)

    def get(self, key):
        p = self._path(key)
        return p.read_bytes() if p.is_file() else None

    def delete(self, key):
        try:
            self._path(key).unlink()
        except FileNotFoundError:
            pass

    def list(self, prefix):
        out = []
        for p in self.root.rglob("*"):
            if p.is_file() and not p.name.endswith(".part"):
                k = p.relative_to(self.root).as_posix()
                if k.startswith(prefix):
                    out.append(k)
        return sorted(out)

    def list_modified(self, prefix):
        return {k: self._path(k).stat().st_mtime for k in self.list(prefix)}


class WorkloadIdentityToken:
    """An Entra ID access token for Azure Storage from the AKS workload identity: the projected service-account token
    (AZURE_FEDERATED_TOKEN_FILE) is exchanged at {authority}/{tenant}/oauth2/v2.0/token (client credentials with a JWT
    client assertion). Cached until five minutes before it expires. The token file is re-read on each exchange (the kubelet
    rotates it)."""

    def __init__(self, tenant_id, client_id, token_file, authority="https://login.microsoftonline.com", clock=time.time,
                 timeout=20):
        self.tenant_id, self.client_id, self.token_file = tenant_id, client_id, token_file
        self.authority, self.clock, self.timeout = authority.rstrip("/"), clock, timeout
        self.lock = threading.Lock()
        self._token, self._expires = None, 0

    @classmethod
    def from_env(cls, env=os.environ):
        need = ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_FEDERATED_TOKEN_FILE")
        if not all(env.get(k) for k in need):
            return None
        return cls(env["AZURE_TENANT_ID"], env["AZURE_CLIENT_ID"], env["AZURE_FEDERATED_TOKEN_FILE"],
                   env.get("AZURE_AUTHORITY_HOST") or "https://login.microsoftonline.com")

    def __call__(self):
        with self.lock:
            now = self.clock()
            if self._token is None or now >= self._expires - 300:
                assertion = pathlib.Path(self.token_file).read_text().strip()
                form = urllib.parse.urlencode({
                    "client_id": self.client_id, "grant_type": "client_credentials", "scope": STORAGE_SCOPE,
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": assertion}).encode()
                req = urllib.request.Request(f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token", data=form, method="POST",
                                             headers={"Content-Type": "application/x-www-form-urlencoded"})
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as r:
                        out = json.loads(r.read())
                except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
                    if isinstance(e, urllib.error.HTTPError):
                        e.close()  # its body is an open response: closed here, never left to the garbage collector
                    raise BlobError(f"token exchange failed ({type(e).__name__})") from None
                if not isinstance(out.get("access_token"), str):
                    raise BlobError("token exchange answered without an access_token")
                self._token, self._expires = out["access_token"], now + int(out.get("expires_in") or 0)
            return self._token


def _drain_error(e):
    """Read and close an HTTPError's body. The status is what counts; a connection that breaks while the body is read
    (reset, short read) is ignored here, so the caller acts on the status and never sees a bare OSError or http.client
    exception (get_observation_files and the sweep catch only BlobError)."""
    with e:  # closes the error's open response body (Python 3.14 warns when the collector has to)
        try:
            e.read()
        except (OSError, http.client.HTTPException):
            pass


class AzureBlobStore(BlobStore):
    """One private container, by its URL (https://<account>.blob.core.windows.net/<container>). token() gives a bearer
    token with Storage Blob Data Contributor on the container."""

    def __init__(self, container_url, token, timeout=30):
        self.base, self.token, self.timeout = container_url.rstrip("/"), token, timeout

    def _req(self, method, key=None, data=None, query=None, extra=None):
        url = self.base + ("/" + urllib.parse.quote(key, safe="/") if key is not None else "")
        if query:
            url += "?" + urllib.parse.urlencode(query)
        hd = {"Authorization": f"Bearer {self.token()}", "x-ms-version": API_VERSION}
        hd.update(extra or {})
        if data is not None:
            hd["Content-Length"] = str(len(data))
        req = urllib.request.Request(url, data=data, method=method, headers=hd)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            _drain_error(e)
            return e.code, b""
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise BlobError(f"{method} failed ({type(e).__name__})") from None

    def put(self, key, data):
        code, _ = self._req("PUT", key, bytes(data), extra={"x-ms-blob-type": "BlockBlob",
                                                            "Content-Type": "application/octet-stream"})
        if code not in (200, 201):
            raise BlobError(f"PUT answered {code}")

    def get(self, key):
        code, body = self._req("GET", key)
        if code == 404:
            return None
        if code != 200:
            raise BlobError(f"GET answered {code}")
        return body

    def delete(self, key):
        code, _ = self._req("DELETE", key)
        if code not in (200, 202, 404):
            raise BlobError(f"DELETE answered {code}")

    def list(self, prefix):
        return sorted(self.list_modified(prefix))

    def list_modified(self, prefix):
        out, marker = {}, ""
        while True:
            q = {"restype": "container", "comp": "list", "prefix": prefix}
            if marker:
                q["marker"] = marker
            code, body = self._req("GET", query=q)
            if code != 200:
                raise BlobError(f"LIST answered {code}")
            root = ET.fromstring(body)
            for b in root.iter("Blob"):
                name = b.findtext("Name")
                if not name:
                    continue
                lm = b.findtext("Properties/Last-Modified")
                try:
                    out[name] = email.utils.parsedate_to_datetime(lm).timestamp() if lm else None
                except (TypeError, ValueError):
                    out[name] = None
            marker = (root.findtext("NextMarker") or "").strip()
            if not marker:
                return out


def sigv4_authorization(method, path, query, headers, payload_hash, access_key_id, secret, region, amz_date):
    """The AWS Signature Version 4 Authorization header for S3. `path` is the URI path as sent (each segment already
    percent-encoded once), `query` the canonical query string (sorted, encoded), `headers` the signed headers with
    lower-case names and their values as sent, `amz_date` YYYYMMDDTHHMMSSZ. Reproduces AWS's documented S3 examples
    (tests_claim/test_blob_store_s3.py, SigV4Vectors)."""
    names = sorted(headers)
    canonical = "\n".join([method, path, query, "".join(f"{n}:{' '.join(str(headers[n]).split())}\n" for n in names),
                           ";".join(names), payload_hash])
    scope = f"{amz_date[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (amz_date[:8], region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope},SignedHeaders={';'.join(names)},Signature={signature}"


def read_s3_key(path):
    """One key from a mounted file: printable ASCII without spaces, surrounding whitespace dropped. ValueError (whose
    message never holds the file's content) when it is not."""
    raw = pathlib.Path(path).read_bytes()
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if not _S3_KEY.fullmatch(text):
        raise ValueError("not one key (printable ASCII, no spaces)")
    return text


def _enc(s):
    return urllib.parse.quote(str(s), safe="-_.~")


def _iso_epoch(text):
    try:
        return datetime.datetime.fromisoformat(text.strip().replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return None


class S3BlobStore(BlobStore):
    """One bucket of an S3-compatible store, path-style (https://host:port/bucket/key), signed with AWS SigV4. The access
    key id and secret are read from their files on every request (so a rotated Secret is used, and the keys are never an
    attribute, a repr or a message); TLS is always verified, against ca_file when given, else the system's trust."""

    def __init__(self, endpoint, bucket, access_key_id_file, secret_access_key_file, ca_file=None, region=S3_REGION,
                 clock=time.time, timeout=30):
        u = urllib.parse.urlsplit(endpoint)
        if u.scheme.lower() != "https" or not u.hostname or u.path.strip("/") or u.query or u.fragment or "@" in u.netloc:
            raise ValueError("the S3 endpoint must be https://host[:port] (TLS is always verified)")
        if not bucket or "/" in bucket:
            raise ValueError("the S3 bucket must be one path segment")
        self.host = u.netloc.lower()
        self.endpoint = f"https://{self.host}"
        self.bucket, self.region, self.clock, self.timeout = bucket, region or S3_REGION, clock, timeout
        self.access_key_id_file, self.secret_access_key_file, self.ca_file = access_key_id_file, secret_access_key_file, ca_file
        self.tls = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        if self.tls.verify_mode != ssl.CERT_REQUIRED or not self.tls.check_hostname:
            raise ValueError("the S3 store's TLS context does not verify")

    def __repr__(self):
        return f"S3BlobStore({self.endpoint}/{self.bucket}, region {self.region})"

    __str__ = __repr__

    def _keys(self):
        try:
            return read_s3_key(self.access_key_id_file), read_s3_key(self.secret_access_key_file)
        except (OSError, ValueError):
            raise BlobError("the S3 key files cannot be read") from None

    def _req(self, method, key=None, data=None, query=None):
        path = f"/{self.bucket}" + ("/" + urllib.parse.quote(key, safe="/") if key is not None else "")
        qs = "&".join(f"{_enc(k)}={_enc(v)}" for k, v in sorted((query or {}).items()))
        body = b"" if data is None else bytes(data)
        payload_hash = hashlib.sha256(body).hexdigest()
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.clock()))
        signed = {"host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        key_id, secret = self._keys()
        hd = {"Host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date,
              "Authorization": sigv4_authorization(method, path, qs, signed, payload_hash, key_id, secret, self.region,
                                                   amz_date)}
        del key_id, secret
        if data is not None:
            hd["Content-Length"] = str(len(body))
            hd["Content-Type"] = "application/octet-stream"
        req = urllib.request.Request(self.endpoint + path + ("?" + qs if qs else ""), data=body if data is not None else None,
                                     method=method, headers=hd)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.tls) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            _drain_error(e)  # an S3 error body can name the access key id (SignatureDoesNotMatch): never repeated
            code = e.code
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise BlobError(f"{method} failed ({type(e).__name__})") from None
        return code, b""

    def put(self, key, data):
        code, _ = self._req("PUT", key, bytes(data))
        if code not in (200, 201):
            raise BlobError(f"PUT answered {code}")

    def get(self, key):
        code, body = self._req("GET", key)
        if code == 404:
            return None
        if code != 200:
            raise BlobError(f"GET answered {code}")
        return body

    def delete(self, key):
        code, _ = self._req("DELETE", key)
        if code not in (200, 202, 204, 404):
            raise BlobError(f"DELETE answered {code}")

    def list(self, prefix):
        return sorted(self.list_modified(prefix))

    def list_modified(self, prefix):
        out, token = {}, ""
        while True:
            q = {"list-type": "2", "prefix": prefix}
            if token:
                q["continuation-token"] = token
            code, body = self._req("GET", query=q)
            if code != 200:
                raise BlobError(f"LIST answered {code}")
            try:
                root = ET.fromstring(body)
            except ET.ParseError:
                raise BlobError("LIST answered unreadable XML") from None
            for c in root.findall("{*}Contents"):  # any or no namespace (ElementPath; Element.iter takes no wildcard)
                name = c.findtext("{*}Key")
                if name:
                    out[name] = _iso_epoch(c.findtext("{*}LastModified"))
            truncated = (root.findtext("{*}IsTruncated") or "").strip().lower() == "true"
            token = (root.findtext("{*}NextContinuationToken") or "").strip()
            if not truncated or not token:
                return out


MOVE_COUNTS = ("source", "target", "copied", "already", "verified", "mismatched", "missing", "target_only")


def move(src, dst, prefix=""):
    """One-shot store-to-store copy (homelab to Azure). Copies every blob under prefix that dst lacks (a blob dst already
    holds is never overwritten, even when it differs), then reads every source blob on both sides and compares sha256.
    Safe to re-run. Counts only: ok is true when every source blob is in dst with the same bytes."""
    src_keys = src.list(prefix)
    before = set(dst.list(prefix))
    copied = already = 0
    for k in src_keys:
        if k in before:
            already += 1
            continue
        data = src.get(k)
        if data is not None:
            dst.put(k, data)
            copied += 1
    verified = mismatched = missing = 0
    for k in src_keys:
        a, b = src.get(k), dst.get(k)
        if a is None or b is None:
            missing += 1
        elif hashlib.sha256(a).digest() == hashlib.sha256(b).digest():
            verified += 1
        else:
            mismatched += 1
    after = dst.list(prefix)
    out = {"source": len(src_keys), "target": len(after), "copied": copied, "already": already, "verified": verified,
           "mismatched": mismatched, "missing": missing, "target_only": len(set(after) - set(src_keys))}
    out["ok"] = verified == len(src_keys) and not mismatched and not missing
    return out


DROP_COUNTS = ("db_copies", "store_blobs", "verified", "mismatched", "missing", "dropped")


def drop_db_copies(storage, store):
    """`blobs drop-db-copies` (decision 246): after the move to Azure, drop the database copies that WITNESS_BLOB_KEEP_DB_COPY
    kept. Only when the store is Azure (ValueError otherwise: the homelab store has no replica and no backup, so its
    files keep their database copy). Every database copy is checked first: its blob is listed in the store and its bytes
    have the sha256 the row recorded. One mismatch or missing blob and nothing is dropped; a store failure (BlobError)
    drops nothing either. The drop itself only clears rows whose sha256 still matches. Idempotent. Counts only."""
    if not isinstance(store, AzureBlobStore):
        raise ValueError(f"the database copies are dropped only when the store is Azure, not {type(store).__name__}")
    rows = storage.blob_files_with_db_copy()
    listed = set(store.list("obs/"))
    verified = mismatched = missing = 0
    for oid, name, sha in rows:
        key = obs_key(oid, name)
        data = store.get(key) if key in listed else None
        if data is None:
            missing += 1
        elif hashlib.sha256(data).hexdigest() == sha:
            verified += 1
        else:
            mismatched += 1
    out = {"db_copies": len(rows), "store_blobs": len(listed), "verified": verified, "mismatched": mismatched,
           "missing": missing, "dropped": 0}
    out["ok"] = verified == len(rows)
    if out["ok"] and rows:
        out["dropped"] = storage.drop_observation_db_copies(rows)
    return out


def _s3_from_env(parts, env, log):
    try:
        parts.port
    except ValueError:
        raise SystemExit("WITNESS_BLOB_URL: the s3+https:// URL has a bad port") from None
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment or not parts.hostname:
        raise SystemExit("WITNESS_BLOB_URL: an S3 store is s3+https://host[:port]/bucket, with no credentials, query or "
                         f"fragment (the keys come from {S3_KEY_ENV[0]} and {S3_KEY_ENV[1]})")
    bucket = parts.path.strip("/")
    if not bucket or "/" in bucket:
        raise SystemExit("WITNESS_BLOB_URL: an S3 store is s3+https://host[:port]/bucket, with exactly one bucket and no "
                         "other path")
    files = [(env.get(name) or "").strip() for name in S3_KEY_ENV]
    if not all(files):
        raise SystemExit(f"WITNESS_BLOB_URL is an s3+https:// URL but {S3_KEY_ENV[0]} and {S3_KEY_ENV[1]} are not both set")
    present = [os.path.exists(f) for f in files]
    if not any(present):  # the optional Secret volume is not created yet: no store, as with WITNESS_BLOB_URL unset
        if log:
            log(f"claim-witness: blob store S3 not configured: {S3_KEY_ENV[0]} and {S3_KEY_ENV[1]} are absent (their "
                "optional Secret is not mounted); kept observation files stay in the database")
        return None
    for name, f, here in zip(S3_KEY_ENV, files, present):
        if not here:
            raise SystemExit(f"{name}: absent while the other S3 key file is there; refusing to start")
        try:
            read_s3_key(f)
        except (OSError, ValueError):
            raise SystemExit(f"{name}: not one key (printable ASCII, no spaces)") from None
    ca = (env.get("WITNESS_BLOB_S3_CA_FILE") or "").strip() or None
    region = (env.get("WITNESS_BLOB_S3_REGION") or "").strip() or S3_REGION
    try:
        return S3BlobStore(f"https://{parts.netloc}", bucket, files[0], files[1], ca_file=ca, region=region)
    except (OSError, ssl.SSLError):
        raise SystemExit("WITNESS_BLOB_S3_CA_FILE: not a readable PEM CA certificate") from None
    except ValueError:
        raise SystemExit("WITNESS_BLOB_URL: not a usable s3+https:// URL") from None


def from_env(env=os.environ, log=None):
    """WITNESS_BLOB_URL unset: None (files stay in the database). An https:// URL: AzureBlobStore with the workload
    identity. s3+https://host[:port]/bucket: S3BlobStore, keys from WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE and
    WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE (both absent = no store, said through log; one absent, or a file that is not one
    key, stops the start), CA from WITNESS_BLOB_S3_CA_FILE (else the system's trust), region WITNESS_BLOB_S3_REGION
    (us-east-1). file:///path: DirBlobStore. Any other scheme stops the start (http:// would send the credentials in clear)."""
    url = (env.get("WITNESS_BLOB_URL") or "").strip()
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme == "file":
        return DirBlobStore(parts.path)
    if scheme == "s3+https":
        return _s3_from_env(parts, env, log)
    if scheme != "https":
        raise SystemExit(f"WITNESS_BLOB_URL must be an https://, s3+https:// or file:// URL, not "
                         f"{scheme or 'a URL without a scheme'}://...: the store is read with credentials, never over plain "
                         "http")
    token = WorkloadIdentityToken.from_env(env)
    if token is None:
        raise SystemExit("WITNESS_BLOB_URL is set but the workload identity is not (AZURE_TENANT_ID, AZURE_CLIENT_ID, "
                         "AZURE_FEDERATED_TOKEN_FILE)")
    return AzureBlobStore(url, token)
