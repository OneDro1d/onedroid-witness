"""P3: the blob store for kept observation files (pin spec D107, "storage first").

A file moves here when its observation is kept (Storage.move_observation_files_to_blobs); unkept files stay in the database
and go after 24 h. The bytes are exactly what the database held: sealed boxes for a private observation, the fetched bytes for
a public one, so custody (BD1) does not change. Key: obs/<observation id>/<file name>.

Three implementations of one contract: MemoryBlobStore (tests), DirBlobStore (a laptop), AzureBlobStore (deployed: the Blob
REST API over urllib with an Entra ID bearer token from the pod's workload identity; no SDK, no account key)."""
import email.utils
import json
import os
import pathlib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API_VERSION = "2023-11-03"
STORAGE_SCOPE = "https://storage.azure.com/.default"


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
    """trilix's change A: once any kept file lives in the blob store, starting without one would turn every kept bundle into
    503. Refuse to start instead, naming the count."""
    if store is None:
        n = storage.count_blob_files()
        if n:
            raise SystemExit(f"{n} kept observation file(s) live in the blob store but WITNESS_BLOB_URL is not set: refusing to "
                             "start (every kept bundle would answer 503). Set WITNESS_BLOB_URL to the container that holds them.")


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
                except (urllib.error.URLError, OSError, ValueError) as e:
                    raise BlobError(f"token exchange failed ({type(e).__name__})") from None
                if not isinstance(out.get("access_token"), str):
                    raise BlobError("token exchange answered without an access_token")
                self._token, self._expires = out["access_token"], now + int(out.get("expires_in") or 0)
            return self._token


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
            e.read()
            return e.code, b""
        except (urllib.error.URLError, OSError) as e:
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


def from_env(env=os.environ):
    """WITNESS_BLOB_URL unset: None (files stay in the database). An https:// URL: AzureBlobStore with the workload
    identity. file:///path: DirBlobStore. Any other scheme (http:// would send the bearer token in clear) stops the start."""
    url = (env.get("WITNESS_BLOB_URL") or "").strip()
    if not url:
        return None
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme == "file":
        return DirBlobStore(urllib.parse.urlsplit(url).path)
    if scheme != "https":
        raise SystemExit(f"WITNESS_BLOB_URL must be an https:// or file:// URL, not {scheme or 'a URL without a scheme'}://...: "
                         "the store is read with a bearer token, never over plain http")
    token = WorkloadIdentityToken.from_env(env)
    if token is None:
        raise SystemExit("WITNESS_BLOB_URL is set but the workload identity is not (AZURE_TENANT_ID, AZURE_CLIENT_ID, "
                         "AZURE_FEDERATED_TOKEN_FILE)")
    return AzureBlobStore(url, token)
