"""D125: a YouTube video is downloaded through Apify with the witness's own Apify key (trilix, Michal "D125 - A").

YouTube refuses downloads from cloud IPs ("Sign in to confirm you're not a bot", Engram f1e1d3ef). With WITNESS_APIFY_TOKEN_FILE
set, the witness has the actor streamers/youtube-video-downloader fetch a YouTube video (144p mp4, kept in the run's key-value
store), then the fetcher captures the file the actor returns exactly as it captures any other public video (same egress
proxy, byte and duration caps, whisper). Nothing else ever calls Apify: a URL that is not a YouTube host never reaches this
module, and without the token file the witness answers a YouTube URL as before (method-not-applicable).

One run per video, and every run carries both caps Apify enforces itself:
- maxItems=1;
- maxTotalChargeUsd = the configured cap clamped to [MIN_CHARGE_USD, MAX_CHARGE_USD] (the actor refuses a cap under 0.50,
  Engram f1e1d3ef; 3.00 is the most one run may bill, Michal 2026-10-30 for the same actor in social-mcp).

The charge is what the run itself says it cost: its usageTotalUsd, read again after the run ended until two reads in a row
agree (this actor bills per event, and the events land 10-30 s after SUCCEEDED; social-mcp live_test.go billingSettle).
1 credit = US$0.001, rounded up (credits_of). A charge that cannot be read at all is 0, and the answer says so
(charge_read false); a charge still moving when the settle time ends is the last value read (settled false): never more than
the run cost.

The token is read from its file at start, sent only in the Authorization header, and never logged, put in a URL, in an
error text or in a record.
"""
import decimal
import json
import math
import os
import time
import urllib.error
import urllib.parse
import urllib.request

ACTOR = "streamers/youtube-video-downloader"
BASE_URL = "https://api.apify.com"
MIN_CHARGE_USD = decimal.Decimal("0.50")
MAX_CHARGE_USD = decimal.Decimal("3.00")
DEFAULT_CHARGE_USD = MIN_CHARGE_USD
CREDIT_USD = decimal.Decimal("0.001")
TERMINAL = ("SUCCEEDED", "FAILED", "ABORTED", "TIMED-OUT")
# the file the actor returns must be an https address on apify.com (it comes from a third party actor's output)
FILE_HOST = "apify.com"


class ApifyFailed(Exception):
    """code: apify-capped (the run reached its charge cap without a file), apify-timeout, apify-failed; reason: the SPEC
    reason a claim gets (too-large, timeout, unreachable); detail: a short text with no key in it; run: the run's charge dict
    (charge_of) when a run was started, else None."""

    REASONS = {"apify-capped": "too-large", "apify-timeout": "timeout", "apify-failed": "unreachable"}

    def __init__(self, code, detail, run=None):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail, self.run = code, str(detail)[:300], run
        self.reason = self.REASONS[code]


def clamp_charge(usd):
    """The run's maxTotalChargeUsd: usd clamped to [0.50, 3.00]; None or unparsable is the default, 0.50."""
    try:
        d = decimal.Decimal(str(usd)) if usd not in (None, "") else DEFAULT_CHARGE_USD
    except decimal.InvalidOperation:
        d = DEFAULT_CHARGE_USD
    if not d.is_finite():
        d = DEFAULT_CHARGE_USD
    return min(MAX_CHARGE_USD, max(MIN_CHARGE_USD, d))


def credits_of(usd):
    """Credits for a US$ charge: 1 credit = US$0.001, rounded up; 0 for 0 or less."""
    d = decimal.Decimal(str(usd))
    if d <= 0:
        return 0
    return int((d / CREDIT_USD).to_integral_value(rounding=decimal.ROUND_CEILING))


def run_input(video_url):
    """The actor input: the smallest video the actor offers (it bills per MB), kept in its key-value store (social-mcp
    AudioInput, trilix-social-mcp youtube_fallback.go)."""
    return {"videos": [{"url": video_url}], "preferredQuality": "144p", "preferredFormat": "mp4", "storeInKVStore": True,
            "transcriptionAndSubtitle": "NONE"}


def file_url_ok(url):
    try:
        u = urllib.parse.urlsplit(url)
    except (ValueError, AttributeError):
        return False
    host = (u.hostname or "").lower().rstrip(".")
    return u.scheme == "https" and (host == FILE_HOST or host.endswith("." + FILE_HOST)) and not u.username and not u.password


def record_url(url):
    """The file's address as a record shows it: scheme, host and path (a query string, which may carry an access signature,
    is dropped)."""
    u = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, "", ""))


class ApifyYouTube:
    def __init__(self, token, base_url=BASE_URL, actor=ACTOR, max_charge_usd=None, timeout_s=180, poll_s=3.0,
                 settle_s=90.0, settle_poll_s=5.0, http_timeout_s=30, sleep=time.sleep, monotonic=time.monotonic):
        token = token.decode("utf-8") if isinstance(token, bytes) else str(token)
        self._token = token.strip()
        if not self._token:
            raise ValueError("the Apify token is empty")
        self.base_url, self.actor = base_url.rstrip("/"), actor
        self.max_charge_usd = clamp_charge(max_charge_usd)
        self.timeout_s, self.poll_s, self.settle_s, self.settle_poll_s = int(timeout_s), poll_s, settle_s, settle_poll_s
        self.http_timeout_s, self.sleep, self.monotonic = http_timeout_s, sleep, monotonic

    def __repr__(self):  # never the token
        return f"ApifyYouTube(actor={self.actor!r}, max_charge_usd={self.max_charge_usd})"

    @classmethod
    def from_env(cls, env):
        """None when WITNESS_APIFY_TOKEN_FILE is unset or names no file (the Secret is mounted optional: YouTube then stays
        method-not-applicable, and the start line says so); SystemExit when the file is there but cannot be read or is
        empty."""
        path = (env.get("WITNESS_APIFY_TOKEN_FILE") or "").strip()
        if not path or not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                token = f.read().strip()
        except OSError as e:
            raise SystemExit(f"WITNESS_APIFY_TOKEN_FILE: cannot read the file ({type(e).__name__})") from None
        if not token:
            raise SystemExit("WITNESS_APIFY_TOKEN_FILE: the file is empty")
        return cls(token, base_url=env.get("WITNESS_APIFY_BASE_URL") or BASE_URL,
                   max_charge_usd=env.get("WITNESS_APIFY_MAX_CHARGE_USD"),
                   timeout_s=int(env.get("WITNESS_APIFY_TIMEOUT_S") or 180))

    # http ------------------------------------------------------------------------------------------------------------------

    def _call(self, method, path, query=None, body=None):
        """(status, decoded JSON or None). Never raises for an HTTP status; OSError and friends pass through."""
        url = self.base_url + path + ("?" + urllib.parse.urlencode(query) if query else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout_s) as resp:
                status, raw = resp.status, resp.read(1 << 20)
        except urllib.error.HTTPError as e:
            with e:
                try:
                    raw = e.read(1 << 16)
                except OSError:
                    raw = b""
            status = e.code
        try:
            return status, json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError):
            return status, None

    def _scrub(self, text):
        return str(text).replace(self._token, "[redacted]")

    def _run_view(self, run_id):
        """The run's data dict, or None when it cannot be read."""
        try:
            status, doc = self._call("GET", "/v2/actor-runs/" + urllib.parse.quote(run_id, safe=""))
        except (OSError, ValueError):
            return None
        data = doc.get("data") if status == 200 and isinstance(doc, dict) else None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _usage(data):
        v = data.get("usageTotalUsd") if isinstance(data, dict) else None
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
            return None
        return decimal.Decimal(str(v))

    def _settle(self, run_id, last):
        """(charge Decimal, read, settled): usageTotalUsd read until two reads in a row agree (and are above 0), at most
        settle_s; `last` is the run view that ended the wait."""
        seen = [u for u in (self._usage(last),) if u is not None]
        end = self.monotonic() + self.settle_s
        while True:
            if len(seen) >= 2 and seen[-1] == seen[-2] and seen[-1] > 0:
                return seen[-1], True, True
            if self.monotonic() >= end:
                break
            self.sleep(self.settle_poll_s)
            u = self._usage(self._run_view(run_id))
            if u is not None:
                seen.append(u)
        if not seen:
            return decimal.Decimal(0), False, False
        return seen[-1], True, False

    def _charge(self, run_id, charge, read, settled):
        return {"actor": self.actor, "run_id": run_id, "charge_usd": float(charge), "credits": credits_of(charge),
                "charge_read": read, "settled": settled, "max_total_charge_usd": float(self.max_charge_usd)}

    def _abort(self, run_id):
        try:
            self._call("POST", "/v2/actor-runs/" + urllib.parse.quote(run_id, safe="") + "/abort")
        except (OSError, ValueError):
            pass

    # the one call ----------------------------------------------------------------------------------------------------------

    def download(self, video_url):
        """{file_url, duration_s, run: charge dict} for one YouTube video, or ApifyFailed (its .run set when a run was
        started, so its charge is still billed)."""
        query = {"maxItems": "1", "maxTotalChargeUsd": format(self.max_charge_usd, "f"), "timeout": str(self.timeout_s)}
        path = "/v2/acts/" + urllib.parse.quote(self.actor.replace("/", "~"), safe="~") + "/runs"
        try:
            status, doc = self._call("POST", path, query, run_input(video_url))
        except (OSError, ValueError) as e:
            raise ApifyFailed("apify-failed", f"the Apify run could not be started ({type(e).__name__})") from None
        data = doc.get("data") if isinstance(doc, dict) else None
        if status not in (200, 201) or not isinstance(data, dict) or not isinstance(data.get("id"), str):
            err = doc.get("error") if isinstance(doc, dict) and isinstance(doc.get("error"), dict) else {}
            kind = f" {err.get('type')}" if isinstance(err.get("type"), str) else ""
            raise ApifyFailed("apify-failed", self._scrub(f"the Apify run was refused (HTTP {status}{kind[:60]})"))
        run_id = data["id"]
        end = self.monotonic() + self.timeout_s + 30
        view = data
        while view.get("status") not in TERMINAL:
            if self.monotonic() >= end:
                self._abort(run_id)
                charge, read, settled = self._settle(run_id, self._run_view(run_id) or {})
                raise ApifyFailed("apify-timeout", f"the Apify run did not finish in {self.timeout_s} s",
                                  self._charge(run_id, charge, read, settled))
            self.sleep(self.poll_s)
            view = self._run_view(run_id) or view
        charge, read, settled = self._settle(run_id, view)
        run = self._charge(run_id, charge, read, settled)
        state, message = view.get("status"), self._scrub(view.get("statusMessage") or "")[:160]
        if state == "TIMED-OUT":
            raise ApifyFailed("apify-timeout", f"the Apify run timed out ({message})" if message else "the Apify run timed out",
                              run)
        item = self._item(view.get("defaultDatasetId")) if state == "SUCCEEDED" else None
        file_url = item.get("downloadedFileUrl") if isinstance(item, dict) else None
        if isinstance(file_url, str) and file_url_ok(file_url):
            dur = item.get("durationSeconds")
            return {"file_url": file_url, "run": run,
                    "duration_s": int(dur) if isinstance(dur, (int, float)) and not isinstance(dur, bool) else None}
        if read and charge >= self.max_charge_usd * decimal.Decimal("0.99"):
            raise ApifyFailed("apify-capped", f"the Apify run reached its US${self.max_charge_usd} charge cap without a file",
                              run)
        if isinstance(item, dict) and item.get("error"):
            why = self._scrub(f"{item.get('error')}: {item.get('note') or ''}".strip(": "))[:160]
            raise ApifyFailed("apify-failed", f"Apify could not download the video ({why})", run)
        if isinstance(file_url, str) and file_url:
            raise ApifyFailed("apify-failed", "the Apify run returned a file address that is not https on apify.com", run)
        if state != "SUCCEEDED":
            raise ApifyFailed("apify-failed", f"the Apify run ended {state}" + (f" ({message})" if message else ""), run)
        raise ApifyFailed("apify-failed", "the Apify run returned no file", run)

    def _item(self, dataset_id):
        if not isinstance(dataset_id, str) or not dataset_id:
            return None
        try:
            status, doc = self._call("GET", "/v2/datasets/" + urllib.parse.quote(dataset_id, safe="") + "/items",
                                     {"clean": "true", "limit": "1", "format": "json"})
        except (OSError, ValueError):
            return None
        return doc[0] if status == 200 and isinstance(doc, list) and doc and isinstance(doc[0], dict) else None
