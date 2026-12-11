"""Observations (SPEC §2.3, §2.6): a fetcher capture becomes a signed observation.

- text.canonical.txt is computed here, by the witness, from rendered.html with canon/1 at the rendered layer, so every element
  the fetcher marked data-witness-hidden is left out with its text (§9.1 step 1). A page with no rendered.html (not HTML)
  takes its text from response.body. hidden-nodes.json is kept exactly as the fetcher wrote it.
- The manifest is the §2.3 predicate, with exactly its fields; `fetcher` keeps {id, version, browser, viewport} (the fetcher's
  extra user_agent and isolation fields are not signed), plus `image` (`sha256:<64 hex>`, the fetcher image that made the
  capture) when the fetcher sent a well-formed one. Each file entry keeps the fetcher's name, sha256, size and media type.
- Public: subject [{name: final URL, digest: H(canonical manifest)}], predicate = the manifest.
- Private: the body is the manifest with visibility "private"; the payload holds only {visibility, body_commitment,
  fetched_at, fetcher: {id, version, image?}}, subject [{name: "observation", digest: body_commitment}]; the owner gets
  {salt, body}.
"""
import hashlib
import os
import re

from . import canon, ids, jcs
from .dsse import STATEMENT_TYPE
from .schemas import OBSERVATION_TYPE

TEXT_FILE = "text.canonical.txt"
COPIED = ("requested_url", "final_url", "redirects", "fetched_at", "fetch_ms", "status", "resolved_ips", "tls", "robots")


def text_canonical(data, media_type="text/html"):
    """The rendered-layer canon/1 text of a page as UTF-8 bytes (b"" when it is not readable text)."""
    try:
        return canon.canon1(data, media_type, layer="rendered").encode("utf-8")
    except ValueError:
        return b""


def _media(manifest, name):
    for e in manifest.get("files") or []:
        if e.get("name") == name:
            return e.get("media_type")
    return None


def _int(v, default=0):
    return v if isinstance(v, int) and not isinstance(v, bool) else default


PLATFORM_FIELDS = ("name", "post_uri", "author_did", "handle", "handle_resolution", "did_doc_sha256", "signature", "commit_cid",
                   "created_at_claimed")
RESOLUTION_FIELDS = ("method", "result_did", "at", "bidirectional")


def _short(v, n=512):
    return v if isinstance(v, str) and len(v) <= n else None


def platform_of(p):
    """The §2.3 `platform` of a `capture: post` (B5a): exactly its fields, strings or null (bidirectional a boolean),
    anything else dropped to null; None for a page capture."""
    if not isinstance(p, dict):
        return None
    hr = p.get("handle_resolution") if isinstance(p.get("handle_resolution"), dict) else {}
    out = {k: _short(p.get(k)) for k in PLATFORM_FIELDS if k != "handle_resolution"}
    out["signature"] = p.get("signature") if p.get("signature") in ("verified", "not-available", "failed") else "failed"
    out["handle_resolution"] = {"method": hr.get("method") if hr.get("method") in ("dns-txt", "well-known") else None,
                                "result_did": _short(hr.get("result_did")), "at": _short(hr.get("at"), 64),
                                "bidirectional": hr.get("bidirectional") is True}
    return {k: out[k] for k in PLATFORM_FIELDS}


SETTLED_BY = ("network-idle", "text-stable", "deadline")


def render_of(r):
    """The fetcher's `render` {settled_by, settle_ms} (what ended a page capture's settle wait, and how long it took), exactly
    those two fields, or None: an older fetcher sends none, and a malformed one is dropped rather than signed."""
    if not isinstance(r, dict) or set(r) != {"settled_by", "settle_ms"} or r["settled_by"] not in SETTLED_BY:
        return None
    ms = r["settle_ms"]
    if not isinstance(ms, int) or isinstance(ms, bool) or ms < 0:
        return None
    return {"settled_by": r["settled_by"], "settle_ms": ms}


SHOWN_AS = ("text-download",)


def shown_as_of(v):
    """The fetcher's `shown_as` (D143): "text-download" when the browser downloaded a text body and the fetcher showed it
    in a <pre>, so rendered.html and the screenshot are a page the fetcher built from response.body, not the server's.
    Any other value is dropped rather than signed; None (every other capture) leaves the predicate as it was."""
    return v if v in SHOWN_AS else None


VIDEO_KEYS = ("media_sha256", "media_bytes", "duration_s", "frame_interval_s", "frames", "transcriber")
TRANSCRIBER_KEYS = ("engine", "model", "model_sha256")
TRANSCRIBERS = ("whisper.cpp",)
MAX_FRAME_INTERVAL_S = 30


def _hex64(v):
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _nat(v, lo=0, hi=None):
    return isinstance(v, int) and not isinstance(v, bool) and v >= lo and (hi is None or v <= hi)


def video_of(v):
    """The fetcher's `video` of a `capture: video` (brief witness-render-video-2026-12-04 part 4): exactly {media_sha256,
    media_bytes, duration_s, frame_interval_s, frames, transcriber {engine, model, model_sha256}}, plus `via` {service "apify",
    actor, run_id} when the witness had the video downloaded through Apify (D125), or None: every other capture has none, and a
    malformed one is dropped rather than signed."""
    if not isinstance(v, dict) or set(v) - {"via"} != set(VIDEO_KEYS):
        return None
    via = v.get("via")
    if "via" in v and not via_ok(via):
        return None
    t = v["transcriber"]
    if not isinstance(t, dict) or set(t) != set(TRANSCRIBER_KEYS) or t["engine"] not in TRANSCRIBERS:
        return None
    if not (isinstance(t["model"], str) and 0 < len(t["model"]) <= 64 and _hex64(t["model_sha256"])):
        return None
    if not (_hex64(v["media_sha256"]) and _nat(v["media_bytes"]) and _nat(v["duration_s"]) and _nat(v["frames"])
            and _nat(v["frame_interval_s"], 1, MAX_FRAME_INTERVAL_S)):
        return None
    out = {"media_sha256": v["media_sha256"], "media_bytes": v["media_bytes"], "duration_s": v["duration_s"],
           "frame_interval_s": v["frame_interval_s"], "frames": v["frames"],
           "transcriber": {"engine": t["engine"], "model": t["model"], "model_sha256": t["model_sha256"]}}
    if via is not None:
        out["via"] = {"service": via["service"], "actor": via["actor"], "run_id": via["run_id"]}
    return out


VIA_KEYS = ("service", "actor", "run_id")
VIA_SERVICES = ("apify",)
VIA_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.~/-]{0,99}")


def via_ok(via):
    """D125: video.via is exactly {service: "apify", actor, run_id}, actor and run_id plain names (letters, digits, _ . ~ / -,
    at most 100)."""
    return (isinstance(via, dict) and set(via) == set(VIA_KEYS) and via["service"] in VIA_SERVICES
            and all(isinstance(via[k], str) and VIA_TEXT.fullmatch(via[k]) for k in ("actor", "run_id")))


IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def image_of(v):
    """The fetcher's fetcher.image (brief FBID: the digest of the fetcher image that made the capture, FETCHER_IMAGE_DIGEST),
    `sha256:<64 lowercase hex>`, or None: a fetcher deployed without the setting sends none, and a malformed one is dropped
    rather than signed."""
    return v if isinstance(v, str) and IMAGE_DIGEST.fullmatch(v) else None


def from_capture(manifest, files, visibility):
    """(the §2.3 manifest predicate, the files with text.canonical.txt added). A video capture's text is its transcript."""
    out = {k: v for k, v in files.items() if k != TEXT_FILE}
    if "rendered.html" in out:
        text = text_canonical(out["rendered.html"], "text/html")
    elif "transcript.txt" in out:  # capture: video: canon/1 of the transcript ([hh:mm:ss] text lines), plain text
        text = text_canonical(out["transcript.txt"], "text/plain")
    elif "response.body" in out:
        text = text_canonical(out["response.body"], _media(manifest, "response.body") or "text/plain")
    else:
        text = b""
    out[TEXT_FILE] = text
    entries = []
    for e in manifest.get("files") or []:
        if e.get("name") in out and e.get("name") != TEXT_FILE:
            entry = {"name": e["name"], "sha256": hashlib.sha256(out[e["name"]]).hexdigest(), "size": len(out[e["name"]])}
            if isinstance(e.get("media_type"), str):
                entry["media_type"] = e["media_type"]
            entries.append(entry)
    entries.append({"name": TEXT_FILE, "sha256": hashlib.sha256(text).hexdigest(), "size": len(text),
                    "media_type": "text/plain; charset=utf-8"})
    f = manifest.get("fetcher") or {}
    pred = {k: manifest.get(k) for k in COPIED}
    pred["fetch_ms"] = _int(pred["fetch_ms"])
    pred["status"] = _int(pred["status"])
    pred["redirects"] = list(pred["redirects"] or [])
    pred["resolved_ips"] = list(pred["resolved_ips"] or [])
    pred.update(fetcher={"id": f.get("id"), "version": f.get("version"), "browser": f.get("browser"),
                         "viewport": list(f.get("viewport") or [])},
                files=entries, canonicaliser=canon.CANON_ID, platform=platform_of(manifest.get("platform")),
                visibility=visibility)
    image = image_of(f.get("image"))
    if image is not None:  # absent when the fetcher sent none: the fetcher block keeps exactly the old shape
        pred["fetcher"]["image"] = image
    render = render_of(manifest.get("render"))
    if render is not None:  # absent for an older fetcher: the predicate keeps exactly the old shape
        pred["render"] = render
    video = video_of(manifest.get("video"))
    if video is not None:  # absent on every capture but a video one: the predicate keeps exactly the old shape
        pred["video"] = video
    shown_as = shown_as_of(manifest.get("shown_as"))
    if shown_as is not None:  # D143: only a text download; every other observation keeps exactly the old shape
        pred["shown_as"] = shown_as
    jcs.canonical(pred)  # integers only (BD9): a float from the fetcher stops here
    return pred, out


def manifest_digest(pred):
    return ids.sha256_hex(jcs.canonical(pred))


def statement(pred, salt=None):
    """(in-toto statement, disclosure or None) for a manifest predicate; private when pred["visibility"] is "private"."""
    if pred["visibility"] == "public":
        return {"_type": STATEMENT_TYPE, "subject": [{"name": pred["final_url"], "digest": {"sha256": manifest_digest(pred)}}],
                "predicateType": OBSERVATION_TYPE, "predicate": pred}, None
    salt = os.urandom(16) if salt is None else salt
    body = dict(pred, visibility="private")
    commitment = ids.body_commitment(salt, body)
    fetcher = {"id": pred["fetcher"]["id"], "version": pred["fetcher"]["version"]}
    if "image" in pred["fetcher"]:  # brief FBID: which fetcher image made it, as in the public predicate
        fetcher["image"] = pred["fetcher"]["image"]
    stmt = {"_type": STATEMENT_TYPE, "subject": [{"name": "observation", "digest": {"sha256": commitment}}],
            "predicateType": OBSERVATION_TYPE,
            "predicate": {"visibility": "private", "body_commitment": commitment, "fetched_at": pred["fetched_at"],
                          "fetcher": fetcher}}
    return stmt, {"salt": ids.b64url(salt), "body": body}


def files_match(pred, files):
    """True when every file the manifest lists is present and hashes to its fingerprint."""
    for e in pred.get("files") or []:
        data = files.get(e.get("name"))
        if data is None or hashlib.sha256(data).hexdigest() != e.get("sha256"):
            return False
    return True
