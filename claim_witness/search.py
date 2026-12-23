"""Search (SPEC §3 GET /v1/search; ARCHITECTURE §5 standalone): Postgres full text over PUBLIC kept records, an optional
embedding, and the reader's own private records listed but never content-matched.

    GET /v1/search?q=&mode=hybrid|keyword|semantic&outcome=&method=&since=&limit=&offset=&subject=&keyword=&type=

NS-4A: subject (a sid), keyword (a listed keyword) and type (a record type) match listed records only (browse.py), ANDed with
the rest; every hit gains `type` (null when the record is not listed) and `subjects` ([] then). Without them search is unchanged.

What is indexed. When a public record is kept (POST /v1/records/{id}/keep) its text (statement, claim, evidence names and URLs:
records.searchable) goes to search_docs, as a tsvector (GIN) and, when the host has an embedder, an embedding. A record that was
signed but never kept is not searchable (its envelope is not stored after the job's 24 h). A takedown deletes the row. A private
record is never indexed and never sent to an embedder: the witness holds no plaintext index of it. The owner's own plaintext
search stays GET /v1/records?q= (B3).

The query parser. q is cut into plain alphanumeric words (NFKC, casefolded, [^\\W_]+) in Python; the words are all that reaches
Postgres, as one bound parameter of plainto_tsquery('simple', ...). tsquery operators, quotes, backslashes, SQL and control
characters are separators, so no q can make a syntax error (every query is an AND of its words). q is at most 500 characters
and MAX_WORDS distinct words (422 otherwise). An empty q lists, newest kept first; a q with no word in it matches nothing.

Modes. keyword: the full-text match. semantic and hybrid need an embedder (WITNESS_EMBEDDER_URL, an OpenAI-compatible
/v1/embeddings endpoint; none on dev). Without one: semantic answers 503 semantic-unavailable (never keyword results under its
name), hybrid answers the keyword results with mode_used "keyword", degraded true and a note. With one but unreachable at query
time: semantic 503 embedder-unavailable, hybrid degraded the same way. hybrid fuses the keyword and semantic rankings by
reciprocal rank (k = 60). Every answer says mode (asked) and mode_used (done).

How each hit matched (README_CLAIM decision 247). With words in q, every record says matched_by ("keyword", "meaning" or both),
keyword and hybrid answers say keyword_hits (a yes or no, never a count), and in hybrid every record holding the words comes
before every record found by meaning only. A real embedding space puts every text a little near every other, so the meaning
ranking always has something to answer; the labels let a reader say so instead of calling it a match.

The vector index (README_CLAIM decision 224). When the database offers pgvector, the API ensures at every start a column
search_docs.embedding_vec vector(D) with an HNSW cosine index, D = WITNESS_EMBEDDER_DIM (default 1536), and fills it beside the
real[] embedding (the source and the fallback). The semantic candidates then come from the index (nearest POOL, iterative scan)
instead of the newest POOL, and are ranked here by exact cosine as before. Without pgvector, on memory storage, with a query
vector of another length or when the index query fails: the newest POOL ranked in Python, as before.

Private records. With no q the reader's own live private records are listed among the public ones (record_id, visibility, method,
outcome, witnessed_at, link: no statement, no label). With a q they are not matched, listed or counted; the answer says so
("private": {"searched": false}) to a signed-in reader. No total is ever returned, so a count cannot include what the reader
may not see."""
import http.client
import json
import math
import re
import sys
import urllib.error
import urllib.request

from . import dsse, methods
from .records import _norm, searchable
from .service import WitnessError, iso, parse_iso
from .storage import OUTCOMES

MAX_Q = 500
MAX_WORDS = 32
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_OFFSET = 10000
MAX_TEXT = 100000
MODES = ("hybrid", "keyword", "semantic")
RRF_K = 60
POOL = 1000  # candidates taken for the fusion and the semantic ranking
WORD = re.compile(r"[^\W_]+")
INT = re.compile(r"^[0-9]{1,9}$")
RECORD_ID = re.compile(r"[0-9a-fA-F]{64}")


def words(text):
    """The distinct plain words of a text, in order of first appearance."""
    seen = {}
    for w in WORD.findall(_norm(text or "")):
        seen.setdefault(w, None)
    return list(seen)


class EmbedderError(Exception):
    pass


class HttpEmbedder:
    """An OpenAI-compatible embeddings endpoint: POST {url} {"model", "input": text} -> {"data": [{"embedding": [...]}]}."""

    def __init__(self, url, model=None, api_key=None, timeout=20):
        self.url, self.model, self.api_key, self.timeout = url, model, api_key, timeout

    def embed(self, text):
        body = {"input": text}
        if self.model:
            body["model"] = self.model
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(self.url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                vec = json.loads(r.read())["data"][0]["embedding"]
            return [float(x) for x in vec]
        except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError, TypeError, http.client.HTTPException) as e:
            if isinstance(e, urllib.error.HTTPError):
                e.close()  # its body is an open response: closed here, never left to the garbage collector
            raise EmbedderError(type(e).__name__) from None


def embedder_from_env(env):
    """WITNESS_EMBEDDER_URL (the endpoint; unset or blank: no embedder), WITNESS_EMBEDDER_MODEL (optional),
    WITNESS_EMBEDDER_KEY_FILE (optional). Builds the client; makes no request."""
    url = (env.get("WITNESS_EMBEDDER_URL") or "").strip()
    if not url:
        return None
    key = None
    path = (env.get("WITNESS_EMBEDDER_KEY_FILE") or "").strip()
    if path:
        with open(path, encoding="utf-8") as f:
            key = f.read().strip()
    return HttpEmbedder(url, (env.get("WITNESS_EMBEDDER_MODEL") or "").strip() or None, key)


DEFAULT_DIM = 1536  # openai/text-embedding-3-small
MAX_DIM = 16000  # pgvector's limit for the vector type


def embedder_dim_from_env(env):
    """WITNESS_EMBEDDER_DIM: the embedding length the vector index is built for (default 1536). A bad value stops the start."""
    raw = (env.get("WITNESS_EMBEDDER_DIM") or "").strip()
    if not raw:
        return DEFAULT_DIM
    if not INT.match(raw) or not 1 <= int(raw) <= MAX_DIM:
        raise SystemExit(f"WITNESS_EMBEDDER_DIM: an integer from 1 to {MAX_DIM} (got {raw[:20]!r})")
    return int(raw)


def vector_start(storage, env):
    """Decision 224, at API start: ensure the vector index where the storage can hold one; the one start line. Never fatal
    (a bad WITNESS_EMBEDDER_DIM is a configuration error and stops the start)."""
    dim = embedder_dim_from_env(env)
    off = "semantic search ranks in Python"
    if not hasattr(storage, "ensure_vector"):
        return f"claim-witness: vector index off (memory storage); {off}"
    try:
        got = storage.ensure_vector(dim)
    except Exception as e:
        return f"claim-witness: vector index off ({type(e).__name__}); {off}"
    if not got["on"]:
        return f"claim-witness: vector index off ({got['reason']}); {off}"
    scan = ", iterative scan" if any("iterative_scan" in s for s in _settings(got["version"])) else ""
    line = (f"claim-witness: vector index on (pgvector {got['version']}, search_docs.embedding_vec vector({got['dim']}), "
            f"HNSW cosine{scan}); {got['filled']} row(s) filled")
    if got.get("backfill_error"):
        line += f", backfill failed ({got['backfill_error']})"
    return line


def _settings(version):
    from .pg import vector_query_settings
    return vector_query_settings(version)


def cosine(a, b):
    if len(a) != len(b):
        return 0.0
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b)) / (na * nb) if na and nb else 0.0


class Search:
    def __init__(self, witness):
        self.w = witness

    @property
    def st(self):
        return self.w.storage

    @property
    def embedder(self):
        return getattr(self.w.cfg, "embedder", None)

    # ------------------------------------------------------------------------------------------------------- indexing

    def _embed(self, text):
        """The embedding of a text, or None when there is no embedder or it did not answer (the record is then found by
        keyword, and embed_missing fills it in later)."""
        if self.embedder is None:
            return None
        try:
            return [float(x) for x in self.embedder.embed(text)]
        except Exception as e:
            print(f"search: embedder did not answer ({type(e).__name__})", file=sys.stderr, flush=True)
            return None

    def index(self, rid, pred):
        """Index one PUBLIC kept record from its predicate. Never called for a private one."""
        text = searchable(pred)[:MAX_TEXT]
        self.st.put_search_doc(rid, text, words(text), self._embed(text))

    def remove(self, rid):
        self.st.delete_search_doc(rid)

    def embed_missing(self, limit=100):
        """Embed the indexed records that have no embedding (the embedder was down or arrived later): the number done."""
        if self.embedder is None:
            return 0
        n = 0
        for rid in self.st.docs_missing_embedding(limit):
            doc = self.st.get_search_doc(rid)  # decision 281: one text at a time
            if doc is None:  # taken down since the ids were read
                continue
            vec = self._embed(doc["body"])
            if vec is None:
                break
            self.st.set_embedding(rid, vec)
            n += 1
        return n

    def backfill(self):
        """Index the public kept records that have no row yet (kept before this slice); the number indexed."""
        n = 0
        for light in self.st.kept_rows(visibility="public"):
            if light["taken_down_at"] is None and self.st.get_search_doc(light["record_id"]) is None:
                row = self.st.get_kept(light["record_id"])  # decision 281: one at a time
                self.index(row["record_id"], json.loads(dsse.payload_bytes(row["envelope"]))["predicate"])
                n += 1
        return n

    # ------------------------------------------------------------------------------------------------------- query

    @staticmethod
    def _int(raw, name, lo, hi, default):
        if raw is None:
            return default
        if not isinstance(raw, str) or not INT.match(raw) or not lo <= int(raw) <= hi:
            raise WitnessError(422, "invalid-request", f"{name}: an integer from {lo} to {hi}")
        return int(raw)

    def query(self, account, params):
        q = params.get("q") or ""
        if not isinstance(q, str) or len(q) > MAX_Q:
            raise WitnessError(422, "invalid-request", f"q: at most {MAX_Q} characters")
        mode = params.get("mode", "hybrid")
        if mode not in MODES:
            raise WitnessError(422, "invalid-request", "mode: hybrid, keyword or semantic")
        outcome, method = params.get("outcome"), params.get("method")
        if outcome is not None and outcome not in OUTCOMES:
            raise WitnessError(422, "invalid-request", f"outcome: one of {', '.join(OUTCOMES)}")
        if method is not None and method not in methods.METHODS:
            raise WitnessError(422, "invalid-request", "method: a method id from GET /v1/methods")
        since = None
        if params.get("since") is not None:
            try:
                since = iso(parse_iso(params["since"]))
            except (ValueError, TypeError, OverflowError):
                raise WitnessError(422, "invalid-request", "since: like 2026-11-24T10:41:07Z") from None
        limit = self._int(params.get("limit"), "limit", 1, MAX_LIMIT, DEFAULT_LIMIT)
        offset = self._int(params.get("offset"), "offset", 0, MAX_OFFSET, 0)
        only = self._browse_filter(params)
        toks = words(q)
        if len(toks) > MAX_WORDS:
            raise WitnessError(422, "invalid-request", f"q: at most {MAX_WORDS} distinct words")
        has_text = bool(q.strip())
        used, note, qvec = "keyword", None, None
        if mode in ("semantic", "hybrid") and has_text:
            if self.embedder is None:
                if mode == "semantic":
                    raise WitnessError(503, "semantic-unavailable", "this witness has no embedder (WITNESS_EMBEDDER_URL), so it "
                                                                    "cannot search by meaning; use mode=keyword")
                note = "no embedder is configured on this witness (WITNESS_EMBEDDER_URL): these are keyword results"
            else:
                try:
                    qvec = [float(x) for x in self.embedder.embed(q)]
                    used = mode
                except Exception:
                    if mode == "semantic":
                        raise WitnessError(503, "embedder-unavailable", "the embedder did not answer; try mode=keyword") from None
                    note = "the embedder did not answer: these are keyword results"
        elif mode == "semantic":
            raise WitnessError(422, "invalid-request", "q: semantic search needs a query")
        kw_set, sem_set, keyword_hits = set(), set(), None
        id_hit = self._id_hit(q, used, method, outcome, since, only)
        if (has_text and not toks and used == "keyword") or only == set():
            ids = []
            next_offset = None
            if has_text and used in ("keyword", "hybrid"):  # keyword and hybrid answers say keyword_hits, an empty filter too
                keyword_hits = False
        elif used == "keyword":
            if id_hit:  # the record the query names comes first, once: it holds position 0 of the whole list
                if offset == 0:
                    ids = self.st.search_records(toks, method, outcome, since, account, limit + 1, 0, only=only)
                    ids = [id_hit] + [r for r in ids if r != id_hit]
                else:
                    ids = self.st.search_records(toks, method, outcome, since, account, limit + 2, offset - 1, only=only)
                    ids = [r for r in ids if r != id_hit]
            else:
                ids = self.st.search_records(toks, method, outcome, since, account, limit + 1, offset, only=only)
            next_offset = offset + limit if len(ids) > limit else None
            ids = ids[:limit]
            if has_text:  # decision 247: every hit holds every word; keyword_hits is a yes or no over all pages
                kw_set = set(ids)
                keyword_hits = bool(id_hit) or (bool(ids) if offset == 0 else bool(
                    self.st.search_records(toks, method, outcome, since, None, 1, 0, only=only)))
        else:
            ranked, kw_set, sem_set = self._rank(used, toks, qvec, method, outcome, since)
            if only is not None:
                ranked = [r for r in ranked if r in only]
                kw_set, sem_set = kw_set & only, sem_set & only
            if id_hit:  # the record the query names comes first, and the query matched it exactly
                ranked = [id_hit] + [r for r in ranked if r != id_hit]
                kw_set = kw_set | {id_hit}
            if used == "hybrid":
                keyword_hits = bool(kw_set)
            ids = ranked[offset:offset + limit]
            next_offset = offset + limit if len(ranked) > offset + limit else None
        snap = self.w.browse.snapshot()  # NS-4A: each hit's type and subjects (V32)
        items = []
        for r in ids:
            x = self._item(r, snap)
            if x is None:
                continue
            if has_text:  # decision 247: how this hit matched, "keyword" before "meaning"
                x["matched_by"] = [m for m, s in (("keyword", kw_set), ("meaning", sem_set)) if r in s]
            items.append(x)
        out = {"query": q, "mode": mode, "mode_used": used, "degraded": note is not None,
               "records": items, "next_offset": next_offset}
        if keyword_hits is not None:
            out["keyword_hits"] = keyword_hits
        if note:
            out["note"] = note
        if account is not None and has_text:
            out["private"] = {"searched": False, "note": "your private records are not content-searched here (the witness holds no "
                                                         "plaintext index of them); search them with GET /v1/records?q="}
        return out

    def _id_hit(self, q, used, method, outcome, since, only):
        """The record a query of exactly one record id names (64 hex, either case, spaces around ignored), when it is a public
        kept record not taken down that passes the filters; else None. Semantic mode runs no full-text match: None there. A
        private, taken-down or unknown id gives None, so an id reveals nothing search would not show."""
        s = q.strip()
        if used == "semantic" or not RECORD_ID.fullmatch(s):
            return None
        rid = s.lower()
        if only is not None and rid not in only:
            return None
        return rid if self.st.search_records([], method, outcome, since, None, 1, 0, only={rid}) else None

    def _candidates(self, qvec, method, outcome, since):
        """Decision 224: from the vector index when it is on and the query vector has its dimension, else (or when the
        index query fails) the newest POOL embedded records, as before."""
        dim = getattr(self.st, "vector_dim", None)
        if dim and len(qvec) == dim:
            try:
                return self.st.semantic_docs_near(qvec, method, outcome, since, POOL)
            except Exception as e:
                print(f"search: vector index query failed ({type(e).__name__}); ranking in Python", file=sys.stderr, flush=True)
        return self.st.semantic_docs(method, outcome, since, POOL)

    def _rank(self, used, toks, qvec, method, outcome, since):
        # The candidates are ranked here by exact cosine (ties by record id) whichever path gave them, so the indexed and the
        # Python paths answer the same order on the same candidates.
        sem = []
        for rid, vec in self._candidates(qvec, method, outcome, since):
            c = cosine(qvec, vec)
            if c > 0:
                sem.append((-c, rid))
        sem = [rid for _c, rid in sorted(sem)]
        if used == "semantic":
            return sem, set(), set(sem)
        kw = self.st.search_records(toks, method, outcome, since, None, POOL, 0) if toks else []
        score = {}
        for lst in (kw, sem):
            for i, rid in enumerate(lst):
                score[rid] = score.get(rid, 0.0) + 1.0 / (RRF_K + i + 1)
        kw_set = set(kw)
        # Decision 247: every record that holds the words comes before every record found by meaning only; within each
        # group the reciprocal-rank order (ties by record id) stands.
        ranked = [rid for rid, _s in sorted(score.items(), key=lambda kv: (kv[0] not in kw_set, -kv[1], kv[0]))]
        return ranked, kw_set, set(sem)

    def _browse_filter(self, params):
        """NS-4A (V28, V31): the record ids the subject, keyword and type filters allow (listed records only), or None when
        none is given."""
        from .browse import SID, TYPES, normalize_word
        subject, keyword, rtype = params.get("subject"), params.get("keyword"), params.get("type")
        if subject is None and keyword is None and rtype is None:
            return None
        if subject is not None and not SID.match(subject):
            raise WitnessError(422, "invalid-request", "subject: a sid (32 lower-case hex) from GET /v1/browse/subjects")
        if keyword is not None:
            if not 1 <= len(keyword.encode("utf-8")) <= 128 or any(c in keyword for c in "\x00\r\n\t"):
                raise WitnessError(422, "invalid-request", "keyword: a word of 1 to 128 bytes")
            keyword = normalize_word(keyword)
        if rtype is not None and rtype not in TYPES:
            raise WitnessError(422, "invalid-request", f"type: one of {', '.join(TYPES)}")
        return self.w.browse.filter_ids(subject, keyword, rtype)

    def _item(self, rid, snap=None):
        row = self.st.get_kept(rid)
        if row is None:
            return None
        out = {"record_id": rid, "visibility": row["visibility"], "method": row["method"], "outcome": row["outcome"],
               "witnessed_at": row["witnessed_at"], "link": self.w.records._link(rid)}
        if row["visibility"] == "public":
            pred = json.loads(dsse.payload_bytes(row["envelope"]))["predicate"]
            out["statement"] = pred.get("statement")
            if row["method"] == "record.disclose":  # D146: the verdict and statement it publishes, beside its own SUPPORTED
                from .browse import disclosed
                out["disclosed_outcome"], out["disclosed_statement"] = disclosed(pred)
        if snap is not None:
            out.update(self.w.browse.hit_fields(snap, rid))
        return out
