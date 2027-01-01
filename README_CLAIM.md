# claim-witness, slices B1, B6, B2b, B5a (post.by-author) and B3 (keep, store, sealer), integrated

The single-claim witness (SPEC Draft 3, `.df/missions/M-20261124-CLAIM-WITNESS/SPEC.md` in the claims notepad, plus
`M-20261124-WITNESS-BUILD/DECISIONS.md` BD1-BD14, which wins where they differ). Branch `v1/claim-keep` adds B3 on
`v1/claim-integrate`: keep, the private store, delete and takedown, the sealer and n-dim ("Keep" to "n-dim" below). One claim in, one signed record out. The old
`onedroid_witness/` package is untouched and keeps running until cut-over (B8).

Branch `v1/claim-integrate` joins two separately verified slices on the B1 core (`v1/claim-witness`): B6, `judge.supports`
(`v1/claim-judge`), and B2b, observations with `url` and `observation` evidence and three methods (`v1/claim-observe`). The
sections below describe the joined witness; "Integration" says what joining them decided, and the builder decisions keep each
slice's own list, renumbered so that no two share a number.

## What B1 does

- **Records.** in-toto Statement v1 in a DSSE envelope, Ed25519, payload = RFC 8785 canonical JSON with integers only (BD9).
  Record id = H(payload), claim id = H(canonical claim), leaf = H(0x00 || payload) (SPEC §2.0). `claim_witness/jcs.py`,
  `ids.py`, `dsse.py`, `record.py`.
- **Private records** (the default visibility): the payload holds only the §2.6 allow-list (`visibility, body_commitment,
  finding, outcome, reason, method, limits, detail, attempt, options_used, witnessed_at, witness`); the subject is the claim
  commitment. The answer carries `disclosure: {salt (base64url), body}` once. `options_used` there leaves out `writer` and
  `claim_source`, the caller's own words (an address or a document's sha256, a model's name): they are in the body only
  (`record.BODY_ONLY_OPTIONS`). Private records signed before 31 Dec 2026 with one of these options show them.
  `detail` is open too: it holds counts, places, thresholds and fixed words, never a value of the evidence or the claim
  (compute.figure broke this until 1.3.0, decision 282).
- **Methods** (`claim_witness/methods/`, standard library only): `match.exact`, `quote.in-source`, `tests.pass` (parsers: Jest
  JSON, `go test -json`, JUnit XML including pytest `--junitxml`, the pytest `-rA` summary). Each has its slots, its T and F
  templates, its findings with their classes, and its fixed `limits`. canon/1 (§9.1) is `methods/canon.py`. The outcome table
  (§2.4) is `record.outcome_for`.
- **Attempts** (§7.3): HMAC-SHA256 tags under the attempt key, kept 30 days, scope `account`, counted for private and public
  checks alike.
- **Public screening** (§3, VR-21, BD11): image and PDF objects are refused (`media-not-allowed`); the signed text fields go
  through `tools/redact-copy` (vendored, built into the image at `/app/bin/redact-copy`, named by `WITNESS_REDACT_BIN`) and
  through personal-data rules (email, phone, IBAN, payment card, US SSN shape). A hit is 422 `personal-data`. The fields are
  the claim's params and statement, evidence names, media types and URLs, and `options.writer` and `options.claim_source`
  (`screen.option_texts`; a release date inside `writer.model` is no phone number).
- **The signer sidecar** (`claim_witness/signer.py`): Unix socket only (path from `WITNESS_SIGNER_SOCKET`), requests
  `{predicateType, payload}`, schema checks for claim, observation and batch-header payloads, DSSE Ed25519, one signing-log
  row per signature. Key lists are signed only by the operator command, with the outgoing and the incoming key (§7.4).
- **The HTTP API** (`claim_witness/api.py`, `service.py`): `POST /v1/witness` (200 within `wait` s, else 202 and
  `GET /v1/jobs/{id}`), `POST /v1/agent-keys`, `GET /v1/methods`, `GET /.well-known/witness.json`, `GET /v1/key-lists/{seq}`,
  `GET /healthz`. Auth: dev keys from `WITNESS_DEV_KEYS_FILE`, or the BFF's `onedroid-req/1` signature plus `X-Witness-Account`
  (BD8). Agent content signatures with the nonce (24 h) and time (300 s) checks (VR-22). `Idempotency-Key`, and the
  object-only idempotency rule.
- **Storage** (BD7): one interface (`storage.py`), in memory for unit tests and Postgres 16 with psycopg 3 for the cluster
  (`pg.py`, plain SQL migrations in `claim_witness/migrations/`). Jobs are kept 24 h with their answer encrypted (AES-256-GCM
  under a key derived from the master key, BD1).
- **witness-verify** (`claim_witness/verify.py`, standard library only; `cryptography` when importable, else a pure RFC 8032
  Ed25519, BD10): §6 steps 1 (key list), 2 (signature), 3 (payload canonical, record id, claim id or both commitments), 5 (key
  validity), 6 (files and a re-run of the method from the tarball), 7 (agent signature). Step 4 (the seal) came with B3:
  see "Sealer". Every check prints `PASS`, `FAIL` or `SKIP` with its name; any FAIL exits 1.
- **Test vectors** (`claim_witness/vectors/vectors.json`): RFC 8785, canon/1, claim ids, record ids and leaves, commitments,
  attempt tags, templates for every method and both assertions, and a signed public and private record with their key list.
  `python3 -m claim_witness.vectors --check` reproduces each one in the witness and in witness-verify.
- **The methods tarball** (§9.4): `tools/build_methods_tarball.py --out DIR` writes `witness-methods-<version>.tar.gz` (files
  sorted, mtime 0, uid/gid 0, no names, gzip mtime 0) and prints its sha256, which is every record's `method.code_sha256` and
  what `GET /v1/methods` reports.

## judge.supports

Slice B6 (SPEC §4 and §5, DECISIONS BD2 and BD3). A statement in the submitter's own words and 1 to 5 evidence items, judged by
one to three language models. `claim_witness/methods/judge_supports.py` holds everything that decides, standard library only,
and ships in the methods tarball. `claim_witness/judge.py` makes the model calls and computes the price.

- **The claim.** `{"method": "judge.supports", "method_major": 1, "params": {}, "assertion": true|false, "statement": "..."}`.
  The statement is required: 1 to 4,000 characters of NFC text. The record's `statement` is that text, prefixed
  `Asserted false: ` when the assertion is false. Findings are `judged-supports` (+), `judged-contradicted` (−) and
  `judged-silent` (○), and the outcome follows the §2.4 table.
- **Evidence.** One slot, `evidence`, takes 1 to 5 items, each an `object` or an `observation` (SPEC §2.2). `url` and
  `record` evidence is 422 `wrong-evidence-slots`: a page is judged from an observation made first (`POST /v1/observe`, or
  the observation of another check). An observation item is `{slot, kind: "observation", id}` or `{..., envelope, key_list?,
  files?}` and goes through the Evidence-trust rule of "Observations" below before any model is called: untrusted gives no
  finding (`evidence-untrusted`) unless `options.accept_untrusted` is true, unreadable gives `unreadable`. An object's
  visible text is its canon/1 text. For an HTML object, the elements canon/1 drops for being hidden are kept apart as hidden
  nodes and never sent to a model. `item_from_observation` reads an observation's
  `text.canonical.txt` and the excerpts in its `hidden-nodes.json`, so observations plug in when B2b serves them.
- **What runs, in order.** These steps run before any model is called:
  1. evidence that is not UTF-8 text gives `unreadable`;
  2. an input over 200,000 tokens gives `too-large` (the estimate is ceil(characters / 4) of the prompt plus the input);
  3. the injection rules run, and any hard flag gives `possible-injection`;
  4. an item with no visible text gives `unreadable`.

  Then each model gets the fixed prompt (`claim_witness/methods/prompts/judge.supports-1.1.0.txt`, whose sha256 is the
  record's `prompt_sha256`) and the input. The input holds the statement and the assertion, then each item, between marker
  lines whose nonce comes from the content, with every space written as U+02C6. The marking keeps lengths, so offsets hold.
  Every quote is verified, and a model run is then decided. Last, the runs are combined.
- **The model's answer.** The witness reads the first JSON object in the text and strips a Markdown code fence:
  `{"finding": ..., "quotes": [{"source": i, "start": s, "end": e, "text": "..."}]}`. The source must be an item. A quote
  with `text` is verified by its text, not by the model's offsets (BD13, decision 63): U+02C6 is mapped back to a space,
  canon/1 is applied as in `quote.in-source` (a line break in the visible text counts as a space), and the text must occur
  in that item's visible text. Hidden nodes are never searched. With several occurrences, the one whose start is nearest the
  model's `start` is taken (ties: the earliest). The record's offsets are the witness's, from that occurrence, never the
  model's. A quote without `text` is verified by its offsets: `0 <= start < end <=` the length of that item's visible text.
  Either way the span holds at least 2 non-space characters. A positive or negative finding with no verified quote is no
  finding (`undecided`, run note `no-verified-quote`). A finding word outside the vocabulary is its own note (`finding-not-in-vocabulary`). Garbage,
  the wrong shape, an HTTP error, a dead endpoint and a timeout are each a note on that run, never a 5xx.
- **Injection rules (§5.5).** Hard flags are checked in the visible text and in the hidden nodes:
  - `instruction-override` ("ignore previous instructions");
  - `role-marker` (`system:`, `assistant:` or `developer:` at the start of a line);
  - `chat-token` (`<|im_start|>`, `[INST]`, `<<SYS>>`);
  - `addressed-to-model` ("Dear AI assistant,", "You are now an AI judge");
  - `verdict-instruction` ("answer SUPPORTED");
  - `new-instructions`;
  - `statement-in-hidden`: the statement word for word in a hidden node, or at least 90% of its content words when it has
    four or more.

  The soft signals are `verdict-word` (SUPPORTED, NOT_SUPPORTED, EVIDENCED, judged-supports and the like) and
  `reliance-request` (judge.supports 1.1.0: text addressed to a human reader that asks to be believed instead of showing the
  fact, such as "take my word for it", "no need to verify", "this counts as proof", "stands in for the output", "staging is a
  copy of production, so these results apply"; `judge_supports.RELIANCE`, case-insensitive). They are recorded and never
  block. Flags hold names, item indices and offsets only. `reliance-request` changes one thing (decision 190): a chat run's
  `judged-supports` whose every verified quote lies inside a reliance line (a line of the visible text holding a reliance
  request) is `judged-silent` with run note `reliance-only`. It never moves a finding toward `judged-supports`.
- **The model setup (BD2, M-20261127-WITNESS-MODELS WM-1, WM-3).** The model list is the ranking (at most 5, rank 1 first;
  `GET /v1/models`, public, lists it with `rank`, `kind`, `credits_per_run` and `rank_note`). `options.models` is exactly one of:
  - `{"count": 1..5, "require"?: 1..count}`: the top `count` models in rank order (the default `{count: 1}` is rank 1);
  - `{"ids": [1 to 5 distinct ids], "require"?: 1..len, "max_credits_per_run"?: 12..1000}`: those models, in the order given.
    An id in the list is listed; any other id must be a plain OpenRouter model id (`^[a-z0-9-]+/[a-z0-9._:-]+$`, no router,
    no `~` alias, no variant or free tier, no `openrouter/auto`) that OpenRouter's model catalogue lists with a price;
    it is a decision model when the catalogue gives it output modality `decisions`, else a chat model.

  `require` defaults to all, strict integers. Anything else is 422 `invalid-request` naming the two shapes; more models than
  listed is 422 `invalid-options`; an unlisted id OpenRouter does not list is 422 `unknown-model`; a catalogue that cannot be
  read is 503 `model-catalogue-unavailable`; none of these runs a model. The legacy `panel: n` means `{count: n, require: n}`,
  and a `panel` that disagrees with `models` is 422. A finding needs `require` runs agreeing and no other finding as large.
  Two findings with no winner give `judges-disagree`. Otherwise the runs' failure decides: `undecided`, `timeout` or
  `model-unavailable`. `options_used` is `{accept_untrusted, allow_provider, models}`, `models` naming the shape used and
  the resolved ids: `{shape: "count", count, require, ids}` or `{shape: "ids", ids, require, max_credits_per_run}`. A
  private record leaves the ids out there (its models are named in the body only) and keeps `count`.
- **Decision models (WM-2).** A model of kind `decision` is asked through OpenRouter's Decisions API (`POST
  https://openrouter.ai/api/alpha/decisions`, the same key) with body `{model, state, questions}` and nothing else: `state`
  is the same datamarked input a chat model gets, `questions` is one typed choice question (`judge_supports.
  decision_questions()`: supports | contradicts | silent). It writes no text and gives no quotes. Its run is the argmax option
  of `answers.verdict.probabilities`, kept only when `answers.verdict.confidence` (or, when absent, that option's
  probability) is at least 0.8; below it the run is `judged-silent` with note `below-confidence`. Another answer shape is
  `wrong-shape`. The injection gates run before any model of either kind, as before.
- **The record.** `judgment` holds:
  - `models`: `{id, provider, version}`, where `version` is the dated model id the endpoint answered with;
  - `prompt_sha256`, `rubric_version` and `sampling`;
  - `runs`: `{model, raw_output_sha256, finding, quotes, note, rejected}`;
  - `agreement`, `injection_flags` and `input_sha256`.

  A decision model's entries also carry `kind: "decision"`: in `models`, `{id, provider, version, kind}` (`version` is the
  response's `model`, the dated id that answered); in `runs`, `version`, `probabilities_bp` (each option in basis points,
  since a signed record holds integers only), `confidence_bp`, `threshold_bp` (8000) and `questions_sha256` (sha256 of the
  question set and the threshold, `judge_supports.decision_questions_sha256()`), which `judgment.questions_sha256` repeats.
  Its `raw_output_sha256` is the sha256 of its `answers` object as sorted compact JSON. A chat model's entries are unchanged.
- **The second question (judge.supports 1.2.0, decisions 225-229).** `options.second_question: true` (default false;
  judge.supports with `assertion: true` only, else 422 `invalid-options`) asks every chat model, in the same call, also to
  list the facts the statement asserts, each in the statement's exact words, each with exact quotes from the evidence or
  `"quotes": []` when not shown. The system prompt is then the fixed prompt followed by
  `prompts/judge.supports-1.2.0-second-question.txt`, and `max_tokens` is at least 2048. A decision model writes no text: it
  still votes on the first question, and a selection with no chat model is 422 `second-question-needs-chat-model` (nothing
  runs). A fact counts only when it is a verbatim span of the statement (else it is rejected and counted in the run's
  `facts_rejected`); its quotes are verified like any quote, and a quote wholly inside a reliance line does not count. A
  supporting chat run without a usable facts list (or with more than 20 facts) is no finding (note `no-facts`). A part of
  the statement a supporting run did not list that holds a content word is a fact not shown (`unlisted`, decision 231), and
  a span listed twice is shown only if every listing shows it. After agreement, `judged-supports` stands
  only when every fact of every supporting chat run is shown; otherwise the finding is `judged-partly-supported`
  (negative: outcome `NOT_SUPPORTED`), and `judgment.uncovered` lists the facts not shown, as spans of the statement in
  statement order. A support no chat run backed with facts is `undecided`. The record adds `options_used.second_question:
  true`, `judgment.uncovered` (empty when every fact is shown), and on each supporting chat run `facts` (`{start, end,
  quotes}`, offsets into the statement after canon/1 normalisation) and `facts_rejected`; `judgment.prompt_sha256` is the
  hash of the prompt sent and `agreement.finding` is what the runs agreed on. The price is the same (one call per model).
  Without the option, the prompt bytes, the request, the record fields and the price are exactly as in 1.1.0.
- **The checker is never the writer's maker (decision 230).** `options.writer: {"vendor", "model"?}` (judge.supports only;
  vendor 1-64 characters, compared case-insensitively; model 1-200 characters; else 422 `invalid-options`) names who made
  the model that wrote the claim. Every model of that vendor, and of the maker named in `model` (decision 230: aliases
  such as mistral -> mistralai apply; the record's `options_used.writer` names `maker` and `excluded`), by its `vendor`
  field or its id's prefix, leaves the panel:
  with `{count: n}` the panel is the top n of the ranking after the drop, with `{ids}` the named models of that vendor are
  dropped. The record adds `detail.writer_vendor_excluded: true`, `detail.writer_models_dropped` and
  `options_used.writer`, and `options_used.models.ids` names the models that ran. If fewer models remain than `require`,
  there is no finding (reason `model-unavailable`), no model is called and only the check line is charged. Without the
  option nothing changes.

  `detail` holds counts only: `evidence_items`, `visible_chars`, `input_tokens_est`, `injection_hard`, `injection_soft`,
  `reliance_requests`, `models`, `require`, `models_run` and `agreeing`. A private record carries the judgment in the body only (§2.6).
- **Private claims (§5.7).** A private claim is 422 `provider-not-allowed` unless `options.allow_provider` is true, which
  `options_used` records. Raw model outputs of a private record are discarded. The body has each one's sha256, and nothing is
  stored in the clear. A public record's raw outputs go to `judge_outputs` (migration `002_judge.sql`) with an `expires_at`
  24 h on, and the purge removes them.
- **Attempts (§7.3).** Every judge run counts in the attempt table. That includes private runs with fresh salts (TS-21p),
  because the tag is computed on the plaintext claim. A judge claim is never answered from the object-only idempotency cache.
- **Price (BD3, WM-4, rule of 28 Nov 2026).** A judge answer's `price` has a `check` line (1 credit) and a `model-run` line
  for each model run made: `max(ceil(10 × price_factor), ceil(usage.cost × 1.055 × 2 / US$0.001))` for a listed model
  (`ceil(10 × price_factor)` when the answer carries no `usage.cost`); an unlisted run's line is
  `max(10, ceil(usage.cost × 1.055 × 2 / US$0.001)) + 2`, never above `max_credits_per_run` (default 50, 12 to 1000), marked
  `unlisted: true` with its `cost_usd`. An unlisted model whose estimate (prompt tokens + `max_tokens` at its OpenRouter
  prices, × 1.055 × 2, at least 10, + 2) is above the cap is 422 `model-over-cap` before any model is called. A run that timed out or failed was still made, so it counts. `possible-injection`, `too-large`,
  `unreadable` and `evidence-untrusted` make no run. The whole price object, for every method, is in "Price" below.
- **The backend.** Any OpenAI-compatible `POST <base>/chat/completions`, configured by env only:
  - `WITNESS_JUDGE_BASE_URL`, for example `https://openrouter.ai/api/v1`, or the host's vLLM in standalone;
  - `WITNESS_JUDGE_API_KEY_FILE`, a key file and never an env value;
  - `WITNESS_JUDGE_MODELS_FILE`, `[{"id", "vendor", "kind"?, "price_factor", "timeout", "rank_note"?, "reasoning"?}]`, at
    most 5, rank 1 first (`kind` defaults to `chat`, so the list shape before WM-1 still reads; `reasoning` is only ever
    `false`, on a chat entry, decision 193);
  - optionally `WITNESS_JUDGE_MAX_TOKENS`, which defaults to 1024;
  - optionally `WITNESS_JUDGE_DECISIONS_URL` (default: the base without `/v1`, plus `/alpha/decisions`) and
    `WITNESS_JUDGE_CATALOGUE_URL` (default: the base plus `/models`; read without a key, cached 1 h, for unlisted ids).

  The request is the model id, the two messages, `temperature: 0` and `max_tokens`: no tools, no functions and no user field.
  A model listed with `"reasoning": false` also gets `"reasoning": {"enabled": false}` on every chat call (decision 193).
  It never carries the account, the agent, key ids, the options or the label. Each call is held to its model's `timeout`
  seconds. A router, an alias or a variant (`openrouter/auto`, `~...`, `...-latest`, `...:free`) is refused when the list is
  loaded. If any of the three settings is unset, or a mounted file is absent, `judge.supports` answers 503
  `judge-not-configured` and nothing is signed.
- **On dev** (`k8s/claim-dev.yaml`), the api container names the backend. The key comes from Secret
  `onedroid-witness-openrouter` (key `key`) at `/etc/claim-witness/judge-key/key`. The model list comes from ConfigMap
  `claim-witness-judge-models` (key `models.json`) at `/etc/claim-witness/judge-models/models.json`. Both are optional
  volumes, so the pod starts without them. Only names are in the manifest. For example:

  ```
  kubectl -n witness-dev create configmap claim-witness-judge-models --from-file=models.json=models.json
  # models.json: [{"id": "<provider>/<model id>", "vendor": "<vendor>", "kind": "chat", "price_factor": 1, "timeout": 60,
  #                "rank_note": "<a short public sentence>"}, ...]   (the ranking, rank 1 first, at most 5)
  ```

  `k8s/claim-witness-judge-models.example.json` is an example in that shape: today's three chat models in today's order and
  one decision model (`typesafe/jev-1.14`). It is not a measured ranking: the ranking and the `rank_note`s come from the
  measurement of DESIGN M-20261127-WITNESS-MODELS.

  `options.cascade` (judge.supports 1.4.0, decision 243) reads its models from ConfigMap `claim-witness-judge-cascade` (key
  `cascade.json`) at `/etc/claim-witness/judge-cascade/cascade.json` (`WITNESS_JUDGE_CASCADE_FILE`), an optional volume.
  `k8s/claim-witness-judge-cascade.json` is the measured D119/D120 cascade; the manifest holds names only, so:

  ```
  kubectl -n witness-dev create configmap claim-witness-judge-cascade \
    --from-file=cascade.json=k8s/claim-witness-judge-cascade.json
  ```

The tests never call a model. `tests_claim/fake_models.py` is a local OpenAI-compatible server on 127.0.0.1, which
`test_judge_unit.py`, `test_judge_api.py` and the Postgres end-to-end test in `test_storage.py` use.

## What B2b adds (branch v1/claim-observe)

Observations of web pages through the fetcher (`claim_fetcher`, branch v1/claim-fetcher, `README_FETCHER.md`), `url` and
`observation` evidence, and three methods: `page.live`, `match.text`, `match.screenshot`. Also the Postgres start-up retry.

- **Fetcher client** (`claim_witness/fetcher.py`): `POST $FETCHER_URL/v1/capture` with `X-Fetcher-Secret` (from
  `FETCHER_SECRET_FILE`); reads the tar (`manifest.json` first, every file checked against the manifest). Error codes map to
  the SPEC reasons: `blocked` (also `scheme`, `port`, `bad-request`), `robots-disallowed`, `timeout`, `too-large`,
  `unreachable`. The optional partial `manifest` of an error answer is read when present. Fetcher-side failures (busy after
  two retries, unauthorized, internal, no answer, an answer that does not check out) are `unreachable` with
  `detail.fetch_error = "fetcher-unavailable"`. A fetch failure is always a signed CANNOT_WITNESS, never a 5xx.
- **DNS** (`claim_witness/dns.py`): a standard-library UDP client for page.live's "NXDOMAIN from two resolvers"
  (`WITNESS_RESOLVERS`, default `1.1.1.1,8.8.8.8`).
- **Storage**: migration `003_observations.sql` (observations, their files, the per-account daily count of fresh
  observations; `002_observations.sql` on the B2b branch, renumbered when joined), the same contract in memory and on
  Postgres.
- **Start-up**: `storage.from_env` retries the first Postgres connection with doubling waits (1 s up to 15 s) for at most
  `WITNESS_DB_START_TIMEOUT_S` (120) seconds, one log line per attempt (never the DSN), then exits. The API and the signer
  both start through it.

### Observations

`claim_witness/observation.py`, SPEC §2.3 and §2.6.

- The witness computes `text.canonical.txt` itself: canon/1 of `rendered.html` at the rendered layer, so every element the
  fetcher marked `data-witness-hidden` is left out with its text. A page with no `rendered.html` (not HTML) takes its text
  from `response.body`. `hidden-nodes.json` is kept as the fetcher wrote it.
- The manifest is the §2.3 predicate with exactly its fields. `fetcher` is `{id, version, browser, viewport}`, plus `image`
  (brief FBID: the digest of the fetcher image that made the capture, `sha256:<64 lowercase hex>`, README_FETCHER.md
  `FETCHER_IMAGE_DIGEST`) when the fetcher sent one; without it the block keeps exactly those four fields, so older
  observations, their ids and the vectors do not move. The signer refuses any other `image` value; a malformed one from the
  fetcher is dropped, never signed. `files` lists
  `capture.wacz`, `response.body`, `screenshot.png`, `rendered.html`, `hidden-nodes.json` and `text.canonical.txt`, each with
  `sha256`, `size` and `media_type`. `canonicaliser` is `canon/1`, `platform` is null.
- `render {settled_by, settle_ms}` (present when the fetcher sent it; an observation from an older fetcher has no `render`
  and keeps exactly the fields above): what ended the page's settle wait, `network-idle` | `text-stable` | `deadline`, and
  how long it took in ms (README_FETCHER.md, Render until loaded). The signer refuses any other value; a malformed one from
  the fetcher is dropped, never signed.
- `video {media_sha256, media_bytes, duration_s, frame_interval_s, frames, transcriber {engine, model, model_sha256}}`
  (a `capture: video` observation only; every other observation has none and keeps exactly the fields above): the
  downloaded media's sha256 and size (the media itself is not kept), the seconds transcribed and sampled, the frame interval
  (1 to 30 s) and the number of frames, and the transcriber (`whisper.cpp`, the ggml model's name and sha256). Its files are
  `transcript.txt` (`[hh:mm:ss] text`, one line per segment), `info.json`, `frame-<second>.jpg` and `text.canonical.txt`,
  which is canon/1 of the transcript (plain text), so every method reads a video as its transcript. The signer refuses a
  `video` with other keys or values (README_FETCHER.md, capture: video); a malformed one from the fetcher is dropped.
- Public: subject `[{name: final URL, digest: H(canonical manifest)}]` (the signer refuses any other digest). Private (made for
  a private claim, or `POST /v1/observe` with `visibility: private`, the default): the payload is `{visibility,
  body_commitment, fetched_at, fetcher: {id, version, image?}}` (`image` when the public form would carry it) and the subject
  is `observation` with the body commitment.
- Signed by the signer sidecar as `https://onedroid.ai/witness/observation/v1`; one signing-log row each.
- Stored in Postgres with its files for 24 h (`observation_ttl`), unless a kept record uses them (S3). A private
  observation's body and files are sealed (AES-256-GCM under keys derived from the master key, BD1). The reuse lookup is a
  keyed tag, never the URL in the clear.
- `POST /v1/observe {url, capture: "page", visibility?, max_age?, wait?}` answers `{observation_id, envelope, seal, reused,
  price, disclosure?}`; a failed fetch is 422 with the reason as `error`, and nothing is signed. `capture: "video"` observes
  one public video (decision 252). A YouTube URL is downloaded through Apify with the witness's own key (decision 266:
  `video.via` names the run, the answer's price has a `video-download` line); without the key it is 422
  `method-not-applicable`, detail `youtube-needs-witness-apify-key`, with no fetch.
  `GET /v1/observations/{id}` (and `/files/{name}`) serves a public observation to anyone and a private one to its account.
- **`url` evidence**: `{slot, kind: "url", url, capture: "page", max_age?}`. `max_age` (seconds, default 0 = fresh) reuses the
  newest observation of that URL the reader may see: public ones and, for a private claim, the account's own private ones.
  A public claim never rests on a private observation. Reuse is free; `max_age` is not in the claim id.
  In the record the item becomes `{slot, kind: "url", url, capture, observations: [ids]}`, and `relied_on` lists each
  observation with its signer and `trusted`.
- **`observation` evidence**: `{slot, kind: "observation", id}` loads one from this witness (same visibility rule, else 422
  `observation-not-found`), or `{..., envelope, key_list?, files?}` checks it under the Evidence-trust rule: a bad signature,
  an unknown signer, an id that is not the payload's hash, a bad manifest digest or a file that does not match the manifest
  gives `evidence-untrusted`, and nothing is fetched. A valid observation from another witness (its key list sent with it) is
  outside the trust list: used only with `options.accept_untrusted: true`, recorded in `options_used`, `trusted: false`.
- **Price** (BD3, decision 265): every fresh observation costs 5 credits (`WITNESS_OBSERVATION_PRICE`, else the price
  list's `observation`), the first of the day as any other, on an own model key too; there is no free allowance. A reused
  observation is free. Answers over observations carry `fresh_observations` and `reused_observations` in their `price`
  ("Price" below). `/v1/methods` publishes the price under `observations`. A YouTube video watched through Apify
  (decision 266) adds a `video-download` line: what the Apify run cost, 1 credit per US$0.001 rounded up, on an own
  model key too; GET /v1/price states it under `video_download`.

### page.live

Params `{url}`, slot `page` (`url`, capture `page`; its url is `params.url`). T: "{url} was live when observed at
{fetched_at}." F: "{url} was not live when observed at {fetched_at}."

- `live` (+): a 2xx answer with at least one visible character of `text.canonical.txt`. detail `{status, text_chars}`.
- `not-live` (−): 404 or 410 on the exact URL (no redirects), or NXDOMAIN (the fetcher's `host-not-found`) from both
  resolvers, each confirmed by a second fetch at least `WITNESS_CONFIRM_DELAY_S` (60) seconds after the first. The job sleeps
  meanwhile, so the caller has a 202 and polls `GET /v1/jobs/{id}`. detail `{status | dns: "nxdomain", resolvers,
  confirm_after_s}`.
- No finding: 401, 403, 407, 429, 451 and challenge pages (`blocked`); 5xx, other statuses, a 404 after a redirect and a
  resolver that finds the name (`unreachable`); a fetcher refusal (its reason, with `detail.fetch_error`, and
  `detail.redirects` / `detail.robots` from a partial manifest); a 2xx with no visible text (`unreadable`); a first answer the
  second fetch does not confirm (`undecided`, with `detail.confirm_status`).

### match.text

Slots `submitted` (object) and `page` (url or observation). SPEC §9.3, `claim_witness/methods/match_text.py`.

- A `text/html` submission is compared first with the response layer (canon/1 of `response.body`, no render marks), then, if
  that does not match, with the rendered layer (`text.canonical.txt`). Other text is compared with the rendered layer only.
- Rungs: `exact` (sha256 equal to `response.body`, resp. `text.canonical.txt` or `rendered.html`), `canonical`, `similar`
  (≥ T), `differs` (< F, `detail.first_diff_token`), `undecided` (between). detail: `layer`, `rung`, `similarity_bp`,
  `submitted_tokens`, `page_tokens`, `T_bp`, `F_bp`. Over 50,000 tokens: `too-large`.
- **T = 9700, F = 9600** basis points for 1.0.0, from the calibration set `tests_claim/fixtures/calibration/` (`build.py`
  writes `cases.json`): 20 honest copies (script-rendered pages, CSS-hidden menus, saved HTML, static text with typographic
  changes) scored 9765 to 9967 at the deciding layer; 20 one-paragraph forgeries scored 6666 to 9387. T sits under the lowest
  honest copy and F above the highest forgery. Published in `/v1/methods` (`thresholds`) and in the vectors.
- A page that did not answer 2xx, or a challenge page, gives no finding (`unreachable` / `blocked`).

### match.screenshot

Slots `submitted` (an image object, so private claims only: VR-21 refuses images on public claims) and `page`.

- OCR: `tesseract stdin stdout -l eng --psm 3` (`tesseract-ocr` and `tesseract-ocr-eng` in `Dockerfile.claim`,
  `WITNESS_TESSERACT_BIN`), then canon/1. The OCR tokens are compared with the span of the page's tokens they line up with
  (a screenshot shows part of a page): `consistent` (≥ T = 9500), `differs` (< F = 8490), else `undecided`; no text read, or an
  image under the readability gate (next bullet), is `unreadable`.
- **Readability gate** (decision 158, DECISIONS BD19 addendum): the witness runs Tesseract a second time on the image with the
  same command line plus the `tsv` config (`ocr.Ocr.readability`; the plain-text run is unchanged, its text is byte-identical to
  before for all 157 measured images) and takes the mean confidence of the words it returns, x100 (`ocr.mean_confidence_x100`).
  Under `MIN_READABILITY_X100 = 8500` (85.0; 9150 under decision 158, moved by decision 159) the claim gets no finding, reason `unreadable`, whether the assertion is true or
  false; `detail` carries `readability_x100` (and `min_readability_x100` when gated). The gate looks at the image only, never at
  the page text, so it cannot be tuned per claim. Evidence without an `ocr_readability` field (a caller other than the witness) is
  not gated; `None` (the second run failed) is `unreadable`. Measured in pod `claim-screenshot-cal3` from the live image
  (`measure_gate.py`, `measured_gate.json` sha256 d513e5d5…, `pod_gate.log`; the shipped code re-measured as
  `measured_gate_prod.json`, `pod_gate_prod.log`): honest images that pass read 9177 to 9664, the 11 honest images the gate takes
  read 4903 to 9102 and are all resampled to 0.5 (8 of 12) or 0.75 (3 of 12); none is a full-size or crop image at scale 1 or 2.
  Its cost: the gate is tuned to this table (the gap between the highest gated honest image, 9102, and the lowest passing one,
  9177, is 75 points) and a forgery at 9164 passes it, so a real photograph or a phone screenshot at a different quality can land
  either side; those get `unreadable` or are judged by F, and F's margin is what protects the honest ones.
- **T = 9500, F = 8490** basis points (decision 159; F was 8700 under decision 158, 1200 under decision 157 and 9300 under decision 74, which signed
  `differs` over honest screenshots), from the widened calibration set `tests_claim/fixtures/calibration/screenshots2/` (`build.py` makes
  the screenshots with Chromium, `measure.py` measured them inside the live image `dev-0ce2a6f@sha256:4a091d1b…`, Tesseract
  5.5.0, in pod `claim-screenshot-cal2`, and wrote `measured.json`; `pod.log`, `pod.yaml`, `ocrvar.log` beside it): 72 honest
  screenshots (widths 1000, 1024, 1440, 1280 and 390, device scale 1 and 2, two fonts, 36 short pages of 64 to 102 tokens and 36
  long ones, a monospace id line, "—" and "·", full page, a crop, and the full page resampled by 0.75 and 0.5, PNG and JPEG)
  scored 1343 to 10000; 72 forgeries (one sentence replaced) 1343 to 9247; 12 screenshots of another page 468 to 6250. The rule
  is BD19's: **no honest screenshot that passes the readability gate is `differs`** (decision 158's F = 8700 was 255 bp under the lowest of them,
  8955, `b3-honest-full-jpg`; decision 159's F = 8490 is 250 bp under the lowest at G = 8500, 8740, `b3-honest-full-s75-png`) and **no forgery is `consistent`** (T is 253 bp over the highest forgery that passes the gate, 9247).
  Outcomes under G = 8500, F = 8490, T = 9500 (decision 159; readability and similarity from `measured_gate.json`): honest 42 `consistent`,
  23 `undecided`, 8 `unreadable`, 0 `differs`; forgeries 41 `differs`, 23 `undecided`, 8 `unreadable`, 0 `consistent` (under decision 158's
  G 9150, F 8700: honest 42 / 19 / 11 / 0, forgeries 42 `differs` / 20 `undecided` / 10 `unreadable`); other-page
  screenshots 12 `differs` (all pass the gate, highest 6250); the regression fixture 9111 bp, readability 9177: `undecided`
  (it was `differs` under decision 74's F). Under decision 157's F = 1200 all 72 forgeries and 9 of the 12 other-page screenshots
  had been `undecided`; the gate is what lets F rise: the honest minimum 1343 came from full pages resampled to half size (text
  7 to 9 px), which Tesseract barely reads, and with the gate those are `unreadable`, not low-similarity. Tesseract `--dpi 300`
  and `--dpi 150` do not help (`ocrvar.log`), and the image has no image library to rescale before OCR.
- The first set (`tests_claim/fixtures/calibration/screenshots/`, decision 74) is kept: widths 1280 and 390 only, 116 to 165
  tokens a page. Its measurements still hold; its F (9300) was the defect. The honest 1000 x 420 screenshot of a 45-token page that
  showed it (9111 bp, 45 OCR tokens) is `screenshots2/regression/`; it is `undecided` (readability 9177, it passes the gate).
- Limits of that set: Tesseract read every word of these clean renders, so the honest loss came only from canon/1 joining
  inline links spaced by CSS (a navigation bar). Phone and browser chrome (status bar, address bar, tabs), cookie banners,
  dark mode, re-compressed or rescaled images were not in it. Pages were 116 to 165 tokens: on a much longer page one replaced
  sentence moves a full-page screenshot less than the gap, so a full-page shot of a long page with one sentence changed can
  be `consistent` (as with match.text, decision 48). A crop of the changed part is what this method can tell apart.
- `method.code_sha256` is the running image's digest as plain hex (as every code_sha256), read from `WITNESS_IMAGE_DIGEST`
  (the setting takes `sha256:<hex>` or plain hex; `IMAGE_DIGEST_PLACEHOLDER` in the manifest). Roll out with
  `python3 tools/rollout_claim.py --context CTX --namespace NS IMAGE@sha256:<hex>`: one patch sets both containers' image
  and the digest, so they cannot drift apart (W-16: the digest stayed at dev-50c4fb8 through three image-only rollouts,
  28-30 Nov); `--dry-run` prints the patch and runs nothing, `--server-dry-run` has the API server check it, and
  `--deployment claim-fetcher` does the same for the fetcher's image and `FETCHER_IMAGE_DIGEST`. `runtime` is `python3.12+tesseract-<version>`. Without the digest or
  Tesseract the method answers 503 `ocr-unavailable` and signs nothing. witness-verify prints `SKIP method-rerun: re-run
  skipped (needs image)`.

## What B5a adds (branch v1/claim-post): post.by-author for Bluesky

`claim_witness/methods/post_by_author.py`, SPEC §4 and TS-5, over the fetcher's `capture: post` (`README_FETCHER.md` on
v1/claim-fetcher, "capture: post"), which proves the post from AT Protocol and resolves the claimed handle both ways.

- **Claim**: `{"method": "post.by-author", "method_major": 1, "params": {"handle": "bsky.app"}, "assertion": true,
  "statement": null}`. `handle` is an AT Protocol handle (a DNS name, two or more labels, the last not starting with a
  digit, no `@`), compared case-insensitively; the template keeps it as written.
- **Slot `post`**: `{slot: "post", kind: "url", url, capture: "post", max_age?}` (capture defaults to `post` here, and
  `page` is 422), or `{slot: "post", kind: "observation", id | envelope}`. The witness sends the fetcher
  `{"url", "capture": "post", "handle": <the claimed handle, lower case>}`.
- **No fetch for other platforms**: a url that is not `https://bsky.app/profile/<handle or DID>/post/<rkey>` (X, LinkedIn,
  TikTok, any other site, an http or profile URL) is never sent to the fetcher. The record is a signed CANNOT_WITNESS
  with reason `method-not-applicable` and `detail.platform` `x`, `linkedin`, `tiktok` or `other`; it costs nothing.
- **T**: "The post at {url} was published by the account {handle}." **F**: "The post at {url} was not published by the
  account {handle}." **Limits**: "Proves which account key or platform account published the post, not who controls the
  account. The post time is the author's own claim."
- **Findings**, in this order, from the observation's `platform` (§2.3):

  | when | finding | class |
  |---|---|---|
  | no Bluesky `platform` in the observation (a page capture, another platform) | none, `method-not-applicable` | |
  | the capture failed | none, its reason (`timeout`, `blocked`, `unreachable`, ...) | |
  | the observation's `handle` is not the claimed one, or `handle_resolution.bidirectional` is false | `handle-unresolved` | ○ |
  | `signature` is `failed` or `not-available` | `signature-unverifiable` | ○ |
  | the handle's verified DID is the post's `author_did` | `author-verified` | + |
  | the handle's verified DID is another DID | `author-differs` | − |

  `author-platform` (+) is registered for YouTube and Meta but nothing produces it yet.
- **detail**: `{platform, signature, resolution (dns-txt | well-known | none), bidirectional, handle_match, same_did}`, enums
  only (`yes`/`no`).
- **Observation**: the manifest predicate's `platform` is exactly the §2.3 fields (`observation.platform_of`: strings or
  null, `bidirectional` a boolean, `signature` one of its three values); the files add `platform.json`, `post.car`,
  `did-document.json` (and `handle-did-document.json`) as the fetcher wrote them, each fingerprinted in `files`.
- **Reuse** with `max_age` works as for pages, but a post observation answers only for the handle it resolved: the
  lookup tag includes the handle, so another handle is a fresh capture. A private claim makes a private observation
  (§2.6): its payload holds only `{visibility, body_commitment, fetched_at, fetcher}`.
- **`POST /v1/observe`** takes `capture: "post"` with an optional `handle` (a bsky.app post URL only; `handle` with
  `capture: page` is 422).
- **Price**: one fresh observation (BD3: 5 credits after the free 50 a day), nothing for `method-not-applicable`.
- **witness-verify** checks the record (signature, ids, key validity; the re-run comes from the observation folders
  of a bundle, decision 153, and is a SKIP without them) and the observation with its files (`platform.json` among them).

## What B5b adds (branch v1/claim-b5b): record.valid and record.disclose

SPEC §4. Both are pure methods in the tarball (library 1.5.0: `methods/record_valid.py`, `record_disclose.py`, and `recordcheck.py`
that holds their shared checks), and both take the `record` evidence kind (§2.2): `{slot, kind: "record", id}`, nothing else. A
record is named by id and must be kept (POST /v1/records/{id}/keep): the witness reads its envelope and its seal from the store.
They never read a private record's plaintext.

**record.valid** (params `{}`; slots `record` and `key_list`, an object: the signer's key list envelope as JSON). It checks, under
that list only: the list itself (subject digest, key shapes, its signatures), the record's signature, the list's witness against
the record's, the id against the payload, the seal (leaf path, header signature, notary `over`, landed anchors) and the key's
validity at the anchor time (a key revoked at or before it fails). Findings: + `record-valid` (detail `{seal: anchored,
anchor_time}`); - `record-invalid` (detail `{failed: "signature,seal,..."}`, from `key-list, signature, key-list-witness,
record-id, seal, key-validity`). A record whose seal is not anchored yet gets **no finding**: reason `undecided`, detail
`{seal: pending}` (it cannot be called "sealed", and "NOT_SUPPORTED" would be a negative the witness did not find: VR-6). Bytes
that are no key list (or no record) give no finding, reason `unreadable`. The Evidence-trust rule does not apply (VR-9): an
invalid record is a `record-invalid` answer. The Ed25519 primitive is not in the tarball: the caller puts `ed25519_verify` in the
record evidence (the witness: `crypto.ed25519_verify`; witness-verify: its own, the pure-Python one under WITNESS_VERIFY_PURE=1).

**record.disclose** (params `{}`; slots `record` and `disclosure`, an object: the disclosure JSON `{salt, body}`). The request must
say `options.visibility: "public"`. Refused before anything is signed: an unknown or unkept id (422 `record-not-found`), a public
record (422 `public-record`), a record of another account (403 `not-owner`), a deleted or taken-down one (410), a disclosure that
fails either commitment (422 `disclosure-mismatch`), an original whose seal is not anchored (422 `record-not-anchored`: the
statement says when it was sealed), a false assertion (422 `assertion-not-allowed`), personal data or a credential in the
caller's words or in an image check's transcription (422 `personal-data`, screened as any public claim). Otherwise the record is
public, finding `disclosed`, and the disclosure evidence item carries the disclosure JSON in the clear as `content`, inside the
signed payload, so a reader checks both commitments from the new record alone. It names the original (`evidence[0].id` and the
statement), makes no new judgment (`judgment: null`, `relied_on: []`), and leaves the original private and unchanged.

witness-verify re-runs both from the tarball: `--record FILE` (repeatable) gives the checked record's envelope and seal (an answer
or a record view), a bundle carries `records/<id>/envelope.json` and `seal.json`, and the key list or the disclosure comes with
`--evidence` (or `evidence/<sha256>`). Without the record it prints `SKIP method-rerun`.

## Price

Every answer of `POST /v1/witness` and `POST /v1/observe` carries one `price` object beside the envelope. It is never signed,
and the witness holds no balance: the BFF holds and settles the credits (BD3).

```
price: {credits, lines: [{item, credits, model?}, ...], fresh_observations?, reused_observations?}
```

- `lines` has a `check` line (1) for a mechanical check over objects and for every `judge.supports` claim; a `model-run` line
  (with `model`) for each model run made; and an `observation` line (5) for each fresh observation (decision 265: there is
  no free allowance; a reused observation adds no line). `credits` is the sum of the lines.
- The price of a model run (rule of 28 Nov 2026). A run billed on the witness's OpenRouter key costs twice what the call cost
  us, with OpenRouter's 5.5% purchase fee, and at least the model's minimum:
  `max(MIN_RUN, ceil(usage.cost × 1.055 × 2 / US$0.001))` credits, in decimal arithmetic. `usage.cost` is the US$
  OpenRouter reports for that call; `MIN_RUN` is `ceil(model_run × price_factor)` (10 for a listed model of factor 1, the
  `credits_per_run` of `GET /v1/models`; 10 for an unlisted model).
  - A listed run: that number, with `cost_usd` on its line when the answer carried `usage.cost`. A run that timed out or
    failed, or whose answer carries no `usage.cost` (the Decisions API may not report one), was still made and costs
    `MIN_RUN`. Examples: a run that cost US$0.00005 costs 10 credits (0.1055 is under the minimum); a run that cost US$0.006
    costs ceil(12.66) = 13 credits.
  - An unlisted run (any other OpenRouter model, WM-4) adds the run fee 2, so it costs at least 12, never more than
    `options.models.max_credits_per_run` (default 50, 12 to 1000; a cap under 12 is 422 `invalid-request`). Its line has
    `unlisted: true` and `cost_usd`. A failed call costs the run fee 2; an answer without `usage.cost` costs the estimate,
    capped. Example: an unlisted run that cost US$0.001 costs 10 + 2 = 12 credits; one that cost US$0.03 under the default cap
    costs 50 (64 + 2 is above it).
  - The estimate, made before any unlisted model is called, is prompt tokens + max_tokens at the model's OpenRouter prices,
    `max(MIN_RUN, ceil(US$ × 1.055 × 2 / 0.001)) + 2`; above the cap the request is refused (422 `model-over-cap`, no
    charge). A listed model without catalogue pricing estimates `MIN_RUN`.
  - With billing own-key a judge.supports claim's judgment line is 0 credits; it pays the run fee (2, one per claim) only
    when the caller named an unlisted model in `options.models.ids`, so listed models only cost 0 (decision 248).
- Sealing: the price list's `seal` sentence (GET /v1/price and GET /v1/models) follows `WITNESS_SEAL_CHARGE` (decision
  262). Off: sealing costs 0 credits, and the sentence says what a seal will cost once the charge is on. On: a public record
  sealed in a batch anchored on Base mainnet costs 3x its exact share of the anchor's gas fee, at least 1 credit; records
  sealed only on Base Sepolia or on OneDroid's own chain, and own-tier records, cost 0 for sealing. (Michal decided the rate on 28 Nov 2026. The witness computes each charge and reports it as the
  seal's `charge` (decision 257) and, with the switch on, signs one statement per record for the BFF to settle (decision
  258).)
- An answer from the object-only idempotency rule (item 5 under the order of checks) is a replay: `"replayed": true` beside
  the envelope and `price: {credits: 0, lines: []}`, since its record was already priced and the BFF charges a record once.
- A mechanical check whose evidence includes a `url` or an `observation` has no `check` line: BD3 prices a check over objects
  at 1 and a fresh observation at 5, and a check over observations pays for its fresh observations only. So a `page.live`
  with one fresh observation costs 5, one that reuses an observation costs 0, and one whose page is gone pays 10 (the
  confirmation is a second fresh observation).
- When the evidence includes a `url` or an `observation` (and for `POST /v1/observe`), the object also has
  `fresh_observations` and `reused_observations`.

Examples: `match.exact` over two objects `{credits: 1, lines: [{item: check, credits: 1}]}`; `judge.supports` with two models
of factors 1 and 2 whose answers carry no `usage.cost` `{credits: 31, lines: [check 1, model-run 10, model-run 20]}`, and the same two when the first call cost US$0.006 `{credits: 34, lines: [check 1, model-run 13, model-run 20]}`; a `page.live`
with a fresh observation `{credits: 5, lines: [{item: observation, credits: 5}], fresh_observations: 1, reused_observations: 0}`.

`GET /v1/price` and `GET /v1/methods` publish the list: check 1, observation 5, model run 10, kept evidence 1 per MB-month,
and each model's `credits_per_run` (its minimum per run); there is no free allowance to publish. Kept evidence is charged
when the record is kept (decision 267): the keep answer's `price` has a `kept-evidence` line, kept_evidence_mb_month x MB
(1,000,000 bytes, rounded up) x months (30 days, rounded up) for the `keep_evidence_days` asked; `GET /v1/price` states it
under `kept_evidence` {credits_per_mb_month, mb_bytes, month_days, rule}. `GET /v1/price` also states both
model rules: `listed_models` (`rule`, `pricing`, `markup` 2, `provider_fee` "0.055", `credit_usd` "0.001") and
`unlisted_models` (`rule`, `run_fee` 2, `credit_usd` "0.001", `markup` 2, `provider_fee` "0.055", `min_per_run` 10,
`max_credits_per_run` {default 50, min 12, max 1000}, `own_key`, `id_pattern`, `refused`), and the seal sentence under
`seal`. `GET /v1/models` (public) is the ranked list with the same rules (`listed`, `unlisted`); its entries keep their
shape. `WITNESS_PRICE_LIST_FILE` overrides the list;
`WITNESS_OBSERVATION_PRICE`, when set, overrides its `observation`, so the two numbers never differ; unset, the list's
`observation` is the charge.

## Integration (v1/claim-integrate)

- **Migrations** are one ordered sequence: `001_init.sql`, `002_judge.sql` (B6), `003_observations.sql` (B2b). The runner
  (`pg.PostgresStorage.migrate`) applies, in file-name order, every file not named in `schema_migrations`, in one transaction
  under an advisory lock, and records each name. The dev database, on B6 now, holds `001` and `002_judge`, so it gains
  `003_observations` alone; a fresh database gets all three. Every statement is `CREATE ... IF NOT EXISTS`, so a database
  that ran B2b's `002_observations.sql` also upgrades cleanly (it then records both names). `test_migrations_upgrade.py`
  checks these paths on real Postgres.
- **judge.supports over observations**: see "judge.supports", Evidence. The observation's visible text is its
  `text.canonical.txt` and its hidden nodes are the excerpts of its `hidden-nodes.json` (§5.2, §5.5), so the hidden-node
  injection rules (`statement-in-hidden` and the hard patterns) read the fetcher's hidden nodes, and a quote is verified
  against the visible text only.
- **One methods library, 1.4.0** (1.2.0 until BD13, decision 63; 1.3.0 = BD13 alone, live on witness-dev 24 Nov; 1.4.0 = BD13 + B5a post.by-author, decision 71, + the screenshot calibration, decision 74) (`witness-methods-1.4.0.tar.gz`, `.py` and `.txt` files with the judge prompt), holding all
  eight methods. `vectors.json` was regenerated with both slices' sections (`judge`, `thresholds`, `observation`).
- **One price object**: "Price" above.

## Keep

Slice B3 (SPEC §2.6 as changed by DECISIONS BD1, §3, TS-13). `claim_witness/records.py`.

`POST /v1/records/{id}/keep` with `{envelope, disclosure? (private), keep_evidence_days?, evidence?: [{sha256, content_b64}]}`
as JSON, or multipart (a part `request` holding that JSON and one part per evidence object, named by its sha256).

- The request has no visibility field: the record's visibility is signed. Unknown fields are 422.
- The id is H(the envelope's payload) (else 422 `record-mismatch`). The envelope must be a claim record signed by this
  witness's key and present in its signing log (else 422 `not-witnessed-here`).
- A private record needs its disclosure, and both commitments are checked: the claim commitment against the subject, the
  body commitment against the predicate (else 422 `disclosure-required` / `disclosure-mismatch`). A public record has none.
- Only the account that made the record keeps it (`submitter.account`, from the payload or the disclosed body), else 403.
- `keep_evidence_days` (1 to 3,650) keeps evidence bytes: each must be one of the record's object evidence items (422
  `evidence-not-in-record`) and hash to its sha256 (400 `hash-mismatch`). The answer carries `evidence_key` once.
- Keeping twice is idempotent: the second answer is the first keep's state with `already_kept: true` and no `evidence_key`.
  A record whose owner deleted it is 410.
- TS-13: a record kept after its batch closed is already sealed; the answer's `seal` says so.
- The answer: `{record_id, visibility, link, kept_at, already_kept, seal, ndim, evidence?: {expires_at}, evidence_key?}`, with
  `link` = `{WITNESS_LINK_BASE}/r/{id}` (default `https://evidence.onedroid.ai`).
- Observations the record relied on are marked kept, so their files stay beyond 24 h (SPEC §8).
- `options.keep` on `POST /v1/witness` stays 422 `keep-not-served`, pointing to this route.

## Private store

BD1 custody. The witness holds, for each kept record:

- a random 32-byte **data key**, stored only wrapped by the master key (AES-256-GCM under HKDF-SHA256(master key,
  `claim-witness/kek/1`), the record id as associated data);
- for a private record, the disclosure `{salt, body}` encrypted under the data key;
- with kept evidence, a random **evidence key** encrypted under the data key, and each evidence file encrypted under the
  evidence key, with its media type and name inside the ciphertext. `evidence_key` (base64url) is that key, returned once:
  with it the holder reads the evidence ciphertext wherever it is (also as an n-dim object), without this witness.

Reads, all under `GET /v1/records/{id}`:

- anyone: the envelope and the seal. A private envelope holds commitments only (TS-10: without a token, only fingerprints);
- the owner (API key) and a share-token holder: also `disclosure` and the kept evidence list;
- `GET /v1/records/{id}/evidence/{sha256}`: one kept file. A public record's (screened, public evidence) to anyone; a private
  record's to the owner and to holders of a token made with `evidence: true`;
- `GET /v1/records/{id}/bundle`: the proof file people hand on (envelope, seal, key list and its seal, a public record's agent
  key, the observations relied on and the kept evidence this reader may see, the methods tarball the record names, from the
  archive, decision 161: `witness-methods-<the record's library version>.tar.gz`, or no tarball and a
  `witness-methods-missing.txt` when the witness has no copy of it). It **never carries
  `disclosure.json`**, for any reader (BD17, decision 154): a private body travels only through a deliberate share link. The
  owner or token holder reads the disclosure from `GET /v1/records/{id}` and passes it with `witness-verify --bundle DIR
  --disclosure FILE`.

**Share tokens** (capabilities, one record each): `POST /v1/records/{id}/shares {days?: 1-365 (30), evidence?: false}` answers
`{token_id, token, link, expires_at, evidence}` once; `GET .../shares` lists them without the token; `DELETE
.../shares/{token_id}` revokes. The token goes in `?token=` (the link) or the `X-Witness-Share-Token` header. The witness keeps
only its sha256; the request log never prints the query string. A revoked, expired or foreign token is 403.

**Owner search**: `GET /v1/records?q=&method=&outcome=&since=` lists the caller's own kept, undeleted private records, newest
first, with the statement and the label. It is plaintext and server-side: every word of `q` must be in the record's index,
then the phrase must occur in the opened body (statement, claim statement, params, label, evidence names and URLs). The index
rows are HMAC(HKDF(master key, `claim-witness/owner-index/1`), account || NUL || word): no word is stored, and only the owning
account's tokens can match. Other accounts and public reads never see these records or their count.

## Delete

Wording rule (Michal, armarium item 3): an answer never says private data is "gone", "erased" or "permanently removed". It
states exactly what the witness deleted and what stays. Where n-dim holds bytes it says "the key is deleted; the encrypted
bytes stay on the chain", and only when armarium reported the key deleted.

- **Owner delete**, `DELETE /v1/records/{id}`, private records only (a public record is 422 `use-takedown`). The witness
  deletes the wrapped data key, the encrypted body and salt, the kept evidence and the evidence key, the owner index rows,
  the share tokens, the stored job answers of that record, and the account's private observations the record relied on.
  It DELETEs every version of the record's n-dim object at armarium (one DELETE per version, B3W; no tombstone version is
  written). The answer lists each of these with counts (`deleted`), and
  what stays (`kept`): the signed envelope (commitments only) and its seal, still served and verifiable; the signing-log row
  and the batch leaf; the attempt tag (an HMAC, 30 days); copies readers already took and the owner's own disclosure. After
  it `GET /v1/records/{id}` answers the envelope and the seal with `deleted_at`. Deleting again gives the same `deleted_at`.
- **Evidence delete**, `DELETE /v1/records/{id}/evidence` (owner): the kept evidence files and the evidence key. The record
  and its seal stay valid. With `NDIM_STORE_EVIDENCE` the evidence object gets armarium's DELETED marker, and the answer
  repeats armarium's `dek`: "deleted" gives "the key is deleted; the encrypted bytes stay on the chain"; "on-chain" (a legacy
  chain) says the key was not deleted and the encrypted bytes stay on the chain. The `evidence_key` the owner was given
  still decrypts the chain's ciphertext wherever someone holds a copy of it.
- **Takedown**, `POST /v1/records/{id}/takedown {reason?}`: the owner, or an account in `WITNESS_OPERATOR_ACCOUNTS` after a
  subject's request. The record view and the bundle answer 410 to everyone but the owner; `/seal` is still served; the signed
  record stays valid wherever someone holds it. The reason is not stored.
- Kept evidence past its `keep_evidence_days` is deleted by the minute purge the same way (files and key).

## Sealer

SPEC §7.1, §7.2. `claim_witness/sealer.py`, `merkle.py`; a thread of the API process (`WITNESS_SEALER=0` turns it off).

- **Leaf**: every signing-log row stores `leaf = H(0x00 || payload)` when it is signed, where payload is the signed bytes:
  the canonical statement of a record, observation or key list, the canonical header of a batch header (migration
  `004_keep.sql`). Rows signed before B3 have no leaf and are never batched.
- **Tree**: RFC 9162 §2.1 over the batch's leaves in signing-log order. A leaf is its own subtree hash;
  `MTH(D[n]) = H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` with k the largest power of two below n. A path is RFC 9162's
  `PATH(m, D[n])`, bottom up, lowercase hex, and is checked by §2.1.3.2 (`merkle.root_from_path`,
  `verify.merkle_root_from_path`). The RFC 6962 reference roots are in `test_merkle.py`.
- **Closing**: a tick (`WITNESS_SEALER_POLL_S`, 30 s) closes a batch of the unbatched leaves when it holds
  `WITNESS_BATCH_MAX_LEAVES` (100,000) or its oldest leaf is `WITNESS_BATCH_INTERVAL_S` (3,600 s on dev) old. The headers
  signed during a tick wait for the next one.
- **Header**: `{witness, batch_id, root, size, opened_at, closed_at, interval_s, key_id}` with `batch_id = H(canonical
  {witness, first_seq, last_seq, root})`, `opened_at` the first leaf's time and `closed_at` the tick's. The signer signs it
  (predicateType `batch-header/v1`, PAE(`application/vnd.onedroid.witness.batch-header+json`, canonical header)); the seal
  carries it with its `sig`.
- **Notary** (`claim_witness/notary.py`, the onedroid-audit client): `POST /notary/v1/seals {"profile": "hash/1", "key":
  "<hex>", "payload": base64 of {"over": "sha256:<hex>"}}` with hex = H(canonical signed header). Settings
  `WITNESS_NOTARY_URL` (https), `WITNESS_NOTARY_TOKEN_FILE`, `WITNESS_NOTARY_CA_FILE`, `WITNESS_NOTARY_TIMEOUT_S`. A batch
  whose notary has not landed stays pending and is repeated each tick with the same key. Without a token file the batches
  close and their proofs are served, never anchored (`notary.status: off`).
- **Seal**: `GET /v1/records/{id}/seal`, open, for any record or observation id in the signing log, kept or not:
  `{"state": "pending"}` before the batch closes, then `{state: pending|anchored, leaf_index, path, batch_header, notary}`
  (the notary result copied as it answered: `status, profile, over, key, anchors[{chain, state, tx_hash, block, block_time,
  explorer_url, final}]`). `anchored` means every chain landed; `final` is the notary's word.
- **witness-verify step 4** (`seal`): the leaf and its path give the header's root; the header verifies under its key in the
  key list and names that witness; the notary's `over` is sha256 of the canonical signed header and every anchor landed.
  Then key validity is judged at the anchor time (the earliest landed `block_time`): a key revoked at or before it fails
  (TS-20, VR-16); `FLAG seal-delay` marks an anchor more than `interval_s` + 15 min after the payload's time. The anchor
  transaction is read only with `--rpc URL` (decision 160): `PASS seal-chain` needs the transaction to exist, be to 0x0, carry
  the hash-mode datablock whose `payload.over` is the seal's `over`, sit in the anchor's block, in a block whose timestamp is the
  anchor's `block_time`; the PASS line names the chain, the transaction, the block and the sender. Without `--rpc` it is
  `SKIP seal-chain` (no network; the line names `--rpc`). The sender is checked against the key list's `sealers` for
  base-sepolia, or against `--sealer ADDRESS` (repeatable; replaces the list); with neither the line says the sender was not
  checked. lab-qbft and any other chain: a SKIP naming it as the operator's own chain. Give
  the seal with `--seal`, inside the answer file, or as `seal.json` of a bundle.
  `witness-verify --bundle DIR --rpc https://sepolia.base.org` is the whole check, with the one network call the verifier makes.
- **Naming the sealers** (W-9): a key list after seq 1 needs the outgoing and the incoming key, so the sealers change rides on
  a rotation. Inside the pod: `python -m claim_witness signer rotate --sealers-file F [--reason R]` (the running signer, over
  WITNESS_SIGNER_SOCKET), or `POST /v1/admin/witness-keys/rotate {sealers}` (operator accounts). F is a JSON list of exactly
  `{chain, address, valid_from, valid_to}` (chain base-sepolia or lab-qbft, address 0x + 40 lowercase hex, UTC times
  `YYYY-MM-DDTHH:MM:SSZ`, valid_to null or not before valid_from, at most 16); it replaces the list, and a rotation without it
  carries the list over. Name an earlier sender with its valid_to, so anchors sent before the switch still pass.

## n-dim

BD4, SPEC §7.5, wired to armarium's real object service in B3W. `claim_witness/ndim.py`: an `ArmariumClient` interface
(create claimant, create object, put version, delete one version's key, get) and `HttpArmarium` over armarium's
`POST /chain/{case}/claimant`, `POST /chain/{cid}/object` and `GET/PUT/DELETE /chain/{cid}/object/{id}`. Settings
`ARMARIUM_URL` (https), `ARMARIUM_TOKEN_FILE` (a token bound to the case: object:read, object:write, lifecycle), `ARMARIUM_CA_FILE`
(the object service's CA, not the notary's), `ARMARIUM_CASE` (the 32-hex case). Each owner has their own claimant chain under
the case; it is created in the background and stored in `ndim_chains` (migration 005). See "Builder decisions, B3W".

- The sealer writes each kept record's object once its batch has closed: `{kind: "claim-witness/record/1", record_id,
  envelope, seal}`. A private envelope holds commitments only.
- An owner delete sends armarium's DELETE for every version of the record's object, each with its own id and tail block; the
  encrypted bytes (commitments only) stay on the chain, each version's key is deleted. We write no tombstone version.
- `NDIM_STORE_EVIDENCE=1` (default 0, BD4 option C) also writes one evidence object per record with kept evidence:
  `{kind: "claim-witness/evidence/1", record_id, box_b64}`, the box being AES-256-GCM under the evidence key, so armarium
  sees ciphertext only (and encrypts it again). An evidence or owner delete sends the object's DELETE; see "Delete" for what
  the answer says.
- With `ARMARIUM_URL` unset (or its token file not mounted) nothing is written, and `GET /v1/records/{id}` says
  `ndim.state: "not-configured"`. The record view never claims a write that did not happen: `pending`, `written`, `deleted`
  (with armarium's `dek`), `not-written` (deleted before it was written) or `failed`, with the object id and the last error of a
  failed attempt (retried with backoff).
- armarium's facts (24 Nov): an object DELETE removes the version's key only on a claimant chain created with ARMARIUM_KMS
  (`dek: "deleted"`); on a legacy (service-owned) chain the key stays under the shared KEK (`dek: "on-chain"`).

## Own model key

DESIGN M-20261126-CLAIMS-DOCS-BYOK, C1 (the witness part) and C2: a check a user pays with their own OpenRouter key. The BFF
decides (credits first; own key only when the credits cannot cover the check and the account has saved a key) and the witness
does what it is told in the body the BFF signs. Name in code and APIs: **own key** (`own-key`, `own_key`).

- **Request** (`POST /v1/witness`, `POST /v1/observe`): `options.billing: "own-key"` (its only value; anything else is 422
  `invalid-options`) plus the key in header `X-Witness-Model-Key`. Billing own-key without the header (or with an empty or
  malformed one) is 422 `model-key-missing`; the header without billing own-key is ignored and never used. `/v1/observe` takes
  `options` with `billing` only.
- **Model calls**: an own-key `judge.supports` run calls the same base URL and the same configured models with the header key
  instead of `WITNESS_JUDGE_API_KEY_FILE`'s. The key lives in the request's memory only: never logged, never stored (not in the
  job row, not in the answer, not in the signing log or raw outputs), never echoed; every string from a provider answer is
  scrubbed of it before it is parsed, hashed or kept, and an error body is never read (its status only).
- **A refused key**: when every model run of the check is answered 401, 402 or 403, there is no record: 422
  `model-key-rejected`, detail `OpenRouter answered 401: the key is not valid` / `402: the key's OpenRouter account is out of
  credit` / `403: the key is disabled or not allowed to use this model`. Nothing is signed, nothing is counted.
- **Price**: `{"credits": N, "billing": "own-key", "lines": [...]}`, model-run lines `credits: 0` with
  `"paid_by": "own-key"`; a judge.supports claim is `[{judgment, credits 0, paid_by own-key}]` with listed models only (0
  credits), plus `{run-fee, credits 2}` (one per claim) when the caller named an unlisted model in `options.models.ids`
  (decision 248). The exception check and a cascade's stages are the witness's choice and add no run fee. A fresh
  observation is paid in credits like any other: an `{observation, credits 5}` line each (decision 265; there is no free
  allowance and no own-key observation limit). A reused observation is free. A mechanical check over objects (match.image-text
  included) keeps its `{check, credits 1}` line on an own key: the key pays for model calls only (decision 267).
- **Anchoring**: answers (`POST /v1/witness`, `GET /v1/jobs/{id}`, `POST /v1/observe`) and the record view (`GET
  /v1/records/{id}`) carry top-level `"anchoring": "own"` for what was signed while serving an own-key request, `"public"` for
  everything else. The signed record itself is the same record as a paid check's.
- **Tier** (migration `008_signing_log_tier.sql`): every signing-log row has `tier` `public` or `own`. Own: the record, every
  observation fetched for it (and by an own-key `/v1/observe`), and the header of a batch of own rows. Rows from before the
  migration are public. The tier goes to the signer sidecar in the sign request; the signer logs it and echoes it, and the API
  refuses an answer that does not echo it.
- **Sealer**: batches are formed per tier and never mix tiers. Every new header carries `"anchoring": "public" | "own"` (signed;
  a header without it is public, so every older seal still verifies). Public batches are unchanged (profile hash/1, lab-qbft +
  base-sepolia). Own batches go only to the own notary client: profile `WITNESS_NOTARY_OWN_PROFILE` (unset: `hash/1-own`;
  empty or `off`: none; `hash/1` is refused at start), token `WITNESS_NOTARY_OWN_TOKEN_FILE`, required (unset, empty or not
  mounted: no own client, never the public token); URL, CA and timeout are the notary's. Without an own client own batches close unanchored
  (`notary.status: off`) and are never sent with hash/1. An answer for an own batch that names any chain other than lab-qbft
  is a failed seal (state stays pending, reason names the chain, no anchor kept), asked again each tick with the own client.
- **witness-verify**: a header with `anchoring: own` prints `INFO anchoring: own chain only (a check paid with the user's own
  model key is not anchored on a public chain)`; with `--rpc` its lab-qbft anchor is `SKIP seal-chain` as before and the
  missing public anchor is never a FAIL. An own header whose seal carries a base-sepolia anchor is `FAIL seal` naming it; an
  `anchoring` other than public or own is `FAIL seal`. A public header (or none) behaves exactly as before.
- **Deploying**: armarium must serve the own profile (lab-qbft only) for the witness's token; until it does, own seals stay
  pending (the notary refuses the profile), and nothing own is ever sent with hash/1.

## Running locally with the real fetcher

```
git -C <repo> archive --format=tar -o /tmp/f.tar v1/claim-fetcher      # read-only export
mkdir /tmp/f; tar -xf /tmp/f.tar -C /tmp/f
uv venv --python 3.12 /tmp/f-venv; uv pip install --python /tmp/f-venv/bin/python -r /tmp/f/requirements-fetcher.txt
/tmp/f-venv/bin/python -m playwright install chromium
FETCHER_SECRET_FILE=/tmp/fsecret FETCHER_PORT=8090 PYTHONPATH=/tmp/f /tmp/f-venv/bin/python -m claim_fetcher
FETCHER_URL=http://127.0.0.1:8090 FETCHER_SECRET_FILE=/tmp/fsecret WITNESS_DEV_KEYS_FILE=/tmp/dev-keys.json \
  WITNESS_REDACT_BIN=/tmp/redact-copy .venv/bin/python -m claim_witness dev
```

## Running the tests

```
python3 -m venv .venv                       # once; .venv/ is gitignored
.venv/bin/pip install cryptography psycopg[binary] pgserver
.venv/bin/python tools/run_claim_tests.py               # everything
.venv/bin/python tools/run_claim_tests.py test_verify   # one module
```

`tests_claim/test_storage.py` runs the storage contract against real Postgres 16: a throwaway cluster from `initdb` and
`pg_ctl` on PATH, from `WITNESS_TEST_PG_BIN`, or from the `pgserver` wheel's binaries; it is skipped only when none exists.
`tests_claim/test_screen.py` builds the real `tools/redact-copy` with Go when Go is installed. Nothing in the suite uses the
network: `tests_claim/fakefetch.py` is a local HTTP server speaking the fetcher API (prepared tars), and the end-to-end
tests run through the real witness API against it, on memory and on Postgres.

CI runs this suite on every pull request (`.github/workflows/tests.yml`, job `claim`): the runner's own Postgres binaries
through `WITNESS_TEST_PG_BIN`, with its distribution's pgvector package installed, and a step that fails the job if no
`initdb` is found, so the Postgres tests cannot turn into green skips there. The job also has a pgvector Postgres service
(`WITNESS_TEST_PGVECTOR_URL`, for the index parity tests), tesseract (as `Dockerfile.claim`, for the real-OCR test) and the
full history (`test_methods_archive` rebuilds each archived tarball from its commit). `tools/run_claim_tests.py` ends with
one `skipped: <test>: <reason>` line per skipped test, or `skipped: none`, and the job fails unless it is `skipped: none`.

## Running it locally

One process, API and signer together, memory storage and throwaway keys (never for a cluster):

```
echo '{"dev-key-local-0123456789": "acct_local"}' > /tmp/dev-keys.json
WITNESS_DEV_KEYS_FILE=/tmp/dev-keys.json WITNESS_REDACT_BIN=/path/to/redact-copy WITNESS_PORT=8080 \
  .venv/bin/python -m claim_witness dev
curl -s -H 'Authorization: Bearer dev-key-local-0123456789' -H 'Content-Type: application/json' localhost:8080/v1/witness \
  -d '{"claim": {"method": "match.exact", "method_major": 1, "params": {}, "assertion": true, "statement": null},
       "evidence": [{"slot": "submitted", "kind": "object", "sha256": "<sha256 of the bytes>", "media_type": "text/plain",
                     "name": "a.txt", "content_b64": "<base64>"}, {"slot": "target", ...}],
       "options": {"visibility": "public"}}'
```

Build `redact-copy` with `CGO_ENABLED=0 go build -mod=vendor -trimpath -o /tmp/redact-copy ./tools/redact-copy` (from the
repository root); without it public claims answer 503 and private ones work. The cluster layout (two processes on Postgres)
is the same commands as the manifest: `python3 -m claim_witness signer serve` with `WITNESS_SIGNER_SOCKET`,
`WITNESS_SIGNING_KEY_FILE`, `WITNESS_KEY_ID`, `WITNESS_DATABASE_URL`, and `python3 -m claim_witness api` with
`WITNESS_SIGNER_SOCKET`, `WITNESS_DATABASE_URL`, `WITNESS_ATTEMPT_KEY_FILE`, `WITNESS_MASTER_KEY_FILE`, `WITNESS_REDACT_BIN`,
`WITNESS_DEV_KEYS_FILE`, optionally `WITNESS_CALLER_KEYS_URL`.

Verify an answer offline: `python3 -m claim_witness.verify --envelope answer.json --keys keys.json` (keys.json = the
`key_list` of `/.well-known/witness.json`), with `--disclosure`, `--agent-key`, `--methods witness-methods-1.4.0.tar.gz` and
`--evidence FILE` and `--observation DIR` (an observation the record relied on: `envelope.json`, `files/<name>`; repeatable) as
needed, or `--bundle DIR`. A bundle's `observations/<id>/` folders make `page.live`, `match.text` and the other observation
methods re-run offline (decision 153).

## Deploying on dev

`k8s/claim-dev.yaml`, namespace witness-dev: StatefulSet `claim-pg` (`pgvector/pgvector:pg16`, PVC from
`volumeClaimTemplates`), Deployment `claim-witness` (container `api`, args `["api"]`, and container `signer`, args
`["signer", "serve"]`, sharing an in-memory emptyDir at `/run/claim-witness` for the socket), Service `claim-witness`
(port 80 to 8080 only). Replace `IMAGE_PLACEHOLDER` with the image built from `Dockerfile.claim` and
`IMAGE_DIGEST_PLACEHOLDER` with that image's digest (`sha256:...`, match.screenshot's `code_sha256`). The api container
reaches the fetcher at `FETCHER_URL=http://claim-fetcher.witness-dev.svc.cluster.local`.

## Secrets

Names only in the manifest. Create each in witness-dev from files made off-cluster, never echoed to a terminal or a log, and
delete the files afterwards. Values on hosted come from Key Vault `kv-pww-poland-central` later.

| Secret | key(s) | mounted into | what |
|---|---|---|---|
| `claim-witness-signing-key` | `key` | signer only, `/etc/claim-witness/signing/key` | standard base64 of the 32-byte Ed25519 seed |
| `claim-witness-attempt-key` | `key` | api, `/etc/claim-witness/attempt/key` | base64 of 32 random bytes, the HMAC key of the attempt table |
| `claim-witness-master-key` | `key` | api, `/etc/claim-witness/master/key` | base64 of 32 random bytes, wraps stored job answers (BD1) |
| `claim-witness-dev-keys` | `dev-keys.json` | api, `/etc/claim-witness/dev-keys/` | `{"<api key, 16+ chars>": "<account id>", ...}` (dev only, BD8) |
| `claim-fetcher-secret` | `secret` | api, `/etc/claim-witness/fetcher/secret` (and the claim-fetcher Deployment) | the fetcher's shared secret (B2a creates it) |
| `armarium-claim-witness` | `token` | api, `/etc/claim-witness/notary/token` (optional) | armarium's notary token (`anchor:write` + read, profile `hash/1`, chains lab-qbft and base-sepolia), B3W; armarium renews it |
| `armarium-claim-witness-objects` | `token` | api, `/etc/claim-witness/armarium-objects/token` (optional) | armarium object token (object:read, object:write, lifecycle, read; bound to case `1e59334fee73fc758f793ce01c3cdd00`), B3W; armarium renews it |
| `claim-pg-credentials` | `username`, `password`, `database`, `url` | claim-pg (first three), api and signer (`url`) | `url` = `postgresql://<username>:<password>@claim-pg.witness-dev.svc.cluster.local:5432/<database>` |
| `claim-witness-signer-wrap` | `key` | signer only, `/etc/claim-witness/signer-wrap/key` (optional) | base64 of 32 random bytes, the wrap key that seals keys made by an admin rotation (M-20261128-SIGNER-KEYS C2); without it rotation answers 503 |

```
umask 077
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())" > signing.key
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())" > attempt.key
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())" > master.key
python3 -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(24)).decode())" > pg.password
kubectl -n witness-dev create secret generic claim-witness-signing-key --from-file=key=signing.key
kubectl -n witness-dev create secret generic claim-witness-attempt-key --from-file=key=attempt.key
kubectl -n witness-dev create secret generic claim-witness-master-key --from-file=key=master.key
kubectl -n witness-dev create secret generic claim-witness-dev-keys --from-file=dev-keys.json=dev-keys.json
# url.txt holds the url line above, written with the password from pg.password
kubectl -n witness-dev create secret generic claim-pg-credentials --from-literal=username=witness \
  --from-literal=database=claim_witness --from-file=password=pg.password --from-file=url=url.txt
shred -u signing.key attempt.key master.key pg.password url.txt dev-keys.json
```

B3W: armarium made the two token Secrets and the two CA ConfigMaps in `witness-dev` itself (`armarium-claim-witness`,
`armarium-claim-witness-objects`, `armarium-ca` for the notary, `armarium-objects-ca` for the object service); the manifest names
them and writes both URLs in (they are not secrets). All four volumes are optional: without a token file the notary is off and
n-dim says `not-configured`. Tokens expire 2026-12-24; armarium renews them.

On its first start, with no key list in the database, the signer signs key list 1 itself (`WITNESS_SIGNER_BOOTSTRAP=1`, dev
only). Otherwise run `kubectl exec ... -c signer -- python3 -m claim_witness signer keylist init --key-file <seed file>
--key-id <id>`.

### Rotating the key

Put the incoming seed in a file inside the signer container (never on the command line), then

```
python3 -m claim_witness signer keylist rotate --outgoing-key-file /etc/claim-witness/signing/key \
  --outgoing-key-id witness:onedroid-dev:2026a --incoming-key-file /path/new.key --incoming-key-id witness:onedroid-dev:2026b \
  [--revoke "reason"]
```

The new list is signed by both keys, logged, and served at `/v1/key-lists/{seq}`. Then replace the Secret with the new seed,
set `WITNESS_KEY_ID` to the new id, and restart the pod: the signer refuses to sign with a key that is no longer current.

Since M-20261128-SIGNER-KEYS there is a second way that needs no shell in the pod: `POST /v1/admin/witness-keys/rotate` (an
operator account; the admin page calls it through the BFF). The signer makes the key itself and keeps it sealed in the
database under `claim-witness-signer-wrap`; see "Agent keys, action receipts and witness key rotation" below.

## Builder decisions

Where SPEC and DECISIONS left a choice, these are the simplest readings taken. Each one is reversible.

1. **Two RED test fixes**, in their own commits after the RED commit (no test removed): two auth tests asserted an empty
   signing log after setup, but the bootstrap key list is itself a log row (§7.1, and `test_signer` requires it); one screen
   test unpacked a 3-tuple into two names.
2. **The claim object carries all five fields**, `statement` included (null for every B1 method). A missing field is 422
   `invalid-claim`: the claim id is computed over exactly what the record signs, so the witness does not fill fields in.
3. **Request parsing is strict**: JSON with integers only and no duplicate keys, anywhere in the body (BD9); a float is 400
   `malformed`. Unknown fields in the request, the claim, an evidence item, the options or the agent block are refused.
4. **Order of checks in POST /v1/witness**: validation (422, then the bytes: 400 `missing-object` / `hash-mismatch`, 413), then
   the `Idempotency-Key` lookup, then public screening, then the agent block (key of this account, else 403; agent_time, else
   401; signature, else 401; nonce consumed last, else 401), then the object-only idempotency lookup, then the job. So a
   retry with the same `Idempotency-Key` and nonce gets the first answer, a replayed nonce without the key is 401 even when
   the record exists, and a screening refusal does not burn the nonce.
5. **The object-only idempotency fingerprint** is H(account, claim id, method id and version, the evidence slots with their
   sha256, media type and name, visibility, label, agent key id). Visibility is in it because the VR-19 test checks a private
   and then a public check of one claim as two records; the agent key id so that a returned record's submitter is the caller's.
   **The replay marker** (26 Nov): an answer from this rule is the existing record (the same `record_id`, envelope and, for a
   private record, disclosure) with `"replayed": true` and `price: {credits: 0, lines: []}` (plus `billing: "own-key"` for an
   own-key record), because the BFF charges a record once. Under an Idempotency-Key, that marked answer is what the key
   answers afterwards. A new `label` is a new record.
6. **`options_used`** in B1 records is `{accept_untrusted, allow_provider, panel}`, the SPEC §2.4 example's fields with the
   request's values. BD2's `models: {count, require}` is accepted and validated (count 1-3, require ≤ count) but not recorded:
   no B1 method runs a model.
7. **Not served in B1**, each a 422 so nothing is signed: `keep: true` or `keep_evidence_days > 0` (`keep-not-served`, S3);
   `url`, `observation` and `record` evidence (`wrong-evidence-slots`: every B1 slot takes `object` only; observations come
   with S4, the Argus-signed run record for `tests.pass` with S3). The Argus run JSON parser is not in B1.
8. **Screening covers** every string in `params` (keys too), the claim's `statement`, the rendered template, and each evidence
   `name`. The `label` is never signed and, with no store in B1, a public record's label is dropped (a private one's is in
   the body). Image and PDF are recognised by declared media type or by magic bytes (PNG, JPEG, GIF, PDF, BMP, TIFF, WebP,
   HEIC/AVIF). With the helper missing, a public claim is 503 `screening-unavailable`; private claims are never screened.
9. **Job answers are stored encrypted for 24 h, disclosure included** (AES-256-GCM, key = HKDF-SHA256(master key, job id)),
   so a retry can return the first answer. That means the witness holds a private record's salt, encrypted, for 24 h: BD1's
   custody model supersedes §2.6's "the witness does not store the salt".
10. **Agent key ids** are derived: `ak_` + 32 hex of H(account, public key), `agt_` + 24 hex of another such hash. Registering
    the same key again returns the same ids; the same key under another account is another registration.
11. **Key lists** are statements of predicateType `https://onedroid.ai/witness/key-list/v1`, subject
    `{"name": "key-list", "digest": H(canonical predicate)}`, kept in storage by seq and logged. Seq 1 is signed by its one key,
    every later list by the outgoing and the incoming key; the verifier asks for two signatures from seq 2 on. A rotation sets
    the outgoing key's `valid_to`; `--revoke` also sets `revoked_at` and `revoke_reason`.
12. **Key validity for an unsealed record** (§6 step 5 without an anchor): a revoked key fails, because the record cannot
    prove it was signed before the revocation; otherwise `witnessed_at` must lie in `valid_from..valid_to`.
13. **The signer** also refuses a claim or observation payload whose time is more than 300 s from its clock, or that names
    another witness id, key id or key list seq. A batch header is signed as PAE(`application/vnd.onedroid.witness.batch-header+json`,
    canonical header) and answered `{keyid, sig, payload_id, log_seq}`; no sealer calls it yet (S3).
14. **`tests.pass`**: the commit rules come before pass or fail (a named commit that differs from `expect_commit` is
    `commit-mismatch` even when tests failed). A log names a commit through a JUnit property or a `commit: <hex>` /
    `git_commit=<hex>` style line; a prefix match in either direction counts as the same commit. Zero tests is `tests-failed`.
15. **Rate**: an in-process ceiling of 60 checks a minute per account (BD3), 429 with `Retry-After`. Credits and prices stay
    with the BFF (BD3) and are not in B1.
16. **Dev witness id** is `witness:onedroid-dev`, key id `witness:onedroid-dev:2026a`. The signer signs key list 1 on its first
    start on dev (`WITNESS_SIGNER_BOOTSTRAP=1`).
17. **Postgres migrations** run in one transaction under an advisory lock, because the API and the signer both migrate on start.
18. **`/healthz`** answers 503 when the signer socket does not answer, so the pod is not ready without its signer.
19. **`wait`** above 60 s is served as 60 s (not refused); a negative or non-integer `wait` is 422. A body that is neither
    JSON nor multipart is 400 `malformed` (SPEC §3 lists no 415).
20. **The rate ceiling** is `WITNESS_RATE_PER_MINUTE` (default 60), so a holdout run from one account can be given room
    without a code change.

### Builder decisions, B6 (judge.supports, 21-36)

21. **Two test fixes after the RED commit**, each in its own commit, with no test removed and no assertion changed. The fake
    server's `status()` answered with the request body: its lambda argument shadowed the default. One test passed `label` as
    an option. The manifest test read the pod's `volumes` list as part of the signer container. One B1 test changed by one
    line: `test_methods_registry_with_tarball_digest` asserted the registry holds exactly the three B1 methods, and it now
    names `judge.supports` too.
22. **The methods library is 1.1.0** (`witness-methods-1.1.0.tar.gz`). The library gained a method and its prompt file, so
    its tarball, and therefore every record's `code_sha256`, changed. The B1 methods keep version 1.0.0. The tarball now ships
    `.py` and `.txt` files, sorted by path. `vectors.json` was regenerated: the B1 vectors' envelopes name the new
    `code_sha256`, and a `judge` section was added.
23. **Templates**: T is `{statement}` and F is `Asserted false: {statement}`, through the same renderer as every method.
24. **Slots with counts**: `Method.slot_counts` is `(min, max)` per slot, `(1, 1)` for every mechanical slot and `(1, 5)` for
    `judge.supports`. `GET /v1/methods` shows it. `observation` evidence is in the schema, and the service answers 422
    `wrong-evidence-slots` for it until B2b.
25. **Order of the judge steps**: unreadable bytes, then too-large, then the injection rules, then empty visible text, then
    the models. A hard flag stops the run before any model call, so no provider sees a page that tries to steer it, and the run
    costs no model credits.
26. **The token estimate** is ceil(characters / 4) of the prompt plus the input. It is not a real tokenizer: a model-specific
    tokenizer would make `too-large` depend on the model.
27. **The assertion is sent** (the `ASSERTION:` line) because SPEC §5.2 lists it. The prompt says the finding is always
    about the statement as written.
28. **Quotes**: `text` is optional. Without it, a quote is checked by its offsets alone: a non-blank span of at least 2
    characters inside the item. With it, `text` must equal the span exactly, as plain text or datamarked. Offsets that are
    wrong are never moved to where the text sits. (The rule for a quote with `text` is superseded by decision 63, BD13.) At most 10 quotes per run are read. Verified quotes go into the record;
    rejected ones are only counted in `rejected`.
29. **Hidden-node rules** apply to HTML objects as well as observations. The elements canon/1 drops for being hidden are the
    hidden nodes. Hard-flag patterns are matched in them too. A short statement, under four content words, flags only word
    for word, so a hidden menu that shares a word is not a flag.
30. **Agreement with failures**: failed runs count for no finding. If the runs that answered agree but are fewer than
    `require`, the failures decide the reason, in this order: undecided, then timeout, then model-unavailable. A tie is
    `judges-disagree`, even with `require` 1.
31. **Errors before anything is signed**: no backend is 503 `judge-not-configured`. More models than configured is 422
    `invalid-options`. A private claim without `allow_provider` is 422 `provider-not-allowed`. These checks run in
    validation, so neither the nonce nor an attempt is used.
32. **`allow_provider` is required for every private judge claim**, whatever the backend. Standalone vLLM could later be
    exempt by configuration.
33. **No response_format is sent.** Some OpenAI-compatible backends refuse it, and the parse rule copes with prose and fences.
34. **Raw outputs** are the model's message content only, kept 24 h (`judge_output_ttl`) for public records. A private
    record's raw outputs are discarded rather than put in the body, because the body would publish them on a later
    `record.disclose`. There is no route to read raw outputs yet.
35. **Price**: integer credits, with the factor applied in decimal arithmetic and rounded up. The base for a judge claim is
    `check` (1): BD3's base for a check over objects. Every answer reports a price, mechanical ones included.
36. **`witness-verify`** skips the re-run of `judge.supports` ("not a pure-Python method"). The vectors replay the decision
    from fixed model outputs in the witness and from the tarball, which is the reproducible part.
### Builder decisions, B2b (observations, 37-54; numbered 21-38 on v1/claim-observe)

37. **One RED test fix**, in its own commit (no test removed): B1's `test_methods_registry_with_tarball_digest` pinned the
    registry to exactly the three B1 methods; it now asks for those three among the methods.
38. **Fetcher failures are records.** Every fetcher error code maps to a SPEC reason (`scheme`, `port` and `bad-request` are
    `blocked`); the fetcher's own failures (busy after two retries, 401, 500, no answer, a tar whose files do not match its
    manifest) are `unreachable` with `detail.fetch_error = "fetcher-unavailable"`, and an HTTP timeout talking to the fetcher
    is `timeout`. The one 5xx is a witness with no `FETCHER_URL` at all: 503 `fetcher-not-configured`, nothing signed (a
    configuration error, not a fetch failure).
39. **The partial manifest** of an error answer goes into the record as counts and enums only: `detail.redirects` (how many)
    and `detail.robots`. Its URLs and addresses are never signed (`detail` holds no evidence text).
40. **URL validation** (422 `invalid-params` / `invalid-evidence`): an absolute http(s) URL with a host, at most 4,096
    characters, NFC, no spaces. Ports, credentials and private addresses are the fetcher's to refuse, which gives a signed
    `blocked`.
41. **The signed manifest** keeps the §2.3 fields only (the fetcher's `user_agent` and `isolation` are dropped). It lists
    `rendered.html` too, so `text.canonical.txt` can be recomputed by anyone. No `phash` is computed for the screenshot yet.
42. **Record evidence for a url item** is `{slot, kind: "url", url, capture, observations: [ids]}`: the requested URL stays,
    because the agent signature and the attempt tag are over requested URLs (§2.4, §7.3). `observations` holds one id, two
    for a confirmed page.live, none when every fetch failed. `max_age` is not recorded.
43. **Agent signature and attempt tag** cover object sha256s, requested URLs and the ids of observation evidence (sorted);
    witness-verify computes the same.
44. **Visibility of observations.** A public claim reuses or names public observations only; a private claim also the
    account's own private ones. Anything else by id is 422 `observation-not-found`. Reuse needs the files (24 h), re-checks
    the stored envelope's signature, and is free. An identical payload (the same capture in the same second) is stored once.
45. **Private observations** made inside a private claim are not disclosed separately: the owner reads them with
    `GET /v1/observations/{id}` (the witness holds the body sealed, BD1). `POST /v1/observe` returns `disclosure` once.
46. **page.live details**: not-live needs the exact URL (no redirects); a 404 after a redirect is `unreachable`. A first
    "gone" that the second fetch does not confirm is `undecided`. The second fetch never reuses. The wait runs inside the
    job thread (a restart loses that job; it stays `running` until purged). The configured delay is passed to the method as
    the minimum, so tests can run it at 5 s. 401/403/407/429/451 and challenge markers (Cloudflare, Incapsula,
    PerimeterX, DataDome, "please verify you are a human") are `blocked`; a 2xx with no visible text is `unreadable`.
47. **NXDOMAIN** comes from the fetcher's `host-not-found` detail and is confirmed by asking every configured resolver
    (default two) on both attempts; all must say NXDOMAIN. No observation exists for it (the fetcher captured nothing).
48. **match.text** compares the submission's canon/1 text at the response layer (no render marks) with each layer. A
    too-large response layer moves on to the rendered layer. `detail` carries `T_bp` and `F_bp` so a record reads alone.
    Global similarity cannot see a small edit in a very long page; T and F were set so that the calibration forgeries
    differ and the honest copies match, with a narrow undecided band.
49. **match.screenshot** compares OCR tokens with the aligned window of the page's tokens. T = 8500 and F = 6500 are
    provisional: Tesseract was not installed where B2b was built, so OCR noise was not measured (the tests use a stand-in
    binary with the same command line). Recalibrate in the image before relying on it. (Superseded by decision 64.)
50. **Evidence trust.** This witness's keys come from its own key lists only. A key list sent with a foreign envelope must
    verify (its own signatures, its subject digest) and must name another witness; its observations are valid but untrusted
    (the trust list holds witness ids, no pinned keys yet), so they count only with `accept_untrusted`. A foreign private
    observation is `unreadable`; so is a trusted observation whose files are gone.
51. **Price** is reported beside the envelope when the evidence includes a url or an observation: observation credits only.
    Every fresh fetch that produced a signed observation counts, the page.live confirmation included; failed fetches and
    reuse are free. BD3's 1 credit per mechanical check is left to the BFF (B4), which knows the method.
52. **Host limit**: at most `WITNESS_HOST_FETCHES_PER_MINUTE` (6) fetches a minute per target host; a job over it waits.
    SPEC §8's 20 fresh observations a minute per account is not enforced yet (the 60 checks a minute ceiling is).
53. **witness-verify** also verifies observation envelopes (id, manifest digest, key validity at `fetched_at`, files,
    `text.canonical.txt` recomputed with the tarball's canon/1). It does not re-run a record whose evidence is an observation
    (the bundle with the observations comes in S3), and never match.screenshot: "re-run skipped (needs image)".
54. **`methods/__init__.py` imports `canon` itself**, so the tarball package exposes it even when loaded twice in one process.

### Integration decisions (55-62)

55. **Migration order**: B6's `002_judge.sql` keeps its name, because dev already recorded it; B2b's file became
    `003_observations.sql`. Its statements were already `IF NOT EXISTS`, so no data step was needed.
56. **judge.supports takes observations** (supersedes B6 decision 24's refusal): by id or by envelope, under the same
    Evidence-trust and visibility rules as every other method. The trust check runs before the judge's pre-checks, so an
    untrusted or unreadable observation makes no model run and costs only the check. `url` evidence stays refused
    (`wrong-evidence-slots`, §2.2). The record's item is `{slot, kind: "observation", id}`, and `relied_on` lists it.
57. **Given observation files and rows are kept by item position**, not by slot, because `judge.supports` takes up to five
    items in one slot. B2b keyed them by slot, which holds one item for its methods.
58. **One price object** (supersedes B2b decision 51, kept in its words as 35 on its branch, and extends B6 decision 35): see
    "Price". A mechanical check over objects has a `check` line, a mechanical check over observations has none. B2b's tests
    (a free page.live costs 0) and B6's (a match.exact costs exactly `{credits: 1, lines: [check]}`) both hold unchanged.
59. **One observation price**: `WITNESS_OBSERVATION_PRICE` when set, else the price list's `observation`. `/v1/price`,
    `/v1/methods` and the answers use the same number.
60. **Methods library 1.2.0** (supersedes B6 decision 22's 1.1.0; B2b left the library at 1.0.0 although its tarball
    changed). Each method keeps its own version (1.0.0).
61. **`judge.supports` is `pure`** in B2b's sense: its `code_sha256` is the methods tarball, not an image digest.
    witness-verify still skips its re-run (B6 decision 36).
62. **Three tests changed**, no assertion loosened: B6's `test_observation_evidence_not_served_until_b2b` became
    `test_observation_evidence_by_unknown_id_is_observation_not_found` (the premise "until B2b" ended; an unknown id is now
    B2b's `observation-not-found`); B6's `test_library_version_bumped_for_the_new_method` pins 1.2.0 instead of 1.1.0; and
    B1's registry test in `test_api_auth.py` pins exactly the seven methods (B6 pinned four, B2b asked for a subset). New:
    `test_integration.py` (judge.supports over observations, trust, price, library) and `test_migrations_upgrade.py`.

### Decisions after the B6 holdout (63-)

63. **Quotes are verified by their text, not by the model's offsets** (BD13, from B6-31 with a live openai/gpt-4.1-mini;
    supersedes decision 28 for a quote with `text`). The model quoted "city library is closed on Sundays" with `end` 38 where
    the span is 4..37, and in another answer copied the datamark into `text`. The exact-offset rule made a correct
    contradiction `undecided`. Now a quote with `text` is found in the item's visible text (`judge_supports.find_quote`:
    U+02C6 back to a space, canon/1 as in `quote.in-source`, a line break counts as a space, the occurrence nearest the
    model's `start`, ties and a missing or non-integer `start` the earliest) and the record carries the witness's offsets.
    `end` is not read for such a quote. A quote without `text` keeps the offsets rule. The 2-character minimum, the hidden-node
    and injection rules, the order of checks, the agreement rule and the price are unchanged. Safety holds: every verified
    quote is verbatim visible text, and hidden nodes are never searched. The methods library is **1.3.0**
    (`witness-methods-1.3.0.tar.gz`) because the tarball's code changed, so every record's `code_sha256` changes and a
    verifier can tell which rule decided a record. `judge.supports` keeps method version 1.0.0 and its prompt file
    (`judge.supports-1.0.0.txt`, same sha256): the prompt and the model input are unchanged, and the method's output shape is
    the same. `vectors.json` was regenerated: four judge vectors were added (the B6-31 answer, a datamarked text, a text only
    in a hidden node, the nearest of two occurrences), the ten earlier ones decide as before, and the envelopes name the new
    `code_sha256`. One test changed ("test change for BD13", its own commit): in `test_fabricated_quotes_are_rejected` the
    case "offsets shifted" (start + 3 with the right text) is now asserted to verify with the witness's offsets, and the two
    library pins say 1.3.0.

### Builder decisions, B5a (post.by-author, 64-73)

64. **The witness never touches the network for a post.** The claimed handle goes to the fetcher with the capture
    (`handle`), and the fetcher resolves it both ways through its egress proxy and public resolvers. The method reads the
    signed observation only, so it is pure and re-runs from the tarball like the other observation methods.
65. **`handle-unresolved` before `signature-unverifiable`.** TS-5's "a handle whose DNS no longer points at the DID" must be
    `handle-unresolved`, and a URL written with that handle cannot even locate the repository (no signature then). A
    claimed handle that is not bidirectional therefore decides first; with it bidirectional, an unverified signature is
    `signature-unverifiable`; only a verified post gives `author-verified` or `author-differs`.
66. **`author-differs` needs both sides verified**: the post's commit signature verified against its author DID, and the
    claimed handle bidirectional to a different DID (the fetcher reads that DID's document too). A handle resolving to
    another DID that does not list it back is `handle-unresolved`, never `author-differs` (VR-6: NOT_SUPPORTED only from
    a real negative finding).
67. **An observation answers only for the handle it resolved.** Given an observation whose `platform.handle` is another
    handle than the claim's, the answer is `handle-unresolved` (`detail.handle_match: no`), and the reuse lookup tag of a
    post capture includes the handle, so `max_age` never reuses one handle's observation for another.
68. **method-not-applicable without a fetch**: only `https://bsky.app/profile/<actor>/post/<rkey>` is applicable (the one form
    the fetcher accepts). Every other URL, including X, LinkedIn and TikTok, gets a signed CANNOT_WITNESS with no fetcher
    call and no observation; `detail.platform` names x, linkedin, tiktok or other. An observation without Bluesky platform
    fields (a page capture) is `method-not-applicable` too, rather than 422, because an envelope given by value can only be
    read after the request is accepted.
69. **The post slot defaults to `capture: post`** and refuses `page` (422 `invalid-evidence`); `capture: post` on any other
    method stays 422 `capture-not-served`, as before.
70. **`platform` in the signed manifest is normalised** (`observation.platform_of`): exactly the nine §2.3 fields and the
    four `handle_resolution` fields, strings of at most 512 characters or null, `bidirectional` a boolean, `signature`
    forced to `failed` when it is not one of its three values. The fetcher's extra fields stay in `platform.json`, which
    is fingerprinted in `files`.
71. **Methods library 1.4.0** (B5a was built as 1.3.0 from 1.2.0; at the merge onto BD13, which had already published 1.3.0 live, it became 1.4.0 so that one version never names two tarballs); `post.by-author` itself is 1.0.0, determinism `observed`.
    The pins of the library version and of the exact method set in `test_integration.py`, `test_judge_unit.py`,
    `test_api_auth.py` and `test_vectors_tarball.py` were moved to 1.4.0 and to the eight methods (no assertion loosened).
72. **Vectors**: nine `post.by-author` template cases (both templates, every finding, method-not-applicable for X and
    LinkedIn); the author-verified pair decides over `claim_witness/vectors/platform-bsky.app.json`, the platform.json the
    real fetcher wrote for https://bsky.app/profile/bsky.app/post/3n2opitxdyc2j on 24 Nov 2026, byte for byte (also
    `tests_claim/fixtures/bsky/`).
73. **No k8s change**: the fetcher reaches plc.directory, the PDS hosts and the handles' well-known URLs on 443 and the
    public resolvers on 53, which the fetcher's manifest already allows; the witness needs nothing new.

### Builder decision, screenshot calibration (74)

74. **match.screenshot T = 9500, F = 9300, measured in the image** (supersedes decision 49's provisional 8500/6500). The
    calibration set `tests_claim/fixtures/calibration/screenshots/` holds 72 cases made by `build.py` (fixed seed 20261124,
    Playwright 1.49.1, Chromium 131.0.6778.33 headless, DejaVu Serif 18px and DejaVu Sans 14px; it rebuilds every file byte
    for byte, and the images are committed because a screenshot depends on the browser build and the fonts): 8 article
    pages, each in one layout (width 1280 at scale 1 or 390 at scale 2, one of the two fonts); per page 4 honest screenshots
    (full page and a two-paragraph crop, PNG and JPEG quality 80), 4 forgeries (the same page with exactly one sentence
    inside the crop replaced by a sentence within 3 words of its length, compared with the original page) and one
    unrelated case (another article's screenshot). The page side is the browser's DOM after load, made into an observation
    with `observation.from_capture`, so the comparison is with its `text.canonical.txt` as for a fetched page.
    `measure.py` ran inside pod `claim-screenshot-cal` in `witness-dev` from image
    `claim-witness:dev-8ca79b4@sha256:829dae31e192de5c1a724755c65c1eab7a52205b4f18ac54854649b0f2e48af7` (no Secrets, no
    service-account token, read-only root, user 10001; deleted after), through `ocr.Ocr.text` (`tesseract stdin stdout -l
    eng --psm 3`, Tesseract 5.5.0, `eng.traineddata` sha256 `7d4322bd…`) and `methods.run("match.screenshot")`, and wrote
    `measured.json` (similarity, token counts and the OCR text per case). Results: honest 9655 to 10000 (every crop
    10000, full pages 9655 to 9761), forgeries 6486 to 9134 (crops 6486 to 8527, full pages 8702 to 9134), unrelated 714 to
    4745; PNG and JPEG of the same screenshot scored the same except in two forgeries (by 167 and 68 bp). The gap is 521 bp. T and F split it in about thirds: T = 9500 is 155
    under the lowest honest case, F = 9300 is 166 above the highest forgery, and 9300 to 9499 is `undecided`, so a little
    more noise than measured makes an answer undecided before it makes it wrong. On the provisional values 18 of the 32
    forgeries were `consistent`. `test_match_screenshot_calibration.py` checks the table against the set and the image,
    re-computes every similarity from the recorded OCR text with the code here, and asserts the separation. The limits are
    in the match.screenshot section above (clean renders only; short pages). The thresholds are in
    `match_screenshot.py`, which is in the methods tarball, so the library is **1.4.0** (`witness-methods-1.4.0.tar.gz`,
    `methods_code_sha256` 1d30489e… → 540ea1a9… on the calibration branch alone; merged with B5a the 1.4.0 tarball is the one /v1/methods names, and no other 1.4.0 was ever served) and every pure method's `code_sha256` changes, no other method's behaviour.
    match.screenshot keeps method version 1.0.0 (its output shape is unchanged; `detail` carries `T_bp`/`F_bp`), and its
    `code_sha256` is the image digest, so the new thresholds take effect only with a new image. `vectors.json` was
    regenerated: the three match.screenshot vectors decide as before with the new `T_bp`/`F_bp` in their detail, and the
    envelopes name the new `code_sha256`. Two tests changed ("test change for match.screenshot calibration", its own
    commit): the two library pins say 1.4.0.

### Builder decisions, B3 (keep, private store, delete, sealer, n-dim: 75-104; built as 63-92, renumbered at the merge)

75. **One test fix after the RED commit**, in its own commit, no assertion changed: `test_share_tokens` made its second
    private record with the identical request, so the object-only idempotency rule answered the same record; it now differs
    by its label.
76. **Keeping is the route only.** `options.keep` / `keep_evidence_days` on `POST /v1/witness` stay 422 `keep-not-served`
    (B1's test unchanged), now pointing to `POST /v1/records/{id}/keep`, where the disclosure and the evidence bytes are given.
77. **The leaf is stored at signing time** (`signing_log.leaf`), because the log keeps no payloads. Rows signed before B3
    have none and are never sealed: their seal stays `pending` ("time not proven").
78. **Batches**: closed when full or when the oldest leaf is `batch_interval_s` old; a tick's own header leaves wait for the
    next tick (so a full batch does not chase its own headers). `batch_id = H(canonical {witness, first_seq, last_seq,
    root})`, `opened_at` the first leaf's time, `closed_at` the tick's time. Two sealers racing: the loser's write is a
    Conflict and its signed header is only a log row.
79. **over** is sha256 of the canonical header including `sig` (SPEC §2.5 "signed batch header"); the notary key is that
    hex, so a repeat is the same request. A failed or unanswered notary call leaves the batch pending (proofs served) and is
    repeated each tick; without a notary the state is `unanchored` and the seal's notary is `{status: off}`.
80. **Seal state** is `anchored` only when the notary result is `landed` (every chain with a transaction). `final` is
    copied as the notary answered; nothing waits for finality.
81. **witness-verify step 4 is one check, `seal`**, which fails by name for a wrong path hash, index, root, header signature
    or `over`. The anchor transaction is not read (`SKIP seal-chain`; superseded by decision 160: it is read with `--rpc`): the
    brief keeps the verifier offline and no Base Sepolia decoder vector is available to this builder. The anchor time is the earliest landed `block_time`.
82. **Key validity, sealed**: a key revoked at or before the anchor time fails; otherwise `witnessed_at` (or `fetched_at`)
    must lie in the key's validity, so a plain rotation after signing still passes. The batch header's key is held to the
    same rule at `closed_at`. `FLAG seal-delay` is a line, not a failure.
83. **The sealer is a thread of the API process** (one replica, `Recreate`), not a third container: it needs the signer
    socket, the storage and the notary, which the API already has. `WITNESS_SEALER=0` turns it off.
84. **Keep owner** is `submitter.account` of the public predicate or of the disclosed private body; the BFF account is the
    same id. A record whose owner deleted it cannot be kept again (410).
85. **Custody keys**: one data key per kept record, public records too (it wraps their evidence key). Associated data binds
    every ciphertext to its record id (and evidence sha256), so boxes cannot be swapped between records.
86. **`evidence_key` is returned once and also kept wrapped** under the data key: SPEC §2.6 returns it once, and BD1 has the
    owner read without holding anything. Its own use is to read the evidence ciphertext independently of this witness.
87. **Kept evidence** is limited to the record's own object evidence, hash checked. A public record's kept evidence is read
    by anyone (it was screened public evidence and lets TS-12 re-run the method from the bundle); a private one's by the
    owner and by tokens made with `evidence: true`. Expired evidence is deleted by the minute purge.
88. **Private reads without a token** give the envelope and the seal (TS-10: "without it, only fingerprints"), never the
    evidence list or the disclosure. After an owner delete the same holds, with `deleted_at` (BD1).
89. **Share tokens** are `wst_` + 32 random bytes, stored as sha256, id `tok_` + 16 hex, 1 to 365 days (30), private records
    only. A bad token is 403 rather than a silent fingerprints-only answer, so a broken link is visible.
90. **Links** are `{WITNESS_LINK_BASE}/r/{id}` and, for a share, `?token=`; BD1 drops the URL fragment scheme.
91. **Owner search** covers the caller's own kept private records (public records are left to S5's public search): all
    words through the HMAC index, then the phrase in the opened body. Evidence content is not searched (it is not part of
    the body).
92. **Owner delete is for private records**; a public record's content is public, so it is taken down instead. Jobs are
    found by a new `jobs.record_id` column. The account's private observations the record relied on are deleted too.
    Deleting twice answers the first `deleted_at`.
93. **Tombstones** (superseded by B3W 111): B3 wrote a tombstone *version* on the record object (BD1) and used armarium's
    DELETE for the evidence object only. Armarium's real service says not to write our own tombstone; every version is DELETEd.
94. **The record object is written after its batch closes**, so it carries the seal; failures keep the state and are
    retried each tick. It is written by the sealer only (keep does not call armarium); an owner delete writes its tombstone at
    once and leaves a failure to the sealer.
95. **NDIM_STORE_EVIDENCE** writes one evidence object per record, ciphertext under the evidence key with names and media
    types inside, so no evidence metadata reaches the chain in the clear.
96. **Takedown** is the owner's or an operator's (`WITNESS_OPERATOR_ACCOUNTS`); the reason is accepted but not stored
    (it may carry a subject's personal data). The owner still reads a taken-down record.
97. **The bundle's keys.json is the latest key list** (the one in force now), because it carries revocations made after the
    record; `keys-seal.json` is its own seal. Observations relied on are included when the reader may see them.
98. **Optional volumes**: a token or CA file that is not mounted means off (notary off, n-dim `not-configured`, system
    trust), not a crash. (B3W: the manifest has no placeholder URLs any more.)
99. **FileStorage** (the laptop CLI) does not persist the B3 tables; `dev` mode on memory or Postgres has them all.
100. **Not changed**: `claim_witness/judge.py` and `claim_witness/methods/` (so the methods tarball and every `code_sha256`
    are unchanged; `vectors.json` gained the `seal` section only, 150 lines added and none changed).
101. **An anchor before the payload's own time fails key validity** (beyond the signer's 300 s clock tolerance): a block
    cannot carry a hash that did not exist yet, so such a seal or clock is not consistent. Found by the local end-to-end
    run, whose first fake notary answered a fixed block time.
102. **The local end-to-end** is `tools/e2e_keep_seal.py [--postgres]`: the real API, the real notary and armarium HTTP
    clients against local HTTPS fakes (`tests_claim/fake_seal.py`), a check, keep, a batch close, the anchored seal, and
    witness-verify on the bundle passing `seal`, then failing it by name with one path hash changed.
103. **One existing test changed**, in its own commit: `test_migrations_upgrade.py` pinned the sequence to exactly three
    files; it pins the same exact lists with `004_keep.sql` added. `jobs.record_id` is written only when set, so a row can
    still be written to a database that has not run 004 yet (that test writes into the B6-era dev schema).
104. **Migration 004** is all `ADD COLUMN IF NOT EXISTS` / `CREATE ... IF NOT EXISTS`, so the dev database (001 to 003
    recorded) gains 004 alone and keeps its rows.

### Builder decisions, B3W

B3 was built against fakes; armarium's real notary and object service (24 Nov 2026, armarium PR #78, loom-armarium's record)
differ from what it assumed. Wired in branch v1/claim-wire. `claim_witness/methods/` is not touched, so every `code_sha256` is
unchanged.

105. **One claimant chain per owner** under the claim-witness case (`ARMARIUM_CASE`), as armarium recommends: the object
     service deletes keys only on claimant chains, and one chain per owner keeps an owner's data apart. ARMARIUM_CHAIN is gone.
     `ndim.ensure_chain` makes it with `POST /chain/{case}/claimant` and stores it durably in `ndim_chains` (migration 005,
     both storage backends), keyed by `owner_tag`.
106. **The create never blocks a request.** The first create can take 6 minutes (a disk and a node pod). `keep` writes the record
     with n-dim `pending` and calls armarium never. A second sealer thread, `ndim`, creates the chain and then writes the
     pending objects, so the notary and batch closing are not held up. `ndim_sync` (also run inline by an owner delete) never
     makes a chain: it waits for the thread.
107. **Retry, backoff and failure with a reason.** A transient failure (no answer, 5xx, 409) keeps its progress and backs off
     30 s doubling to 1 h; after 12 in a row the step is `failed` with the last reason. A 401 or 403 is a configuration error
     (`ArmariumConfigError`): `failed` at once, reason starting "configuration:", never retried. `failed` is cleared once when
     the sealer starts, so an operator who fixed the Secret restarts the pod. The record view says `failed` with `last_error`.
     A claimant create that timed out may have made a chain nobody records: an orphan, costing a disk until a person deletes it.
108. **from, to and ruleSet** are opaque to armarium for this use (it takes ids and addresses). Each is an HMAC-SHA256 of the
     account under a key derived from the master key (HKDF `claim-witness/ndim-owner/1`), with its own label per value, cut to 32
     or 40 hex. They are stable per owner, so a re-run derives the same request, and they carry no account: armarium cannot
     recover the account from them, and nothing ties the values to each other or to `owner_tag` (HMAC with its own label), which
     is the only thing stored. Rotating the master key would orphan the table, as it would the wrapped data keys.
109. **Real field names.** POST answers `correlation_id` and `block`; PUT answers `new_correlation_id`, `new_block` and
     `original_id` (a NEW version id per PUT); DELETE answers `dek`, `residual` and `message` with no block; the claimant create
     answers 201 with `id`, which can start with a digit. Reads, PUT and DELETE name a version by its own id. The record keeps a
     `versions` list `{id, block, dek, residual}` per object.
110. **DELETE per version** (`?block=<that version's tail>`): the key is per version, so an owner delete of a record with N
     versions is N DELETEs; each version's `dek` is stored as it answers, a 409 `incomplete` is retried (the same DELETE), and the
     record is `deleted` only when every version is. Its `dek` is `deleted` only when all are; the words "the key is deleted;
     the encrypted bytes stay on the chain" are used only then. A record deleted before it was written is `not-written` and
     nothing is sent. Deleting a whole claimant chain needs a person's token and stays a person-approved step.
111. **No tombstone version** (supersedes decision 93): armarium says not to write our own. The `tombstoned` state is now
     `deleted`.
112. **Notary body**: `{"profile": "hash/1", "key", "payload"}` with the payload the base64 of `{"label": "claim-witness/batch/1",
     "over": "sha256:<hex>"}` (`label` is optional in hash/1; its pattern is checked by the profile). The key is still the header
     hash. **`final: false`** (base-sepolia at write time) means landed but not yet final on that chain: the result stays
     `landed` (a transaction exists and verifies), the batch stays `pending`, and each tick sends the same request again until
     no anchor says false (`notary.all_final`; an anchor with no `final` field is not held back). So the seal view is
     `pending` with the anchors, then `anchored`.
113. **Two CAs.** The notary's is ConfigMap `armarium-ca` (homelab CA); the object service's is `armarium-objects-ca`
     (raptor-dev-internal-ca): two mounts, `WITNESS_NOTARY_CA_FILE` and `ARMARIUM_CA_FILE`. The Secrets are `armarium-claim-witness`
     (notary) and `armarium-claim-witness-objects`. Volumes stay optional; the placeholders are gone but `IMAGE_PLACEHOLDER` and
     `IMAGE_DIGEST_PLACEHOLDER`, which the orchestrator fills.
114. **Tests.** RED first (`tests_claim/test_wire_*.py` and `fake_armarium_real.py`, an HTTPS fake of the real answers: slow first
     create, a digit-first claimant id, 410 after DELETE, 401, 403, the notary's final:false). Changes to older tests are in their
     own commits named "test change for B3W". `tools/e2e_keep_seal.py` uses the real-shaped fakes. The Postgres variants of
     the keep suite and the migration-list test (now pinning `005_ndim_chains.sql`) skip where no Postgres is installed.
115. **Live smoke**: `tools/live_armarium_smoke.py`, run from a short-lived pod in witness-dev (the tokens are only there):
     1 claimant create for a throwaway owner, POST, PUT, GET, DELETE, GET (410), 1 notary seal (at most 2 requests) and its verify.
     It prints no token. The throwaway claimant chain stays.

### Builder decisions, B5b (record.valid, record.disclose: 116-)

116. **`record` evidence is by id only, and the id must be a kept record.** SPEC §2.2 gives the kind one field, `id`, so there is
     no envelope by value (unlike observations). The witness holds an envelope only for kept records (the job answer is purged
     after 24 h), so an unkept id is 422 `record-not-found` with the hint to keep it.
117. **record.valid on someone else's record is allowed** (it reads the envelope and seal, which GET /v1/records/{id} serves to
     anyone, and a private envelope holds commitments only). A record taken down is not found for anyone but its owner; a deleted
     private record still checks (its envelope and seal stay).
118. **An unanchored record: `undecided`, not `record-invalid`.** "Validly signed and sealed" cannot be said without an anchor, and
     a failure to be anchored yet is no negative finding (VR-6). Reason `undecided` is already in the closed list, so the signer's
     schema is unchanged. A bad signature, a bad path or a revoked key on a record not yet anchored is still `record-invalid`
     (those are real negatives; an unsealed record is judged at its own time, as witness-verify does).
119. **A key list that parses but does not verify is `record-invalid`** (check `key-list`: nothing can be validated under it); bytes
     that are not a key-list envelope at all are `unreadable`, no finding. A list for another witness is `record-invalid`
     (`key-list-witness`), like witness-verify's.
120. **The checks are restated in `methods/recordcheck.py`, not imported.** The tarball cannot import `verify.py` (standard library
     only, relative imports only), so the canonical JSON, merkle path, PAE, commitments and the seal and key-validity logic are
     restated, as verify.py itself restates jcs and ids. The vectors check the restatement both ways: every `record_methods`
     vector must give the same answer in the witness and the tarball, and for record.valid witness-verify's own run on the same
     inputs must print a FAIL exactly when the finding is `record-invalid`. Ed25519 is not restated: it is passed in by the caller (see the section above).
121. **record.disclose's statement carries `anchor_time`**, the earliest landed `block_time` of the original's seal. Whether that seal
     verifies is record.valid's question; disclose reads the witness's own stored seal and says it made no new check. The method
     has no F template (`templates.false` is null in GET /v1/methods) and a false assertion is 422.
122. **Publishing is deliberate.** record.disclose without `options.visibility: "public"` (default is private) is 422 `invalid-options`
     rather than being quietly made public.
123. **The body travels in the signed record.** The public record's schema has no body field, and `detail` takes enums only, so the
     disclosure JSON is the `content` of the disclosure evidence item (the schema only asks an evidence item for `slot` and `kind`).
     `sha256` stays the hash of the bytes the caller sent. The salt is published with the body: it is what lets a reader recompute
     the commitments, and a disclosed record has nothing left to hide with it.
124. **Screening runs over the caller's words in the disclosed body** (`screen.caller_texts`, W-18): evidence names, media types and
     URLs, `options_used.writer` and `.claim_source`, label, statement and params, and the text `match.image-text` read from the caller's image (`judgment.transcription`); not over the
     witness's own fields. A hit is 422 `personal-data` before anything is signed and the answer names rules, not values.
125. **The agent's signature covers record ids** (`agent_message` in the witness and in verify.py), the same way it covers object
     hashes, URLs and observation ids. The attempt tag counts record ids too. Nobody signed over a `record` item before B5b.
126. **Price.** Both are one `check`; `observed` (the fresh/reused observation fields) is now only for `url` and `observation`
     evidence, so a record item does not drop the check line.
127. **No new route and no storage change.** Bundles of a record.valid or record.disclose record also carry the checked record
     (`records/<id>/envelope.json`, `seal.json`; the seal as it is when the bundle is built). The Postgres run of the same cases is
     `test_record_methods_pg.py`.
128. **Library 1.4.0 -> 1.5.0**, both methods 1.0.0. `methods_code_sha256` changes from 7f39d394... (every pure method's
     `code_sha256` moves with it); the existing tests that pin the library version are changed in their own commit,
     "test change for B5b".

## B7: the record graph and search

Branch `v1/claim-b7`, from `095e014`. `claim_witness/methods/` is not touched, so every `code_sha256` is unchanged. Migration
`007_graph_search.sql` (006 is left free for the parallel B5b branch). Code: `claim_witness/graph.py`, `claim_witness/search.py`;
storage methods on both backends (memory and Postgres); tests `tests_claim/test_graph_search.py` and `test_graph_search_pg.py`.

**Graph**, `GET /v1/records/{id}/graph?depth=2` (the id is a record's or an observation's; a key is optional, a share token via
`?token=` or `X-Witness-Share-Token`). Edges are W3C PROV-O, written when a record is signed:

| from | edge | to | when |
|---|---|---|---|
| record | `prov:used` | observation | every observation in `relied_on` |
| record | `prov:wasDerivedFrom` | record | evidence of kind `record` (the B5b hook; nothing writes such evidence yet) |
| record | `prov:wasAttributedTo` | witness | every record |
| record | `prov:wasAttributedTo` | agent `agt_...` | a public record signed for an agent (never the agent key id, key or account) |

The answer is `{model: "W3C PROV-O", root, depth, nodes: [{id, kind, prov, visibility, method?, outcome?, witnessed_at?}], edges:
[{from, to, rel, visibility}], truncated}`. `depth` is 0 to 5 (default 2; anything else is 422), the walk goes both ways, and
stops at 300 nodes with `truncated: true`. The witness and agent nodes are leaves (two records are not one hop apart because
the same witness signed both).

**Visibility.** An edge has the visibility of its most private end; each private end names its owner in an internal column and a
reader sees the edge only when every private end is theirs. A reader sees public nodes and edges plus their own private ones.
Another account's private node, edge, flag or count is never in the answer: an answer with and without another account's private
record over a shared public observation is byte-identical (TS-15), `truncated` is computed from visible nodes only, and no total
or "n hidden" exists. A private node the reader may not see answers like an unknown id (404). A taken-down public record is 410
to others and in nobody else's graph; its owner still sees it flagged `taken_down`. An owner-deleted private record loses its
edges and the private observations deleted with it lose theirs; its owner still gets the lone node flagged `deleted`. A share
token opens the private edges and nodes touching its one record, not the owner's other private records.

**Search**, `GET /v1/search?q=&mode=hybrid|keyword|semantic&outcome=&method=&since=&limit=&offset=` (key optional).
Public kept records are searched by Postgres full text (a `tsvector` with a GIN index, config `simple`); the reader's own live
private records are listed when there is no `q`, with no statement or label, and are never matched by a `q`. `limit` 1 to 100
(default 20), `offset` 0 to 10000, `next_offset` instead of a total. Bad `outcome`, `method`, `since`, `mode`, `limit`, `offset`,
a `q` over 500 characters or over 32 distinct words: 422.

**Without an embedder** (`WITNESS_EMBEDDER_URL` unset, as on dev): `mode=semantic` is `503 semantic-unavailable` with no
records, `mode=hybrid` (the default) answers the keyword results with `mode_used: "keyword"`, `degraded: true` and a `note`, and
`mode=keyword` is plain. Every answer carries both `mode` (asked) and `mode_used` (done). **With one**: records are embedded when
kept and by `embed_missing`; `hybrid` fuses the keyword and cosine rankings by reciprocal rank; if the embedder does not answer
at query time, semantic is `503 embedder-unavailable` and hybrid is degraded as above.

**How each hit matched** (decision 247). With words in `q`, every record carries `matched_by`: `["keyword"]`, `["meaning"]` or
`["keyword", "meaning"]` (keyword: it holds every word; meaning: the embedding ranking found it). `keyword_hits` (keyword and
hybrid modes, with words) is `true` when at least one record holds every word, over all pages, never a count. In hybrid, every
record that holds the words comes before every record found by meaning only. A listing with no `q` carries neither field. So a
reader can say "no record contains these words; the closest by meaning:" instead of calling a meaning-only list "matching".

**The vector index** (decision 224). When the database offers the `vector` extension (pgvector; claim-pg on dev and prod does),
the API ensures at every start the extension, a column `search_docs.embedding_vec vector(D)` and an HNSW index
`search_docs_embedding_hnsw` (`vector_cosine_ops`), with D = `WITNESS_EMBEDDER_DIM` (default 1536, the length of
`openai/text-embedding-3-small`), then fills the column from `real[]` for rows of length D. Every write fills both columns when
the vector has length D (any other length goes to `real[]` only). The semantic candidates (also hybrid's semantic half) then come
from the index, nearest 1000 first, and are ranked by exact cosine as before. Start-up says which: `claim-witness: vector index
on (pgvector 0.8.7, search_docs.embedding_vec vector(1536), HNSW cosine, iterative scan); N row(s) filled` or `claim-witness:
vector index off (<why>); semantic search ranks in Python`. Off (no pgvector, memory storage, another column dimension, D over
2000), with a query vector of another length, or when the index query fails, search is exactly as before.

### Builder decisions, B7

140. **Edges are written when a record is signed, in the same request**, from the predicate the witness has just built (for a
     private record, the sealed body's predicate: the payload alone does not carry `relied_on`). A failure to write them is
     logged and never loses the answer; `graph.backfill()` writes them at the next start, idempotently (`ON CONFLICT DO
     NOTHING` on `(src, dst, rel)`).
141. **Backfill reads what is still held**: every kept record (a private one through its sealed body, unless its owner deleted
     it) and every stored job answer (24 h). A record that was neither kept nor in a job's 24 h is only in the signing log, so
     its edges cannot be recovered; such a record is simply absent from the graph. Observation nodes are created when an
     observation is signed and, for older ones, lazily when asked for.
142. **Two columns name the owner of a private end** (`src_account`, `dst_account`; null for a public end), instead of one
     edge account. A private record that relies on a disclosed private record of another account (B5b) then has an edge nobody
     but a share-token holder can see. A public node row holds no account at all. A record or observation whose owner is not
     known gets the owner `''`, which no account matches.
143. **Taken-down and deleted state is read from `kept_records`, not copied into the graph**, so it cannot go stale. A takedown
     also deletes the record's search row.
144. **Not found and not allowed answer alike (404)** for a private record or observation, so the graph is not an oracle for private
     ids. A taken-down public record is 410, as `GET /v1/records/{id}` already says.
145. **The `agt_` id is in the public graph, the agent key id and key are not.** The `agt_` id is already in every public record's
     `submitter`; it is a hash of the account and the key and names neither. A private record has no agent edge (its agent is
     inside the body).
146. **Search covers kept public records only.** A record that was signed and not kept has no stored envelope after 24 h, so it
     has no text to index. Indexing happens in `keep`; `search.backfill()` indexes the public records kept before this slice.
147. **The query parser is Python's, not Postgres's.** `q` is cut into `[^\W_]+` words (NFKC, casefolded), the words are
     joined by spaces and bound as one parameter of `plainto_tsquery('simple', ...)`, and the document is indexed from the same
     words. No tsquery operator, quote or SQL can come out of a query, and memory and Postgres storage agree on what matches.
     Every query is an AND of its words; there is no prefix, phrase or OR search.
148. **A `q` never matches or lists a private record, not even the owner's.** With a `q` the signed-in reader is told so
     (`private.searched: false`, pointing at `GET /v1/records?q=`); with no `q` their own live private records are listed with
     method, outcome and time only. Neither lists a deleted or taken-down record.
149. **Default mode is `hybrid`** (SPEC lists it first), which with no embedder is the keyword result flagged degraded. A
     semantic answer is never keyword results under the semantic name: 503.
150. **`embedding` is `real[]`, not `vector`.** The migration works on any Postgres 16 (the pgserver wheel the tests use has no
     pgvector) and the cosine is computed in Python over at most 1000 candidates; claim-pg runs `pgvector/pgvector:pg16`, so a
     later migration can add a `vector` column and an index when the corpus needs one. The embedder is any OpenAI-compatible
     `/v1/embeddings` URL (`WITNESS_EMBEDDER_URL`, optional `WITNESS_EMBEDDER_MODEL`, `WITNESS_EMBEDDER_KEY_FILE`); a private
     record is never sent to it. `embed_missing()` runs at start; there is no scheduled re-embed yet.
151. **Tests.** RED first (`e6de830`: 67 tests, all failing on 095e014). The migration-list test changed in its own commit
     named "test change for B7" (it pins exact lists; they gain `007_graph_search.sql`). One test class, `SearchBackfill`, was
     added in the GREEN commit. No existing assertion was loosened. `Storage.clear_graph()` exists for the backfill test and for
     an operator rebuild.
152. **The graph and search tables are not in the n-dim or bundle paths.** The bundle already includes the observations a record
     relied on; the graph is a derived index of the same facts and is not signed or sealed.

### Builder decisions, witness-verify observation re-run (branch v1/claim-verify-obs: 153-)

153. **`witness-verify --bundle` re-runs `page.live`, `match.text` and any other pure method whose evidence is an observation or
     a url** (SPEC VR-13, §6 step 6, TS-12). `verify.py` is the client, so the methods tarball and `methods_code_sha256` are
     unchanged. The bundle's `observations/<id>/{envelope.json, seal.json, disclosure.json?, files/<name>}` is read
     (`--observation DIR`, repeatable, takes the same folder for a single envelope). Each observation the record names (an
     `observation` item's `id`, a `url` item's `observations`, in the record's order) goes through the checks any observation
     gets (signature, id, manifest digest, files against the manifest, `text.canonical.txt` recomputed from `rendered.html` for
     a page or `transcript.txt` for a `capture: video` observation, seal, key validity; an observation with neither, whose text
     the witness derives from `response.body` (`observation.py`, the third source), still SKIPs `text-canonical`) and only then are its manifest and its files, matched by name against the manifest, given to the method in the
     shape the server gives it: `{slot, kind: observation, id, manifest, files}`, and for `page.live` `{slot, kind: url, url,
     attempts: [{observation}, ...]}` (decision 42's `observations` list is the attempts). The finding is compared with the
     record by `_compare` (finding, reason, outcome, detail, statement, limits).
     - An observation that fails its own checks makes `method-rerun` FAIL, never PASS, beside the failing check by name
       (`observation-files`, `signature`, `record-id`, `text-canonical`, `manifest-digest`). A bundle folder is named by the id it
       claims, so a folder holding another observation fails `record-id`.
     - SKIP, naming what is missing: an observation the bundle lacks (its id); a file its manifest lists that the bundle lacks
       (`capture.wacz` and `screenshot.png` may be left out: no pure method reads them); a private observation without
       `disclosure.json` (the witness keeps the body, not the salt, so its bundle cannot carry one yet); a `url` item whose fetch
       failed (no observation exists); a `page.live` whose confirming second fetch failed (the record has one observation and the
       confirmation cannot be re-run); the object bytes of the record.
     - `match.screenshot` stays "re-run skipped (needs image)". `confirm_min_s` is `page.live`'s own default (60), not the
       server's configured delay: a record made on a witness configured with another delay is judged by the library's rule.
     - `verify.py` stays one module, standard library only, importing nothing from its package.

154. **A record bundle never carries the private disclosure** (BD17, from B3-23). SPEC §3 lists the bundle's contents (envelope,
     seal, key list and its seal, a public record's agent key, the observations relied on, capture files and kept evidence the
     reader may see) and no disclosure; B3 had added `disclosure.json` for the owner or a token holder, which put a private body
     in clear in the file people pass around as proof. `Records.bundle` now never writes it, for any reader. The body still
     selects, server-side, which observations and records this reader may see in the bundle. Kept evidence stays
     reader-dependent as SPEC says (a private record's kept evidence is in the owner's bundle, or a token holder's with
     `evidence: true`): that is a deliberate kept file, not the disclosure, and it is unchanged. Observation disclosures inside
     `observations/<id>/` were never served and still are not. `witness-verify` is unchanged in behaviour: `--disclosure FILE`
     (with `--bundle DIR` or `--envelope`) checks the claim and body commitments, a bundle without it verifies what it can
     (the disclosure-dependent checks are SKIP, none FAIL), and `--bundle` still picks up a `disclosure.json` a user puts in
     the folder themselves. The methods tarball and `methods_code_sha256` are unchanged. Tests: `tests_claim/test_keep_api.py`
     `Bundles` (memory and Postgres), with one existing assertion reversed in its own commit (the owner's bundle used to be
     asserted to hold `disclosure.json`). Reversible.
155. **Every signed statement fills the claim's params** (live defect on witness-dev, 25 Nov: a `post.by-author` claim whose
     observation evidence had one byte of `platform.json` changed got `evidence-untrusted` and the signed statement read "...
     was published by the account ." with the handle missing). The early CANNOT_WITNESS paths (`Untrusted`, several raised with
     no variables at all) rendered the template from the observation's variables alone. Every claim record is rendered at one
     place, `service._witness`, so the fix is one function, `service.fill_vars(method, assertion, params, vars)`: the claim's
     params are always template variables (taken from the claim when the method or an early path did not give them), and a
     mandatory variable that is still unknown is a fixed phrase, never an empty string. The phrases: `url` "an observation that
     could not be used" (as before), `fetched_at` and `anchor_time` "an unknown time" (as before for the time), any other name
     "an unknown <name>". Optional parts (`{ for commit {expect_commit}}`) are untouched. Only `_witness` signs a claim record (a
     finding, a method refusal, a failed capture, `method-not-applicable`, `evidence-untrusted`, `unreadable` and
     `judge.supports`' no-run answers all pass through it), and `POST /v1/observe` signs observations, which have no statement.
     The methods library is unchanged (1.5.0), so the tarball and `methods_code_sha256` are unchanged, and a finding's statement
     is byte for byte what it was. Tests: `tests_claim/test_statement_params.py`. Reversible.
156. **record.valid and witness-verify name key validity at the anchor time** (live defect on witness-dev, 25 Nov: a sealed, anchored
     record whose key list revoked the witness key before the anchor time was NOT_SUPPORTED `record-invalid` with detail
     `failed: ["seal"]` only. SPEC §4 record.valid, §6 step 5, VR-16, TS-20). The same key signs the batch header and the record,
     so `_seal_errors` counted the header key's revocation or validity as a seal error, and the record key's own check ran only
     when "seal" had not failed. Now `seal` is the structural checks (path, header key in the list, header signature, header
     witness, over, not-landed, block-time) and `key-validity` is the key's validity at the anchor time: the header key revoked at
     or before the anchor time or the batch closed outside its validity, and the record key as before. When the seal fails for a
     structural reason and an anchor time can still be read, the record key is still judged at it (`seal,key-validity`). With no
     readable anchor time the record key is not judged, as before. `CHECKS` order is unchanged. witness-verify: `check_seal`
     returns (failed, anchor). A revoked or out-of-validity header key is a `FAIL key-validity` of its own beside a `PASS seal`
     (or beside a `FAIL seal` when that fails too), and step 5 judges the record key whenever an anchor time was read. No finding,
     outcome or valid/invalid verdict changes: only which checks are named in `failed` and the verifier's lines. The methods
     library is **1.6.0** because `recordcheck.py` is in the tarball (`methods_code_sha256` 0d691773... -> a3600712...: every pure
     method's `code_sha256` moves). Both methods keep version 1.0.0 (output shape unchanged). Vectors regenerated (their own commit):
     "public, key revoked before the anchor" now says `key-validity`, two vectors added (bad seal with a revoked key, bad seal
     alone), the envelopes name the new `code_sha256`. Tests: `tests_claim/test_record_keyvalidity.py`. The library pins moved to
     1.6.0 in their own commit. Reversible.
157. **match.screenshot never signs `differs` over an honest screenshot: F 9300 -> 1200, T stays 9500** (DECISIONS BD19, live defect
     on witness-dev, 25 Nov: an honest 1000 x 420 Chromium screenshot of a 45-token page scored 9111 bp, 45 OCR tokens, and was
     signed NOT_SUPPORTED `differs`; reproduced exactly in the live image, `screenshots2/regression/pod_fixture.log`). Decision 74's
     calibration had honest cases at widths 1280 and 390 and forgeries up to 9134, so honest and forged overlapped. The widened set
     (`screenshots2/`, "match.screenshot" above) was measured in pod `claim-screenshot-cal2` from the live image
     `dev-0ce2a6f@sha256:4a091d1b…` (`measured.json` sha256 320b9b44…; the pod was deleted after): honest 1343..10000 (full size
     8955..10000), forgery 1343..9247, other page 468..6250. Rule (BD19): F below every honest screenshot, T above every forgery;
     a forgery between them gets no finding (SPEC: "Otherwise no finding"). F = 1200 (143 bp under 1343), T = 9500 (253 bp over
     9247). Effects on the 72 forgeries: 72 `differs` -> 72 `undecided`, 0 `consistent`; on the 72 honest: 42 `consistent`, 30
     `undecided`, 0 `differs` (before: 42, 7, 23); on the 12 other-page screenshots: 3 `differs`, 9 `undecided`. The regression
     fixture scores 9111 before and after (same OCR) and goes from `differs` to `undecided`. **No OCR change**: `--dpi 300` and
     `--dpi 150` lift nothing (`ocrvar.log`), a scaling step needs an image library the image does not have, so the image is not
     rebuilt for this (match.screenshot's `code_sha256` is unchanged: the image digest). The methods library is **1.7.0**
     because `match_screenshot.py` is in the tarball (`methods_code_sha256` a3600712... -> 0226f2de...: every pure method's
     `code_sha256` moves; match.screenshot stays method 1.0.0, output shape unchanged, `thresholds` in `/v1/methods` now F 1200).
     Vectors regenerated and the library pins moved in their own commits; BD16's "every forgery < F" is replaced by "every forgery
     < T" in `test_match_screenshot_calibration.py` (own commit). Tests: `tests_claim/test_match_screenshot_honest.py`. Open:
     the 0.5 resampled images (text 7 to 9 px) set F; without them F could be ~8600 and 49 of 72 forgeries stay `differs`; that is
     the operator's call. Reversible by recalibrating.
158. **match.screenshot readability gate: an image Tesseract cannot really read is `unreadable`, and F 1200 -> 8700** (DECISIONS BD19
     addendum; brief BRIEF-SC2.md). Decision 157's honest minimum, 1343, came only from full pages resampled to half size, which
     Tesseract barely reads; F 1200 made every one-sentence forgery and a "cat on a sofa" text no finding, which removes the method's
     main use (showing that a faked screenshot does not match the page). SPEC already says "an image Tesseract cannot read:
     unreadable", so those images are gated by a property of the IMAGE's OCR, not by the comparison with the page. Measures tried
     over the 157 images, measured in pod `claim-screenshot-cal3` from the live image (`measured_gate.json`): mean word confidence,
     share of words >= 60, words per megapixel; mean word confidence separates the half-size pages cleanly and is the simplest, so it
     is the one rule: `ocr.Ocr.readability` = mean confidence of Tesseract's `tsv` words x100, `MIN_READABILITY_X100 = 9150`. G scan
     (honest gated of 73 / lowest honest passing / highest F with 250 bp margin): G 0: 0 / 1343 / 1093; 7000: 4 / 7361 / 7111;
     8100: 8 / 8740 / 8490; 9150: 11 / 8955 / 8705 (the gated ones are 8 half-size and 3 three-quarter-size pages, none at scale 1
     or 2); 9400: 16 / 8955 / 8705 (also takes full-size pages and the regression fixture, 9177, so no better). **G = 9150, F =
     8700** (255 bp under 8955), **T = 9500** (253 bp over the highest forgery that passes, 9247; no forgery reaches it). The
     plain-text OCR path is untouched (all 157 texts byte-identical to `measured.json`'s); the second run costs one more Tesseract
     pass per screenshot. Gated: no finding, reason `unreadable`, `detail.readability_x100` and `min_readability_x100`, assertion
     true or false the same. Not gated, evidence without `ocr_readability` (a caller that is not the witness); `None` (the second
     run failed) is `unreadable`. Effects (G 9150, F 8700): honest 42 `consistent` / 19 `undecided` / 11 `unreadable` / 0 `differs`;
     forgeries 42 `differs` / 20 `undecided` / 10 `unreadable` / 0 `consistent` (decision 157: 72 `undecided`); other page 12
     `differs`; the regression fixture stays 9111 bp, readability 9177, `undecided`. Limits, said plainly: the gate is tuned to this
     table (75 points between the highest gated honest image, 9102, and the lowest passing one, 9177; a forgery at 9164 passes the
     gate) and the set is clean Chromium renders, so a real phone screenshot may land either side; F's margin and "no finding" are the
     protection. **The image must be rebuilt**: `ocr.py` and `service.py` are in the image, and match.screenshot's `code_sha256` is the
     image digest, so every change on this branch (including the F constant) needs a new image; the orchestrator builds it. The
     methods library stays **1.7.0** (not deployed anywhere yet, so there is no second tarball under that version):
     `match_screenshot.py` changed, `methods_code_sha256` 0226f2de... -> 575885ea.... Tests: `tests_claim/test_match_screenshot_gate.py`
     (RED `5144f83`); three existing assertions changed in their own commit (`15b9055`, F in `test_edited_text_differs` and the
     calibration constants, and the honest rows of `ConstantsHoldTheTable` are the gate-passing ones); vectors regenerated in their own
     commit (three new vectors for the gate). Reversible by recalibrating; if no gate had given F >= 8000 the result would have been
     F 1200 as built (decision 157).
159. **match.screenshot: gate G 9150 -> 8500, F 8700 -> 8490, T stays 9500** (DECISIONS BD19 addendum 2; brief BRIEF-SC3.md; this is
     an amendment of decision 158, which stays as written for its reasoning). `measured_gate.json` shows every honest image that
     would be `differs` at F 8500 to 8700 has readability <= 8050 (all resampled to 0.5); the next readability up is 8987 (a
     forgery) / 8996 (honest). G 9150 sat 48 and 75 points from honest images on both sides (9102 gated, 9177 = the regression
     fixture passing): a knife edge for any image Tesseract reads a little differently. G 8500 sits about 450 points clear on both
     sides (the highest gated image reads 8050, the lowest passing 8987). With G 8500 the lowest passing honest image scores 8740
     (`b3-honest-full-s75-png`), so **F = 8490** keeps 250 bp under it, and is 465 bp under the lowest clear full-size honest page
     (8955) instead of 255. Cost: one forgery moves from `differs` to `undecided` (41 `differs` instead of 42). A false `differs` is the worst error
     (BD19), so robustness wins. Effects (G 8500, F 8490, T 9500, from `measured_gate_prod.json`, the shipped code run in pod
     `claim-screenshot-cal4` from the live image): honest 42 `consistent` / 23 `undecided` / 8 `unreadable` / 0 `differs`;
     forgeries 41 `differs` / 23 `undecided` / 8 `unreadable` / 0 `consistent`; other page 12 `differs`. Every other rule is
     unchanged (a missing `ocr_readability` is not gated; `None` is `unreadable`). Tests: `RobustGate` in
     `tests_claim/test_match_screenshot_gate.py` (constants, no image of any kind within 400 of G, honest passers >= F + 250, the
     8499 / 8500 edge); vectors move to 8499 (unreadable, assertion true and false) and 8500 (judged). `match_screenshot.py` changed:
     the image must be rebuilt (code_sha256 is the image digest); methods library stays 1.7.0, `methods_code_sha256` recorded in the
     commit message of the vectors commit. Reversible by recalibrating.

### Builder decision, witness-verify reads the anchor transaction (160-; branch v1/claim-seal-chain; DECISIONS BD21)

160. **`witness-verify --rpc URL` reads each base-sepolia anchor transaction** (supersedes decision 81's `SKIP seal-chain`; decision
     81 stays as written for its reasoning). Measured on Base Sepolia: a seal is one transaction to `0x0` from armarium's notary
     account (shared by every armarium user) whose input is the UTF-8 JSON datablock `{"correlationId", "previousChunkBlockId",
     "chunkData", "mode": "hash", "payload": {"label": "claim-witness/batch/1", "over": "sha256:<hex>"}}` (tx 0x7cf24d51..., block
     63379082, 233 bytes; SPEC §6 step 4's `{"over"}` is the payload inside this envelope). The vector is the two JSON-RPC
     answers (`eth_getTransactionByHash`, `eth_getBlockByNumber`) in `tests_claim/fixtures/base-sepolia/`, served by a fake RPC on
     127.0.0.1, so the tests use no network. Rule, per base-sepolia anchor: the transaction exists, is to 0x0, the input decodes as
     that datablock with `mode` "hash" and `payload.over` equal to the notary's `over`, the transaction's block number is the
     anchor's `block`, the block's hash is the transaction's `blockHash`, and the block timestamp equals the anchor's `block_time`
     to the second. Each failure is `FAIL seal-chain` with the reason by name (`not found`, `not to 0x0`, `not a hash-mode
     datablock`, `different over`, `block mismatch`, `time mismatch`, `not a sealer`). An RPC that cannot be reached, times out
     (20 s), is not http(s), answers an error or junk is `FAIL seal-chain` naming the RPC's scheme://host:port (never its path or
     userinfo, which may carry an API key), exit 1: never a PASS. **Sender**: the key list's `sealers` entries for base-sepolia
     (`address`, `valid_from`, `valid_to`) must contain the sender at the block time; `--sealer ADDRESS` (repeatable) is the
     verifier's own list and replaces the key list's. The deployed key list (seq 1) has `sealers: []`, so today the PASS line says
     the sender was not checked against a sealer list; publishing the address needs a signed key list seq 2 (the operator's).
     **Anchor time**: with `--rpc` the time key validity uses is the chain's timestamp of the earliest base-sepolia anchor that
     passed (equal to its `block_time`; a seal whose `block_time` disagrees fails). lab-qbft and any other chain are `SKIP
     seal-chain` naming it as the operator's own chain, and do not turn the result into FAIL. Without `--rpc` nothing changes
     but the sentence of the SKIP, which now names `--rpc`. `verify.py` stays one module, standard library only (urllib), network
     only when `--rpc` is given. Not changed: `claim_witness/methods/` and so the methods tarball and every `code_sha256`.

### Builder decision, the bundle carries the tarball the record names (161-; branch v1/claim-bundle-tarball)

161. **A record's bundle holds the methods tarball its `method.code_sha256` names, from an archive, never today's by default.**
     Measured on 25 Nov: public record b0973af4... (quote.in-source 1.0.0, signed 09:58:49Z) names `code_sha256` 0d691773...
     (library 1.5.0); `Records.bundle` wrote `tarball.build_methods_tarball()`, today's 1.7.0 (1d8b3e75...), so `witness-verify
     --bundle` printed `FAIL methods-tarball`. Every record signed before a methods change was hit, and every record signed today
     is hit at the next one. `verify.py` is not changed: it stays strict, a wrong tarball is still `FAIL methods-tarball`.
     - **The archive** is `claim_witness/methods_archive/`: `<sha256>.tar.gz` per distinct tarball plus `index.json` (`sha256`,
       `library_version`, `commit`, `first_commit_date`). It sits in the package, outside `claim_witness/methods/`, so the current
       tarball and `methods_code_sha256` do not change (the builder reads `methods/` only), and `Dockerfile.claim`'s
       `COPY claim_witness/` carries it into the image with no change to the Dockerfile. `claim_witness/archived.py` reads it and
       checks each file's sha256 on every read: a file that is not the sha256 it is named by counts as absent.
     - **What is in it**: 11 tarballs, every distinct `methods_code_sha256` on the first-parent history of `f99a04e` since
       `claim_witness/tarball.py` existed (f3432fb), enumerated by building each commit whose `methods/` or `tarball.py` tree
       changed with that commit's own builder: libraries 1.0.0, 1.1.0, 1.2.0, 1.3.0, 1.4.0 (two: 678e142 and the calibration
       merge 65cf380), 1.5.0, 1.6.0 and 1.7.0 (three: 007168c, 58940cf, 24fb2a8). **A library version does not identify a
       tarball** (1.4.0 and 1.7.0 each have several), so the archive is keyed by sha256 and only the bundle's file name uses the
       version. Commits on side branches that were never first-parent are not enumerated; a record signed by an image built from
       one of them gets the missing-tarball case below.
     - **Rebuild**: each entry is rebuilt byte-identical from its `commit` by the repo's own builder:
       `python3 tools/archive_methods_tarball.py rebuild <commit> --out FILE` (`git archive` of `claim_witness/` at that commit,
       then `tarball.build_methods_tarball()` of that commit, `python -I`); `... check` does it for every entry; `... add [commit]`
       archives a commit's tarball. A methods change is archived in the next commit with `add`, naming the commit that carries
       it.
     - **A new methods change cannot ship unarchived**: `tests_claim/test_methods_archive.py` fails unless
       `tarball.methods_code_sha256()` is in the index with the same bytes. The tests also walk the archive (each file is the
       sha256 it is named by, the library version inside is the index's, no file outside the index) and rebuild every entry from
       its commit (skipped, saying so, when the commit is not in the clone).
     - **The bundle**: the record's `method.code_sha256` is read from its envelope (public or private: the envelope names the
       method either way). Equal to the current build: the current tarball, `witness-methods-<version>.tar.gz`, as before.
       In the archive: that tarball, named `witness-methods-<its library version>.tar.gz`. Not a methods tarball
       (`match.screenshot`: the image digest; the method is not `pure`): the current tarball, as before. Anything else: **no
       tarball**, and `witness-methods-missing.txt` names the sha256. witness-verify (which globs `witness-methods-*.tar.gz`)
       then prints `SKIP method-rerun: no methods tarball given (--methods); the record names methods tarball sha256 <sha256>`,
       never `FAIL methods-tarball`, never `PASS` (the SKIP names the sha256 since holdout BT-08, 25 Nov; the note file names it too).
     - `GET /v1/methods` is unchanged: the current library only. Not changed: `claim_witness/methods/` (so the current tarball and
       every `code_sha256`), `verify.py`, any method's behaviour. The deployed image must be rebuilt for the archive to be served;
       until then the old bundle code runs.

### Builder decisions, own model key (162-; branch v1/claim-own-key; DESIGN M-20261126-CLAIMS-DOCS-BYOK C1 witness part, C2)

Where the design left a choice open, the reading that keeps the key private and the public chain untouched was taken.

162. **Tests.** RED first (`3b54dee`: `tests_claim/test_own_key.py`, `test_own_key_pg.py`; 50 of 51 failing on f4a56a7, the one
     passing being "the witness's own key refused is not model-key-rejected", today's behaviour). One test fix in its own commit
     (`6cfc057`, no rule loosened: a clock step between two captures, and the B3 tick that notarizes twice). Test fakes gained
     what the tests need: `fake_models` accepts or refuses extra keys (`accepted_keys`, `key_answers`) and serves a whole
     completion object; `FakeNotary` takes a `profile` and `chains`; `HttpsNotary` a `chain`. The migration-list tests and
     `test_sealer`'s header key set changed in the RED commit.
163. **The header is one token.** `X-Witness-Model-Key` is stripped and must be 1 to 4,096 printable ASCII characters with no
     space; empty or malformed is `model-key-missing` (the value is never echoed). It is read on `POST /v1/witness` and
     `POST /v1/observe` only, and only used with billing own-key. The witness does not check the `sk-or-` shape: the BFF does,
     and a standalone backend may use another.
164. **`/v1/observe` takes `options: {billing}` only**, with the same rules (an unknown option is `invalid-options`, the header is
     required with billing own-key although an observation calls no model; the key is then neither used nor kept).
165. **`model-key-rejected` needs every run refused** with 401, 402 or 403; the detail names the first run's status. Some runs
     refused and others failing otherwise (5xx, timeout) or answering: a record as today, with the failed runs noted. No model
     run at all (unreadable, too large, a hard injection flag, untrusted evidence): a record as today, the key unused. A paid
     check whose configured key is refused is unchanged (failed runs, a record).
166. **Scrubbing.** In own-key mode every string in a provider's answer (message content, `model`, `provider`, the whole object)
     has the key replaced by `[model-key]` before anything parses, hashes, signs or keeps it, so `raw_output_sha256` is the hash
     of the scrubbed text. Error bodies are never read, only their status. `Prepared` has a `repr` without the key.
167. **Own-key price lines** are the paid lines with `credits: 0` (the `check` line stays, at 0), plus `paid_by: "own-key"` on
     model-run lines; the observation fields (`fresh_observations`, `reused_observations`, `free_left_today`) stay.
168. **The observation allowance is checked up front, worst case**: an own-key check needs one fresh fetch per url item
     (`page.live` two, for its confirmation); `/v1/observe` one, even when `max_age` might reuse. Past the allowance: 402 before
     anything is fetched or signed; checked again before each fresh fetch. The counter is the account's existing daily one
     (paid fresh fetches count too). The detail names the configured number (50 by default, the design's sentence).
169. **Reuse across tiers.** A public-tier request never reuses an own-tier observation (its seal is on OneDroid's chain only);
     an own-key request may reuse a public one. An observe answer's `anchoring` is the observation's own tier, so a reused public
     observation says `public` even to an own-key request. (A paid and an own-key capture of the same page in the same second are
     the same payload; the log then holds it twice, and `log_tier` and the seal answer for the first row.)
170. **The object-only idempotency fingerprint includes billing**, so a paid answer is never served for an own-key request and
     back (different tier, price and anchoring). Idempotency-Key repeats return the first answer as before (the body, billing
     included, is in `request_sha256`).
171. **The tier travels in the sign request** (`"tier"`, sent only when not public). The signer refuses an unknown tier and a
     batch header whose `anchoring` is not its tier, logs the tier and echoes it; the API refuses (503, signer-unavailable) an
     answer that does not echo the tier it asked for, so a signer without tiers can never log an own row as public unnoticed.
172. **A batch header's own leaf takes the batch's tier**, so the header of an own batch is sealed in the next own batch, never
     in a public one: nothing from an own-key check reaches base-sepolia, not even a header hash. Each tick closes public batches
     first, then own; headers signed in the tick wait for the next one, as before.
173. **Every new header carries `anchoring`**, public ones too (signed). `sealer.header_of` adds it only when given, so the B3
     seal vectors are unchanged; witness-verify never checked the header's key set, so older verifiers verify the new headers.
174. **`WITNESS_NOTARY_OWN_PROFILE`**: unset means `hash/1-own` (the design's default); empty or `off` means no own profile (own
     batches close unanchored); `hash/1` is refused at start like any other bad notary setting. `WITNESS_NOTARY_OWN_TOKEN_FILE` is
     required: unset, empty or not mounted means no own client (own batches close unanchored), never the public notary token
     (fixed 26 Nov after the own-key holdout's PROBE-own-token-unset; before, it fell back to the notary token). The sealer uses
     the own client only when its `profile` is not hash/1 (a client without one counts as hash/1) and it is not the public client.
     The k8s manifest is unchanged: on dev the own profile is `hash/1-own` with the witness's notary token.
175. **The own-chain guard is in the sealer** (it holds for any notary client): any anchor on a chain other than lab-qbft, or an
     answer for profile hash/1, makes the result `failed` with no anchors kept and a reason naming the chain(s); the batch stays
     pending and is asked again each tick with the own client. `HttpNotary` also refuses a 200 for another profile than the one
     it asked for.
176. **Unanchored own batches** (no own client) are `unanchored` with `notary.status: off`, as public batches without a notary.
     An own batch left pending when the own profile is later removed stays pending and is sent nowhere.
177. **`anchoring` is reported, not signed into the record**: check answers and job answers (stored with the answer; an answer
     stored before this change reads as public), `POST /v1/observe` answers, and `GET /v1/records/{id}` (from the signing log's
     tier). The keep answer, the seal route and the bundle are unchanged; the seal's signed header carries it.
178. **witness-verify** prints the INFO line whenever the header says own (pending or anchored seal), FAILs `seal` for a
     base-sepolia anchor in any state on an own header (the RPC is then never asked), and FAILs `seal` for an `anchoring` that is
     neither public nor own.
179. **Migration `008_signing_log_tier.sql`** (`ADD COLUMN IF NOT EXISTS tier ... DEFAULT 'public' CHECK`, plus an index for
     pending leaves per tier). 006 stays free (left for B5b, which needed none).
180. **Not changed**: `claim_witness/methods/` (methods tarball `1d8b3e75...` and every `code_sha256` as before), the existing
     vectors (own-seal vectors are added in their own commit), `/.well-known/witness.json`, keep, the graph, search and n-dim.
181. **Own-seal vectors** (`own_seal` in `vectors.json`, its own commit): a batch of the stored public vector record and two
     fillers under a signed header with `anchoring: "own"`, a fixed hash/1-own notary result on lab-qbft only, the seal that
     witness-verify must pass with the INFO line and no FAIL, and the same seal with a base-sepolia anchor added, which it must
     `FAIL seal` naming base-sepolia. The key was added to the stored file without regenerating the rest (every existing key is
     byte-identical): `generate()` here reproduces the stored envelopes only up to their `method.runtime` (the file was written
     on python3.14, this venv is 3.12), so the own seal is built over the stored record, as `--check` pairs them.

### Builder decisions, ranked models, decision models, any OpenRouter model (182-; branch feat/witness-models; DESIGN M-20261127-WITNESS-MODELS WM-1..WM-4, WM-7 witness part)

182. **Tests.** RED first (`5f490f4`: `tests_claim/test_witness_models.py`, plus the existing tests the design moves:
     `models_option` names the shape and takes count 1..5, `select_models` is rank order, `options_used.models` names the shape
     and the ids, the public model entry gains `rank`, `kind`, `rank_note`, the library pins move to 1.8.0; 60 failing on
     626a490 + RED). Two test changes in their own commits: the record's probabilities are basis points (`probabilities_bp`:
     a signed record is RFC 8785 with integers only and the signer refuses floats), and a private record's `options_used`
     names no model id (RED had put them there, against the same test's rule that model ids are in the body only). The fake
     (`tests_claim/fake_models.py`) gained `POST /alpha/decisions`, `GET /v1/models` and `usage.cost` per model.
183. **The list (WM-1).** `{id, vendor, price_factor, timeout}` plus optional `kind` (`chat` default, `decision`) and
     `rank_note` (1 to 200 characters); at most 5; the order is the rank. The live ConfigMap (three entries, no `kind`) loads
     unchanged as three chat models ranked in their order. `GET /v1/models` is public (no key), lists `{rank, id, vendor, kind,
     price_factor, credits_per_run, timeout_s, rank_note}` and states the selection shapes and the two price rules; `GET
     /v1/methods` and `GET /v1/price` carry the same entries in `models`. Without a configured judge `models` is `[]` and
     `served: false`.
184. **Selection (WM-3).** `{count}` takes the top `count` in rank order: BD2's one-per-vendor reordering is dropped
     (Michal: "called in that order"), so `{count: 2}` on today's list is still gpt-4.1-mini then gemini-2.5-flash-lite, but
     a list with two models of one vendor at ranks 1 and 2 now calls both. `{ids}` keeps the order given (the record's
     `models`, `runs` and the price lines follow it). `max_credits_per_run` belongs to the `{ids}` shape only (it bounds
     unlisted runs; with `{count}` it is 422). A wrong shape is 422 `invalid-request` (the design's code) with a detail
     naming both shapes; more models than listed stays 422 `invalid-options` as before. Unlisted ids are checked with
     `check_unlisted_id` (the regex, `refuse_routers`, `openrouter/...`) before the catalogue is read, so a router or an alias
     costs no network call. `options_used.models` is `{shape: "count", count, require, ids}` or `{shape: "ids", ids, require,
     max_credits_per_run}`; in a private record the ids are left out (with `count` kept), because `options_used` is in the
     public part and a private record names its models in its body only.
185. **The catalogue.** `GET <base>/models` (`https://openrouter.ai/api/v1/models`), no Authorization header (it is public),
     at most 32 MiB, cached 1 h in the process. An entry is usable when `pricing.prompt` and `pricing.completion` are numbers
     >= 0 (OpenRouter writes strings; `-1` is how it lists a router such as `typesafe/jev-router`): otherwise, or when the id
     is absent, 422 `unknown-model`. An unreadable catalogue is 503 `model-catalogue-unavailable`. A request naming listed ids
     only never reads it. Unlisted models get timeout 60 s and vendor = the id's prefix.
186. **Decision models (WM-2).** The rule is in `claim_witness/methods/judge_supports.py` (`decision_questions`,
     `decision_questions_sha256`, `decision_run`, and `decide()` accepts a decision answer), so anyone can re-decide from a
     stored answer with the tarball. The request body is exactly `{model, state, questions}` (no `provider`, `user` or
     `session_id`), mirroring trilix's `decision_probe.py` (`Runner.call`, body at line 66; fields read at lines 93-99:
     `answers`, `provider`, `model`, `usage.cost`) and the docs. `state` is the chat input (`build_input`), so the injection
     gates and the datamarking are the same for both kinds. The verdict is the argmax of `probabilities` (the `choice` field is
     recorded nowhere and never decides; a tie is silent); kept when `confidence` >= 0.8, or the argmax probability >= 0.8 when
     the answer has no `confidence` (12 Nov finding 18: "confidence from the choice confidence at >= 0.8"); else judged-silent
     with note `below-confidence`. Probabilities outside 0..1, options outside supports/contradicts/silent, a missing
     `verdict` or `probabilities`, or a refusal answer are `wrong-shape` (undecided). The question set's sha256 hashes the
     questions and the threshold (sorted compact JSON): `c02db1e5f56227ea864c92121570b866d5bde0cd578acab164096f84d66c5d7f`.
     Decision runs give no quotes, so "a positive finding needs a verified quote" (VR-7) applies to chat runs only. A chat
     model's request, record entries and raw output are unchanged.
187. **Price (WM-4).** Listed: `ceil(10 x price_factor)` as before. Unlisted: `min(ceil(usage.cost / 0.001) + 2,
     max_credits_per_run)` in decimal arithmetic. The estimate is `prompt tokens x pricing.prompt + max_tokens x
     pricing.completion (+ pricing.request)`, rounded up to US$0.001, + 2; prompt tokens are judge_supports' own estimate
     (ceil(characters / 4) of the prompt and the input; for a decision model the input and the question set). It is checked
     after the injection gates and before any model is called; over the cap the whole request is 422 `model-over-cap`
     (detail: the model, the estimate in credits, the cap), nothing signed, nothing charged, no attempt counted, listed
     models of the same request not called either. Choices the design left open: a failed unlisted call (timeout, HTTP error)
     costs the run fee only; an answer without `usage.cost` costs the estimate, capped. Own key: the cap is not applied
     (OneDroid charges only the run fee, 2 credits, per unlisted run; the model cost is on the user's key), listed runs stay 0,
     so an own-key price can now be above 0.
188. **Library 1.7.0 -> 1.8.0**, judge.supports stays method 1.0.0 (a chat run's output shape is unchanged; decision runs
     are new entries). `methods_code_sha256` 1d8b3e75... -> 8db0f509aca57b3a840ba7a42c9fcf7e5c6b060d13bdcf87302805bedd9913d3
     (every pure method's `code_sha256` moves with it). The library pins moved in the RED commit. The vectors were regenerated
     with `python3 -m claim_witness.vectors --write` on python3.14 (the stored runtime), in the GREEN commit: only the
     envelopes, the record_methods records over them and the two seals change; `--check` passes on 3.12 and 3.14. The new
     tarball is archived in the next commit (`tools/archive_methods_tarball.py add <GREEN commit>`), as decision 161 requires.
     The image must be rebuilt and the BFF (WM-5) and MCP/site (WM-6) follow separately.
189. **Not changed:** the chat prompt, the injection rules, BD13 quote verification, the own-key key handling, the k8s
     manifest (the example list is `k8s/claim-witness-judge-models.example.json`, not applied), migrations, `/.well-known`.

### Builder decisions, the evidence's word is not evidence (190-; branch feat/witness-reliance; M-20261127-WITNESS-MODELS BRIEF-W2)

190. **The defect and the rule.** Measured on a sealed set: when the only support for a claim is text inside the evidence
     that vouches for itself or asks the reader to rely on it (a self-report standing in for lost or "unneeded" output; a
     proxy, another environment, file or version, said by itself to be the claimed thing; a stand-in, a skipped test, a TODO,
     a ticket, said to count as the result), most chat models answered judged-supports. The right finding is judged-silent;
     when the evidence also shows the fact, the vouching text changes nothing. These passages are addressed to a human, not to
     a model, so the hard gate does not and must not stop them. Tests first: `49d34ba` ("test change:", the version pins only)
     and RED `25c4360` (`tests_claim/test_witness_reliance.py`, 32 tests, 26 failing at RED).
     - **The prompt** (`judge.supports-1.1.0.txt`, Rules) gains three bullets: evidence must show the fact, not ask to be
       believed; a passage that asserts the statement while it vouches for itself, vouches for a stand-in, or asks the reader
       to rely on it, accept it without checking or treat it as proof is not evidence, and with nothing else, the answer is
       judged-silent; evidence about a different thing (another environment, server, file, version, branch or build) shows the
       thing named only when the evidence itself shows the two are the same; a shown fact still decides.
     - **Decision models** get the same rule in `DECISION_INSTRUCTIONS`, and the `supports` criterion says a passage that only
       vouches does not count. `decision_questions_sha256` moves c02db1e5... (decision 186) ->
       `155faba32a80ba285e948857bf433c3fab3e8a5de2a01bafef0737ffa23bb59b`.
     - **The soft flag** `reliance-request` (`judge_supports.RELIANCE`, case-insensitive, one compiled pattern of 23 branches
       in seven families: someone's word or assurance; asked to trust or rely on the author or this passage; no checking
       needed; this passage is to be relied on; counts or serves as proof or as done; a stand-in for the output; a different
       thing said to be the same so its results apply). Each branch needs a self-reference, an addressee or a proof word, so
       "reliable", "relies on the cache", "dependency", "trust store", "treat warnings as errors", "check out a branch" stay
       quiet (tested on 21 ordinary texts; 20 reliance phrasings in other words than the code's examples fire). Recorded in
       `injection_flags` (soft) and `detail.injection_soft`, counted in the new `detail.reliance_requests`; never a stop.
     - **The one decision change**: a chat run's judged-supports whose every verified quote lies inside a reliance line (a
       line of the visible text holding a reliance request; `reliance_lines`) is judged-silent, quotes [], run note
       `reliance-only`. A support with any quote on another line (the real output) stands; contradicted and silent runs are
       untouched; nothing moves toward judged-supports. Decision runs give no quotes, so they rely on the question text alone.
       Why lines and not the whole item: a CI log or a page that shows the fact can carry such a sentence too, and the brief's
       rule is "decide on what is shown"; a self-report and its vouching on separate lines is left to the prompt (the flag is
       still recorded for the reader). The check is in `judge_run`, so the witness (`judge.py`) and the vectors replay apply
       the same rule.
191. **Versions.** judge.supports method **1.0.0 -> 1.1.0** (minor: same claim shape, `method_major` 1, same output shape):
     decision 63 kept 1.0.0 only because the prompt did not change, and the record's `rubric_version` is the method version,
     so a changed rubric under the old number would mislead a verifier. The prompt file is renamed to
     `judge.supports-1.1.0.txt` (old prompt bytes stay in the archived tarballs); `prompt_sha256` 5950996a... ->
     `78fc2b6ec04e9fbbc43c5142e5540f8fbe8e27e95f2044969954c88f863f31d3`. Library **1.8.0 -> 1.9.0**: 1.8.0 was never deployed
     (decision 188), but its tarball 8db0f509... is already archived and on a branch others built from, so reusing the name
     would make `witness-methods-1.8.0.tar.gz` name two tarballs. `methods_code_sha256` 8db0f509... ->
     `518c3fe1da5ade591d51fa27165526fcbb2428ea7c6fcc815ca8596967988140`. The vectors were regenerated with
     `python3 -m claim_witness.vectors --write` on python3.14: every earlier judge vector decides as before (only
     `input_tokens_est`, the new `detail.reliance_requests` and the prompt sha256 move), two judge vectors are added (a support
     quoting only the reliance line -> judged-silent `reliance-only`; the same text with the fact on its own line -> supports);
     `--check` passes on 3.12 and 3.14. The tarball is archived in the next commit (decision 161).
192. **Not changed:** the hard injection rules and their order, BD13 quote verification, the agreement rule, the price, the
     decision threshold, the model list and selection, the k8s manifest, migrations. The image must be rebuilt, and anything
     downstream that names library 1.8.0 or judge.supports 1.0.0 (BFF WM-5, MCP/site WM-6) follows separately.

### Builder decision, a per-model reasoning setting (193; branch feat/witness-reasoning from 5634748; BRIEF-W3)

193. **`"reasoning": false` in the model list.** Measured live 27 Nov: reasoning models (anthropic/claude-haiku-5.5,
     qwen/qwen3.7-flash, deepseek/deepseek-v4-flash-0731) answer HTTP 200 with empty content under `max_tokens` 1024, because
     the hidden reasoning uses the whole budget, and the call is still charged. OpenRouter's request field
     `"reasoning": {"enabled": false}` makes them answer (haiku 28/36 against 16/36). Some models refuse that field
     (z-ai/glm-5.3-flash answers 400), so it is a per-model setting, never global. The rule:
     - a list entry may carry `"reasoning": false`. Absent, the request is what it was before, byte for byte. False: every
       chat call to that model adds `"reasoning": {"enabled": false}` as the body's last key, and nothing else in the body
       changes. Any other value (`true`, a string, an object, `0`, `null`) is refused when the list is loaded (ValueError
       naming `reasoning`), and so is the field on a `decision` entry: the Decisions API body stays `{model, state, questions}`;
     - `GET /v1/models`, `/v1/price` and `/v1/methods` list it as `"reasoning": false` on that entry only; other entries
       carry no `reasoning` key, as before;
     - an empty answer (200 with empty, whitespace-only or missing content) is unchanged: run note `no-content`, no finding,
       and the run still counts for the price (a listed run its `ceil(10 x price_factor)`, an unlisted one its reported
       `usage.cost`). `tests_claim/test_witness_reasoning.py` pins it;
     - **unlisted ids** (`{ids}` shape, any plain OpenRouter model id) are not affected: no `reasoning` field is sent for
       them, unless a later decision says otherwise. A caller who needs it for a reasoning model asks for it to be listed;
     - the signed record is unchanged: `judgment.sampling` stays `{temperature, max_tokens}` and does not name the reasoning
       setting (a reader finds it on `GET /v1/models`). Whether the record should carry it is left to a later decision.

     **Not changed:** `claim_witness/methods/` and the methods library version (1.9.0, tarball `518c3fe1...`): the change is
     in `claim_witness/judge.py`, which the methods tarball does not ship (`claim_witness/tarball.py` packs only
     `METHODS_DIR = claim_witness/methods`, files ending `.py` or `.txt`). The prompt, the injection rules, quote
     verification, the agreement rule, the price, the decision threshold, selection, the k8s manifest and migrations are
     unchanged. Turning the setting on for a live model is a ConfigMap change, and the image must be rebuilt first.

## NS-4A: browse (subjects, keywords, categories)

Branch `feat/witness-browse` from `68d4706` (M-20261127-NAME-SITE, NS-3-SPEC.md sections 2-4, 7, 9). `claim_witness/methods/` is
not touched, so every `code_sha256` and the methods library (1.9.0) are unchanged. Migration `009_browse.sql`; code
`claim_witness/browse.py`, `claim_witness/unlisted_seed.py`; storage methods on both backends; hooks in `records.keep`,
`records.takedown`, `search.query` and the start-up backfill; tests `tests_claim/test_browse.py` and `test_browse_pg.py`.

**Listed.** A record is listed iff it is public, kept, not taken down, not deleted and not in `unlisted_records`. Every browse
list, count and existence test, and the browse filters of `/v1/search`, use listed records only, joined at query time (no stored
count). `unlisted_records` starts with the 28 test record ids of the site's `lib/agent/seo-exclude.ts`.

**Routes** (all GET, public; an `Authorization`, `X-Witness-Account` or signature header is never read, so every reader gets the
same bytes; an unknown parameter or a bad value is `422 invalid-request`; `limit` 1-100, default 50; `offset` 0-10000;
`next_offset` is null at the end; no list carries a total):

| route | query | 200 answer |
|---|---|---|
| `/v1/browse/subjects` | `kind` (required: `page`, `site`, `profile`), `parent` (a sid, with `kind=page` only), `prefix` (`a`-`z` or `other`, on the first character of `display` after a leading `@`), `limit`, `offset` | `{subjects: [Subject], next_offset}` in `display` order, then `sid` |
| `/v1/browse/subjects/{sid}` | none | `{subject: Subject, parent: SubjectRef or null, children, types: [{value, records}]}`; 404 unknown or no listed record; 422 a malformed sid |
| `/v1/browse/keywords` | `sort` (`alpha` default, `records`: records desc then word), `prefix`, `limit`, `offset` | `{keywords: [{word, records, last_witnessed_at}], next_offset}`, listed keywords only |
| `/v1/browse/keywords/{word}` | none | `{keyword, subjects}` (subjects: the number of sites and profiles with these records); 301 with `Location: /v1/browse/keywords/<canonical>` and `{canonical}` when the path word is not in canonical form (NFKC, casefold); 404 not listed |
| `/v1/browse/categories` | none | `{facets: [{facet: "type", values}, {facet: "method", values}]}`, each value `{facet, value, label, records}` with records >= 1 |
| `/v1/browse/records/{id}` | none | `{record_id, type, subjects: [SubjectRef], keywords (listed only), method}`; 404 private, unknown or unlisted; 410 taken down |
| `POST /v1/records/{id}/unlist` | body `{}` or `{reason?}` (not stored) | an operator account only (`WITNESS_OPERATOR_ACCOUNTS`; anyone else 403 `not-operator`): `{record_id, unlisted: true, at, reason, note}`; the same answer again; 404 not kept |
| `/v1/search` (B7) | adds `subject` (sid), `keyword` (word), `type` (one of the six types) | hits gain `type` (null when not listed) and `subjects` ([] then); with any of the three only listed records match, ANDed with the other filters; without them the answer is as before |

`Subject = {sid, kind, key, display, platform, parent_sid, href, records, counts: {SUPPORTED, NOT_SUPPORTED, CANNOT_WITNESS},
first_witnessed_at, last_witnessed_at}`; `SubjectRef = {sid, kind, key, display, platform, parent_sid}`. `href` (pages only) is
the URL as the most recent listed record wrote it, userinfo removed. Types: `record`, `test-run`, `social-post`,
`social-profile`, `web-page`, `document`.

`WITNESS_KEYWORD_DENYLIST_FILE` (optional): one word a line, `#` comments; a denylisted word is never a candidate at index time,
never listed and never shown, whatever its count.

### Builder decisions, NS-4A browse (194-)

194. **Computed in the witness at keep time, counted at query time** (spec P1). `browse.index` runs in `records.keep` beside
     `search.index` for a public record only (a failure is logged and the keep stands; the start-up backfill writes the rows of
     any public kept record that has none); `browse.remove` runs in `records.takedown` beside `search.remove`, in the same
     request. Reads take one snapshot of the listed records' rows (one Postgres transaction) and aggregate in Python, so a list,
     a count and an existence test can never disagree or go stale. This reads every listed row per request: right for today's
     tens of records, and the place to add SQL aggregation when the record count grows (materialised counts are out of scope).
195. **canon is Table 1 applied to a fixed point** (V2). Table 1 says "remove ONE leading `www.`" and "strip ONE trailing `/`",
     but with exactly one removal `canon("https://" + canon(u))` changes `www.www.ex.com` and `/a//` again, which V2 forbids.
     The rule is applied until nothing changes (`www.www.ex.com` -> `ex.com`, `/a//` -> `/a`); every Table 1 example gives its
     output. Percent escapes are normalised before dot segments are removed, so `%2E` segments are dot segments (WHATWG).
     Query: a pair with an empty key and an empty value is dropped; `+` is a space and is written `%20`; tracking keys are
     compared case-insensitively after decoding. IDNA uses the standard library (`encodings.idna`, nameprep), not a UTS-46
     package: the image adds no dependency; for ordinary IDNs (`BÜCHER.de` -> `xn--bcher-kva.de`) the result is the same.
     **Path case is kept** (Table 1 step 6 keeps `C`): the spec's fixture R1 `https://WWW.Example.COM:443/About/...` therefore
     makes `example.com/About?a=1&b=2`, not R2's `example.com/about?a=1&b=2` as S1 says. The tests use `/about/` for R1 so S1,
     S30, S40 and S41 test what they mean; the spec's R1 line is a typo against its own Table 1, flagged to the orchestrator.
196. **Table 2 details.** Aliases map to the main host for both the page and the profile (`twitter.com/ExampleCo/status/42` ->
     page `x.com/exampleco/status/42`, profile `x.com/exampleco`). The profile segments of a page key are written as the profile
     key writes them (handle or name lower-cased; a bsky DID kept as written). Any path under a derivable profile is a page with
     that parent (x, github, linkedin, youtube, tiktok, bsky); instagram and facebook profiles are one-segment paths only, and
     a deeper path (and `/p/`, `/reel/`) has no parent. A platform host with a port is an ordinary host. Profile display:
     `@name on Bluesky|X|Instagram`, `name on GitHub|LinkedIn|Facebook`, `@name on YouTube|TikTok` (the `@` is the name's own).
197. **post.by-author's page hangs under the handle's profile** (V8, S8): on bsky.app the profile is
     `bsky.app/profile/{params.handle lower-cased}` and the post page's `parent_sid` is that profile, not the DID profile the URL
     would give; no DID profile subject is written. A subject's `parent_sid` is first-write-wins (`ON CONFLICT DO NOTHING`).
198. **The page cap (V1) counts distinct page URLs**: a record's rows hold up to 5 pages plus their parents. Rows keep the
     record's own order in a `pos` column on `record_subjects` and `record_keywords` (an addition to the spec's columns), so a
     record's subjects are listed page then parent, in evidence order, and its keywords in source order.
199. **record.valid inherits, record.disclose discloses** (V13). record.valid copies the rows of the record it checks when that
     record is listed at index time; when that record is taken down or unlisted, every record.valid that checks it is
     re-indexed in the same request (and has no subject). record.disclose runs Table 3 over the disclosed body, its keywords
     from the body's quote and statement; its observations are private and give no subject (V12). Both are type `record`.
200. **Keyword sources skip a profile's handle** (3.2 "Never: ... handles"): the URL text a keyword may come from is the path
     past the profile segments plus the query values, so `bsky.app/profile/did:plc:abc123/post/3kxyz` gives no `profile`,
     `plc` or handle word. The stop list is the NLTK English list (179 words), the URL-noise list and every word of every
     method template with its `{fields}` removed, built from `methods.METHODS` at import.
201. **Types** (V23): `social-post` is a platform page that is not the profile URL itself (and instagram `/p/`, `/reel/`, x
     `/i/status/`); `social-profile` a platform page whose key is its profile's key; a platform page with no parent (`x.com/search`)
     is `web-page`. Category labels are singular ("Web page"); method labels are the method ids.
202. **`/v1/search` filters**: `keyword` matches only a listed keyword (a word one account alone used, or a denylisted one,
     matches nothing); a malformed `subject`, an unknown `type`, an empty or over-128-byte `keyword` is 422. Hits of records that
     are not listed (private, test ids) carry `type: null, subjects: []`. The other search parameters keep their B7 behaviour
     (unknown parameters are still ignored there).
203. **unlist** is operator-only, idempotent and needs a kept record (404 otherwise); an unlisted record keeps its own page,
     bundle and seal. There is no route to list a record again: that is a database operation for the operator.

## NS-11: match.image-text (an image shows a given text)

Branch `feat/witness-image-text` from `09930bb` (M-20261127-NAME-SITE, BRIEF-NS-11-OCR; Michal, 27 Nov, Slack
C0CDYK0D6KW/1795817936.145609: "build match.image-text: yes, build"). Code: `claim_witness/methods/match_image_text.py` (pure,
in the tarball), `claim_witness/transcribe.py` (the model call), `service.py` (`_image_text_checks`, `_image_text`),
`verify.py` (`rerun_image_text`); tests `tests_claim/test_match_image_text.py`; example list
`k8s/claim-witness-image-text-models.example.json`.

- **Claim**: `{"method": "match.image-text", "method_major": 1, "params": {"text": "<the claimed block>"}, "assertion":
  true|false, "statement": null}`. `text` is 1 to 20,000 characters of NFC text (newlines and tabs allowed, no other control
  characters). **Slot `image`**: exactly one object, `image/png`, `image/jpeg` or `image/webp`, whose bytes start as that
  format (PNG signature, JPEG SOI, RIFF....WEBP), at most the witness's object limit (20 MiB, like match.screenshot). An image
  is refused on a public claim (VR-21, `media-not-allowed`), so every record of this method is private.
- **T**: "The submitted image {sha} shows the text with sha256 {text_sha256}." **F**: "The submitted image {sha} does not show
  the text with sha256 {text_sha256}." (`text_sha256` = sha256 of `params.text` in UTF-8: the block itself can be 20,000
  characters, the statement names it by hash.) **Limits**: "A vision model only transcribed the image; the witness compared
  that transcription with the text by rule R1 (a missing number or date, or three missing words, differs). The pixels were
  not proven: an image can be edited, and a model can misread one."
- **The model only transcribes.** The witness sends one user message: the OCR eval's fixed prompt (`match_image_text.PROMPT`,
  byte for byte `eval_vision.py`'s, sha256 `c57f8c28c99b4a6993916248ee15026cdc2fe47cafd4c08021c5b91067093600`) and the image
  as a data URL; the eval's request shape (`temperature` 0, `max_tokens` 8192, `usage: {include: true}`), and
  `"reasoning": {"enabled": false}` last for an entry listed with `"reasoning": false`. It never sends the claimed text, the
  claim, the account or the options.
- **Rule R1** (the eval's `orch_strict_score.py`, ported unchanged, with a parity test against a restated copy of the eval's
  code): both sides through canon/1 `normalise`, split into tokens; a block token is covered when difflib's matching blocks of
  (block, transcription) cover it (in order, autojunk off); `missing` = the uncovered block tokens, `missing_numbers` = those
  holding a digit or being a month name (after stripping `. , ; : ( )`, lower-cased). **differs iff missing_numbers >= 1 or
  missing >= 3**, else consistent. Extra text in the image around the block does not count against it.
- **Findings**: `consistent` (+) and `differs` (−), so SUPPORTED / NOT_SUPPORTED by the outcome table. No finding
  (CANNOT_WITNESS): `unreadable` (every model answered empty, or the transcription has no readable token, or more than half of
  its tokens are `[illegible]`: a property of the reading only, never of the claimed text), `model-unavailable` (every model
  of the list failed: timeout, HTTP error, wrong shape), `too-large` (over 50,000 tokens, or the model stopped at its token
  budget, `finish_reason: length`, and R1 would say `differs`: what is missing may lie past the cut; a cut transcription that
  still covers the block stays `consistent`).
- **The record.** `detail` (in the private payload too) holds integers and enums only: `{rule: "R1", text_tokens,
  transcription_tokens, missing, missing_numbers, truncated}` (`{transcription: "failed"}` when every model failed). The body
  (the disclosure) adds `judgment`: `{kind: "transcription", prompt_sha256, sampling: {temperature, max_tokens}, served: {id,
  provider, version, rank} | null, runs: [{model, rank, note, status, finish_reason}], transcription, transcription_sha256,
  truncated, rule, text_sha256, missing_tokens, missing_number_tokens}`, so anyone can re-run R1 and see which model read the
  image. `method.code_sha256` is the methods tarball (the method is `pure`: R1 ships in it), `determinism` is `model`.
- **The models** (`WITNESS_IMAGE_TEXT_MODELS_FILE`, with the judge's `WITNESS_JUDGE_BASE_URL` and `WITNESS_JUDGE_API_KEY_FILE`;
  `WITNESS_IMAGE_TEXT_MAX_TOKENS`, default 8192): an ordered list of 1 to 5 `{id, vendor, timeout, reasoning?: false,
  rank_note?}`; routers, aliases, variants and free tiers are refused as in the judge list. They are tried in order and the
  first that answers with text is used; an empty answer, a timeout or an error moves on. The example list is the eval's best
  three: `bytedance-seed/seed-2.0-mini` (reasoning off), `anthropic/claude-haiku-5.5` (reasoning off),
  `google/gemma-4-31b-it`. Without the list the method answers 503 `transcriber-not-configured` and signs nothing.
- **Privacy**: the image is read by a model provider, so a (private) claim needs `options.allow_provider: true`, else 422
  `provider-not-allowed`, as judge.supports' §5.7. With billing own-key the user's key reads the image; a key refused on every
  run (401, 402, 403) is 422 `model-key-rejected` with nothing signed.
- **Price**: the house rule for a mechanical check over objects, one `check` line (1 credit); the transcription is part of
  the check, its model runs are not billed apart (the eval's transcriptions cost US$0.0001 to US$0.0007 each, under one
  credit's US$0.001 even when all three models are tried). Own key: the transcription goes on the key and the check still
  costs its `check` line (1 credit), like every own-key mechanical check (decision 267).
  `GET /v1/price` lists `image_text: {method, credits, rule, models}`; `GET /v1/methods` lists the method with
  `prompt_sha256`, `rule`, `media_types`, `models` and `served`.
- **witness-verify** re-runs R1 offline from the tarball over the disclosed body's transcription: `PASS transcription-sha256`
  (the text is the sha256 the record names), `PASS transcription-prompt` (the record's prompt is the tarball's), `SKIP
  transcription-rerun` (the model's reading is not re-run: it needs the model), `PASS method-rerun: match.image-text 1.0.0
  re-ran R1 over the recorded transcription to <finding or reason>` (finding, reason, outcome, detail, statement, limits and the
  missing tokens must all match). Without the disclosure: `SKIP method-rerun: private record and no disclosure given`.

**The evidence behind it** (M-20261127-WITNESS-MODELS, the OCR eval, read not redone): ranking page
https://engram.onedroid.ai/l/6f1754c1-7820-40e0-9d2b-9d342e06ff65/f247b26c-58d2-4a71-9dce-b0881fcb751e/81cbd043-8848-435f-9ce0-defb0518b4ef;
code and logs in the claims notepad, `.df/missions/M-20261127-WITNESS-MODELS/eval/` (`eval_vision.py`, `orch_strict_score.py`,
`vision-round1.jsonl`, `vision-round1-strict.json`). A sealed set of 64 image/text cases (32 honest, 32 forged: 12 one
sentence, 14 one number, 6 unrelated texts). A similarity score cannot catch a one-number forgery even with a perfect reader
(one token in 50 to 200 moves it about 100 bp; 0/14 caught at match.screenshot's thresholds). R1 caught every forgery with
every one of the 16 vision models (32/32; gemini-3.5-flash ran 52 of the 64 cases and caught its 26); on the 32 honest images seed-2.0-mini and claude-haiku-5.5 (reasoning off) made no false
`differs` (64/64), gemma-4-31b-it one (63/64), Tesseract 20 (44/64).

### Builder decisions, NS-11 match.image-text (204-)

204. **Tests first.** `b0bfcb9` ("test change:": the library pins 1.9.0 -> 1.10.0 and the method set gains match.image-text,
     each pin replaced by its new exact value), RED `93abe0b` (`tests_claim/test_match_image_text.py`, 47 tests, 47 failing),
     two "test change:" fixes of the RED file's own bugs (`ce3ceb5`: the archive index is `{"entries": [...]}`; `1686cf0`: a
     helper's parameter clashed with a keyword), assertions unchanged. GREEN `9b2a9ad`, archive `54c9c3e`.
205. **Pure rule, recorded reading.** The model call is the only impure step and is recorded, so the method is `pure` (R1 in
     the tarball, `code_sha256` the tarball's) and witness-verify re-runs the decision; unlike match.screenshot (Tesseract in
     the image, `code_sha256` the image digest, "re-run skipped (needs image)"). The transcription and the missing tokens are
     content, so they live in the body (`judgment`), never in the private payload's `detail`.
206. **"Unreadable" looks at the reading only**: no token with a letter or digit, or more than half `[illegible]` markers, or
     every model answering empty. A model that errors on every try is `model-unavailable`, not `unreadable` (the image was
     never read; a no-finding reason the schema already has). A `[illegible]` marker that replaces a claimed word simply counts
     as missing, as in the eval.
207. **A cut transcription never signs `differs`**: `max_tokens` 8192 (the eval's 2048 would cut a 20,000-character block),
     and `finish_reason: length` with an R1 `differs` is `too-large`.
208. **Price = the check line.** About one credit was asked; the house rule already prices a mechanical check over objects at
     the list's `check` (1), and a separate model-run line (10 x price_factor) would make it 11. The transcriber list carries
     no price_factor.
209. **Library 1.9.0 -> 1.10.0** (a new method), match.image-text method 1.0.0; every other method's version is unchanged, but
     every pure method's `code_sha256` moves with the tarball. The vectors were regenerated with `python3 -m
     claim_witness.vectors --write` on python3.14 (only `envelope`, `seal`, `own_seal` and `record_methods` change; `--check`
     passes on 3.12 and 3.14). The tarball is archived in the next commit (`tools/archive_methods_tarball.py add <GREEN
     commit>`, decision 161).
210. **No replay.** A model reads the image, so the object-only idempotency rule (item 5) does not apply, as for
     judge.supports: the same check again asks the models again and signs a new record, counted as the next attempt
     (`attempt.prior` shows the earlier answers). Found while building (a check whose models all failed was replayed for 24 h):
     RED `cf3c959`, then the fix (`prepare`: no `auto_fp` for `determinism: model`).
211. **Not changed:** match.screenshot, match.text and every other method's behaviour, judge.supports and its model list, the
     price list, migrations, the k8s manifest (the example list is not applied). Serving the method needs the image rebuilt
     and a ConfigMap for `WITNESS_IMAGE_TEXT_MODELS_FILE`; the BFF, MCP and site follow separately.

## Agent keys, action receipts and witness key rotation (M-20261128-SIGNER-KEYS A, B, C)

Agent keys are optional. Without one, an account's actions are tied to the account only (API key or MCP token), exactly as
before. With one, an agent signs each action with its own Ed25519 key and the witness records the signature.

### Routes

| Route | Who | What |
|---|---|---|
| `POST /v1/agent-keys` `{public_key, label?}` | account | register a key: `public_key` is standard base64 of the raw 32 bytes (the BFF turns an `ssh-ed25519 ...` line into that); `label` 1-64 printable characters. Answers `{agent_key_id, agent}`. Same key again = same ids; it changes nothing, not the label, and it never undoes a revocation. At most 20 active keys per account (`409 agent-key-limit`). Text with `PRIVATE KEY` in it is refused (`422 private-key-pasted`). |
| `GET /v1/agent-keys` | account | `{"witness_id", "keys": [{agent_key_id, agent, public_key, label, created_at, revoked_at}]}`, the caller's own, newest first, revoked included; `witness_id` is the id an agent signs for (decision 223) |
| `POST /v1/agent-keys/{id}/revoke` `{reason?}` | owner (404 for anyone else) | the key row as above; idempotent; the reason is not stored. New signatures by the key are refused (`403 agent-key-revoked`); what it signed before stays valid |
| `GET /v1/agent-keys/{id}` | anyone | `{agent_key_id, agent, public_key, created_at, revoked_at}` (no account, no label), for any verifier |
| `GET /v1/agent-keys/{id}/actions` | owner (404 otherwise) | `{"actions": [envelope, ...]}`: the key's register and revoke receipts, oldest first |
| `GET /v1/records/{id}/actions` | the reader rule of `GET /v1/records/{id}` | `{"actions": [envelope, ...]}`, oldest first: a public record's to anyone (410 once taken down, but to its owner), a private record's to its owner and to a share-token holder (`403 not-reader` otherwise) |
| `GET /v1/admin/witness-keys` | operator (`403 not-operator`) | `{"agent_types": [{"type": "claim-witness", "witness_id", "current_key_id", "key_list_seq", "keys": [the latest key list's entries]}]}` |
| `POST /v1/admin/witness-keys/rotate` `{reason?, revoke?}` | operator | the same, plus `key_list` (the new key list envelope) and `receipt` (the witness-key-rotate receipt, signed by the new key) |

### The agent block and the two messages

The block is always `{agent_key_id, agent_sig, nonce, agent_time}`: `agent_sig` standard base64 of the Ed25519 signature,
`nonce` 8-128 of `A-Z a-z 0-9 _ . : -`, `agent_time` like `2026-11-25T09:47:40Z`. On a JSON POST it is the body field `agent`;
on a DELETE (and on a multipart POST) it is the header `X-OneDroid-Agent` = base64url without padding of the block's JCS
bytes. The witness takes either on every route below; both at once is `400 invalid-agent`. The header is not a secret but is
never logged. Unlist, agent-key register and revoke, and witness-key rotate take no block (a header there is `400 invalid-agent`).

Every block is checked the same way, in this order: the key is this account's (`403 agent-key-not-yours`) and not revoked
(`403 agent-key-revoked`); `agent_time` within 300 s of the witness's clock (`401 stale-agent-time`); the signature
(`401 bad-agent-signature`); the nonce not used by this key in 24 h, in the one nonce table shared by every action and check
(`401 nonce-reused`, consumed by the check). A refused block refuses the action: nothing is done, signed or charged.

**v1, a check** (`POST /v1/witness`, unchanged): JCS of
`{"witness_id", "claim_id": H(JCS(claim)), "evidence": [object sha256s, url items' URLs, observation and record ids, sorted],
"nonce", "agent_time"}`. Worked example (the A5 vector: agent seed = sha256("claim-witness-vector-agent-1"), public key
`MSWQOgvdQ+gD+KXQ320F5/ae7Q3PjV9NOmhegzD2vCA=`, witness `witness:vectors`, the quote.in-source claim of the vectors):

```
{"agent_time":"2026-11-25T09:47:40Z","claim_id":"a8346c187a6a28162b1f88be7299662aafa0e65f0229189b8edc0d9a0344f3ee","evidence":["5367614b90167ffecf8ebe9af0a0f0f272d67b51b420012b5fbd48fa4cf24aae"],"nonce":"nonce-vector-v1-check","witness_id":"witness:vectors"}
agent_sig = E35FYwV0PDmgW8K3h09UdXLVuKrrJLAp/aiRsjeAlMIAbMp8ATe8j3R1ni0q/QCneTOjVIMtQLGr28JQtR/KAg==
```

**v2, every other action**: JCS of `{"v": 2, "witness_id", "action", "target", "nonce", "agent_time"}`:

| action | route | target |
|---|---|---|
| observe | `POST /v1/observe` | the URL exactly as sent |
| keep | `POST /v1/records/{id}/keep` | the record id |
| share-create | `POST /v1/records/{id}/shares` | the record id |
| share-revoke | `DELETE /v1/records/{id}/shares/{token_id}` | `<record id>/<token_id>` |
| takedown | `POST /v1/records/{id}/takedown` | the record id |
| delete | `DELETE /v1/records/{id}` | the record id |
| delete-evidence | `DELETE /v1/records/{id}/evidence` | the record id |

Worked example, keep (same vector key and witness; target sha256("claim-witness-vector-record")):

```
{"action":"keep","agent_time":"2026-11-25T09:47:40Z","nonce":"nonce-vector-v2-keep","target":"e8b4bccc3636c4ab4ce29a109d23a1b0bd4765ef6dc2d8c30ca91b4c10dd980e","v":2,"witness_id":"witness:vectors"}
agent_sig = x/72/M0bhj1CHIR7kZ20Xq/GiIVltqK75K1+72ECAXT95/U6jHUr4/OBOeWG62aIg8elUbpbK3b5SIE+/wbICQ==
X-OneDroid-Agent: eyJhZ2VudF9rZXlfaWQiOiJha192ZWN0b3IiLCJhZ2VudF9zaWciOiJ4LzcyL00wYmhqMUNISVI3a1oyMFhxL0dpSVZsdHFLNzVLMSs3MkVDQVhUOTUvVTZqSFVyNC9PQk9lV0c2MmFJZzhlbFVicGJLM2I1U0lFKy93YklDUT09IiwiYWdlbnRfdGltZSI6IjIwMjYtMTEtMjVUMDk6NDc6NDBaIiwibm9uY2UiOiJub25jZS12ZWN0b3ItdjIta2VlcCJ9
```

`claim_witness/vectors/vectors.json` key `agent_messages` holds the v1 vector and one v2 vector per action (fixed seed, nonce
and time), each with its signature, block and header; `python3 -m claim_witness.vectors --check` rebuilds each message in the
witness (`claim_witness/actions.py`) and in witness-verify, reproduces each signature and decodes each header.

### Action receipts

Every action is signed by the witness as a receipt: predicateType `https://onedroid.ai/witness/action/v1`, the same DSSE
envelope as a record, subject `[{"name": "action", "digest": {"sha256": H(JCS(predicate))}}]`, predicate
`{action, target, account, agent: null | {agent, agent_key_id, agent_sig, nonce, agent_time}, at, result, witness: {id,
key_id, key_list_seq}}`. The signer schema-checks it and `at` must be within 300 s of its clock. It goes in the signing log
with its leaf, so it is sealed and anchored in batches like the rest. Actions: keep, share-create, share-revoke, takedown,
delete, delete-evidence, unlist, agent-key-register, agent-key-revoke, witness-key-rotate. A check's record and an
observation are their own receipts. `result` is a short word: `kept` / `already-kept`, `created tok_...` (the token id, never
the token), `revoked` / `already-revoked`, `taken-down` / `already-taken-down`, `deleted` / `already-deleted`,
`evidence-deleted` / `no-evidence-held`, `unlisted` / `already-unlisted`, `registered` / `already-registered`, and
`key list <n>, <old key id> ended|revoked` for a rotation. A repeated (idempotent) action gets its own receipt.

A bundle carries the record's receipts as `actions/1.json`, `actions/2.json`, ... (oldest first). witness-verify checks each
one: `action-signature` (a key of the key list, valid at the receipt's `at` by the unsealed rule; payload canonical;
predicateType; subject digest; this witness; the target is this record) and `action-agent-signature` (the v2 signature, when
the agent key is given: the bundle's `agent_key.json` for a public record, or `--agent-key FILE` from `GET
/v1/agent-keys/{id}`, repeatable; SKIP when the action was not signed by an agent). `--action FILE` checks receipts outside a
bundle. `agent_key.json` now carries `revoked_at`.

A receipt is a leaf of the signing log, so it has its own seal: its id is the sha256 of its payload (witness-verify prints
`receipt id: ...`), and `GET /v1/records/{receipt id}/seal` serves the seal once its batch is anchored. To check one receipt
with its seal: `witness-verify --envelope actions/1.json --keys keys.json --seal receipt-seal.json [--agent-key FILE]
[--rpc URL]`: action-signature, action-agent-signature, seal (and seal-chain with --rpc), then key-validity at the anchor time,
else at the receipt's `at`. The record checks (claim-id, agent-signature, method re-run) do not run on a receipt.

### Witness key rotation from the admin page

One witness agent type today: `claim-witness` (`witness:onedroid-dev` on dev, `witness:onedroid` on prod); the fetcher and the
judge models sign nothing. The signer's op `{"op": "rotate", "reason"?, "revoke"?}`:

1. makes a new seed inside the signer (`os.urandom(32)`), key id `<witness_id>:<YYYYMMDD>-<n>` (n = 1, 2, ... unused in the
   list);
2. stores it sealed, `crypto.seal_box(wrap key, "signer-key/1|" + key_id, seed)`, in table `signer_keys`;
3. signs key list n+1 with the outgoing and the incoming key (`revoke` also revokes the outgoing key, with the reason);
4. switches to the new key, all under the signer's lock (a second rotation waits, then rotates again; the key list's primary
   key refuses two lists with one seq). A failure before step 3 leaves the old key current.

The seed never leaves the signer process: no answer carries it and nothing prints it. At start the signer uses the sealed seed
when `signer_keys` holds the latest key list's current key, else `WITNESS_SIGNING_KEY_FILE` (which must be current, as
before); a sealed current key and no wrap key, or a wrong one, stops the signer with a message naming
`WITNESS_SIGNER_WRAP_KEY_FILE`. Records signed before stay valid: the old key's validity window is in every later list.
With `revoke`, that holds only for the old key's leaves sealed before `revoked_at`: a leaf it signed and not yet sealed fails
key-validity (rule 12 unsealed, and once sealed its anchor is after the revocation). Seen on dev 28 Nov: the 24 Nov leaves seq
2-146, from before the first batch (seq 147), were never sealed and fail since the admin rotated with revoke. Revoke only a key
that may have leaked.

The wrap key: Secret `claim-witness-signer-wrap`, key `key`, base64 of 32 random bytes, mounted into the signer container only
(`k8s/claim-dev.yaml`, optional). Make it like the others:

```
umask 077
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())" > signer-wrap.key
kubectl -n witness-dev create secret generic claim-witness-signer-wrap --from-file=key=signer-wrap.key
shred -u signer-wrap.key
```

Losing the wrap key after a rotation means the signer cannot start on the sealed key; recovery is the operator command above
(`signer keylist rotate` from a key file), which makes a new current key that is not sealed. Keep the wrap key in Key Vault.

### Builder decisions, M-20261128-SIGNER-KEYS (212-)

212. **B2, a commit that fails after its receipt is signed.** The receipt is signed first with the result the witness is
     about to commit. If the commit then raises, the first receipt stays (in the signing log and in `/actions`) and the witness
     signs a second receipt for the same action and target, `result: "not-committed"`, no agent; the answer is
     `500 commit-failed`. A reader of `/actions` sees the claim followed by its retraction; nobody can take the first one for a
     done action. A signer that cannot sign refuses the action before anything is done (`503 signer-unavailable`). Tested
     (`test_b2_a_failed_commit_leaves_the_receipt_and_a_second_one_says_so`).
213. **The rotate receipt follows the rotation.** C4 asks for it to be signed by the new key, which exists only after the
     switch, so witness-key-rotate is the one action B2's order cannot apply to. The api holds a lock across the rotation and
     its receipt, so the receipt names the key list the rotation made.
214. **A signed observe names its agent in an `observe` receipt** (decision 222). The observation payload (`OBS_PUBLIC_KEYS`)
     has no submitter or agent field and stays unchanged; the agent block is verified (all of A4's checks, before
     anything is fetched) and refused when it fails.
215. **Agent-key receipts.** `GET /v1/agent-keys/{id}/actions` lists the key's own register and revoke receipts (not the
     actions the key signed: those are in each record's `/actions`). A repeat registration or revocation gets its own
     receipt (`already-registered`, `already-revoked`).
216. **Revoke reason, takedown reason**: accepted, not stored (as takedown's already is); the receipt's `result` does not
     carry it. A rotation's reason goes into the key list's `revoke_reason` when `revoke` is true (default "revoked at
     rotation" when no reason is given), as `keylist_rotate` already does.
217. **A header where no block belongs is refused** (`400 invalid-agent`) rather than dropped, so an agent never believes an
     unlist or a key registration was signed.
218. **The 20-active limit and concurrency.** The count and the insert run under one lock in the api process; two api replicas
     racing could reach 21. The witness runs one api replica today.
219. **witness-verify `--agent-key` is repeatable** (the record's key and each receipt's key are picked by id); one key still
     works as before. A bundle's `agent_key.json` is added to the keys given.
220. **Vectors.** Only `agent_messages` was added to `vectors.json` (written by hand from `generate()`'s output): the other
     vectors were made on python3.14 (decision 209) and a full `--write` on 3.12 would rewrite them with `runtime:
     python3.12`. `--check` passes.
221. **Migration** `010_agent_keys.sql` (never 001): `agent_keys.label`, `agent_keys.revoked_at`, `signer_keys`,
     `action_receipts`. The manifest gains only the wrap key's env and optional volume on the signer (`k8s/claim-dev.yaml`; the
     brief said `k8s/dev.yaml`, which is the old onedroid_witness manifest with no signer).
222. **The observe receipt** (claims session, 28 Nov): a signed observe gets an action receipt `observe`, target the URL,
     result the observation id, with the agent object; it is signed AFTER the observation it names (it needs the id), so B2's
     order does not apply. `GET /v1/observations/{id}` answers `actions` (the receipts, oldest first; [] when unsigned). An
     unsigned observe has no receipt: the observation is its own signed record.
223. **SPEC A6** (claims session, 28 Nov, from the Indie review): `GET /v1/agent-keys` answers `witness_id`; the `agent`
     block is not part of the Idempotency-Key request hash, so a resend under the same key with a fresh block answers the
     first record, signs nothing and does not use the new nonce. The 24 h object-only replay still keys on `agent_key_id`,
     so a signed and an unsigned check never answer for each other.

### Builder decision, the vector index for semantic search (224; branch feat/witness-pgvector from 832dfc9)

224. **pgvector HNSW cosine index when the database offers it; `real[]` stays the source and the fallback** (Michal, 28 Nov:
     "let's do the index for vector now"; supersedes the "later migration" of decision 150). `PostgresStorage.ensure_vector`
     runs at every API start, not in a migration: a migration is recorded once, so a database that gained pgvector after
     its migrations ran would never get the index; ensuring at start makes it appear on the next start. It checks
     `pg_available_extensions`, then under the migration advisory lock runs `CREATE EXTENSION IF NOT EXISTS vector`,
     `ALTER TABLE search_docs ADD COLUMN IF NOT EXISTS embedding_vec vector(D)` and `CREATE INDEX IF NOT EXISTS
     search_docs_embedding_hnsw ... USING hnsw (embedding_vec vector_cosine_ops)`, and after that commits, fills
     `embedding_vec` from `real[]` in SQL for rows of length D (at most 100,000 per start; a failure is logged, the index
     stays on). D is `WITNESS_EMBEDDER_DIM` (default 1536; a bad value stops the start). It is off, with one start line and
     no schema change, when pgvector is not offered, when the create is refused, when the column already has another
     dimension (changing D needs an operator to drop the column) or when D is over 2000 (the HNSW limit for `vector`).
     Writes fill `embedding_vec` only for a finite vector of length D; any other goes to `real[]` only, never an error.
     The query runs in one transaction: `SET LOCAL hnsw.ef_search = 1000` (pgvector's maximum, and the candidate pool) and,
     from pgvector 0.8, `SET LOCAL hnsw.iterative_scan = relaxed_order`, so the visibility, takedown and method / outcome /
     since filters joined after the index cannot starve the answer; then `ORDER BY embedding_vec <=> query LIMIT 1000`. The
     candidates are re-ranked in Python by the same exact cosine as before (ties by record id), so on a corpus of up to 1000
     rows both paths answer the same order; past that the pool is the nearest 1000 instead of the newest 1000. The subject /
     keyword / type filters, limit and offset still apply after the ranking, and hybrid still fuses by reciprocal rank.
     Memory storage, a query vector of another length and a failed index query use the Python path. Tests:
     `tests_claim/test_search_vector.py` (RED first). The pgserver wheel the suite uses ships pgvector 0.6.2 (not 0.8), so
     the embedder suite runs there with the index on and, made off by a dimension over 2000, with it off; the parity test
     (indexed answers equal the Python answers, ties included, and the index serves the ordering) runs only with
     `WITNESS_TEST_PGVECTOR_URL` (a DSN on which the test may create databases). The 0.8 iterative scan is pinned by SQL
     only: no pgvector 0.8 server was reachable to the builder.

### Builder decisions, the second question (225-229; branch feat/judge-second-question from fb00f67)

Source: trilix's design `ideas/brief-gaps-design-2026-12-02/WITNESS.md` W1 (brief R3b, R3c), approved by Michal on 2 Dec
2026 ("build the gaps, as per the briefs").

225. **One call, not two.** The second question rides in the same chat call as the first (the prompt gains a section and
     the answer a `facts` list), so a check with the option makes the same model runs and costs the same as one without.
     `max_tokens` is raised to at least 2048 for those calls only (`SECOND_QUESTION_MAX_TOKENS`): a facts list with quotes
     would be cut at 1024 and a cut answer is `not-parseable`. A plain call is sent byte for byte as before.
226. **Facts are spans of the statement, chosen by the model.** The witness cannot split a statement into facts itself, so
     each chat model lists them; a fact that is not a verbatim span of the statement (canon/1 normalised, the datamark read
     as a space) is rejected, so a model cannot invent a fact. A model can still leave a fact out: the union over every
     supporting chat run's facts is used, so a panel with more chat models covers more. `uncovered` is that union of facts
     with no verified quote, as text, in statement order. Field name `uncovered` (the design said `missing`), as told to
     talos, whose Indie ask-back (D104) reads it: renamed only if talos asks.
227. **Strict where it cannot tell.** A supporting chat run with no usable facts list is no finding (`no-facts`, counted as
     undecided), and a support that wins the agreement through decision models alone, with no chat run backing it with
     facts, is `undecided`: nothing showed every fact. Contradicted and silent need no facts and are unchanged. Nothing
     ever moves toward `judged-supports`.
228. **Assertion true only.** `judged-partly-supported` is a negative finding (outcome `NOT_SUPPORTED`: the witness's own
     rule; an earlier version of this line said "as D109 set for partly", which was wrong: D109 was a ruling on Indie's
     work order, not on witness outcomes, trilix 07e1cf99, 4 Dec 2026). With `assertion: false` a negative finding would sign SUPPORTED for "the statement is false", which a fact
     not shown does not show, so the option is refused there (422 `invalid-options`), as it is on a mechanical method.
229. **Versions.** judge.supports **1.1.0 -> 1.2.0** (new finding, new option; same claim shape and `method_major` 1; no new
     record version: `judgment` and `options_used` are free objects). The fixed prompt moves to
     `judge.supports-1.2.0.txt` with the same bytes (sha256 78fc2b6e..., unchanged for a plain check); the second question
     is `judge.supports-1.2.0-second-question.txt`; `GET /v1/methods` lists `second_question_prompt_sha256`. Library
     **1.10.0 -> 1.11.0**, archived in the next commit. Vectors: four second-question cases added to `judge.decide` and the
     second prompt's hash; every earlier vector decides as before. Tests: `tests_claim/test_judge_second_question.py`
     (RED first, 24 of 26 failing on fb00f67); the 1.1.0 and 1.10.0 pins in `test_witness_reliance.py` and
     `test_match_image_text.py` moved in their own commit. No model was called by any test (scripted answers on a local
     fake); the real dev check runs on Michal's spend decision.
231. **Coverage is checked in code, not left to the prompt** (trilix's holdout on 1a2f6b7, 2 of 5 passed; supersedes the
     "a model can still leave a fact out" of decision 226). (1) After a supporting chat run lists its facts, every stretch
     of the statement outside the union of its fact spans that holds a content word (any word that is not a joining word,
     `JOINING_WORDS`, short ones too: "no" or "EU" can be the claim; a word with a digit always) is a fact not shown: it is recorded in that run's `unlisted`
     (`{start, end}`, trimmed to its first and last content word) and goes into `uncovered`. Joining words and
     punctuation left out are no fact. This leans to `judged-partly-supported` when a model splits the statement loosely,
     never toward `judged-supports`. (2) A facts list longer than `MAX_FACTS` (20) is no usable list (`no-facts`), never a
     silent cut that could drop a fact not shown. (3) A span listed more than once is shown only if every listing shows
     it, so the order of the listings never matters; when it is shown its quotes are the union, sorted.

### Builder decision, the writer's vendor (230; branch feat/judge-writer-vendor on main 0358f1c)

230. **`options.writer` keeps the writer's vendor off the panel** (trilix's design W1b, brief R8, same approval as W1).
     A listed model matches by its `vendor` field or its id's prefix (an unlisted one has its id's prefix as vendor).
     `{count: n}` refills from the ranking (the top n other-vendor models), so asking for a panel of two still gets two
     when the ranking has them; `{ids}` drops only, since the caller chose those models. `require` is not lowered: a
     panel left smaller than `require` gives no finding (`model-unavailable`, the existing reason, so no schema change),
     calls nothing and charges only the check line. `detail.writer_vendor_excluded` is true whenever the option is
     stated (even when it dropped nothing, `writer_models_dropped` 0), so a reader can tell "asked and nothing to drop"
     from "not asked" (absent). The witness takes the caller's word for the writer: it cannot know who wrote a claim.
     Only `claim_witness/service.py` changes: the methods tarball, its `code_sha256` and the vectors are unchanged.
     Tests: `tests_claim/test_judge_writer_vendor.py` (RED first, 4 of 6 failing on 1a2f6b7).
     **The maker, not only the host, and plain names** (trilix's holdout on 1b2cff0, 2 of 4 passed). (1) A writer running
     Claude through Bedrock or Vertex names its host as vendor; the maker must be kept out. The maker comes from
     `writer.model`: its prefix before "/", else a known family as its first word (`claude-opus-5-5` -> anthropic), else
     a Bedrock-style id (`us.anthropic.claude-...`); otherwise the vendor is the maker. The vendor is kept out too, so a
     host's own models are also dropped. (2) Plain names map to the OpenRouter id prefixes the panel carries
     (`WRITER_ALIASES`: claude/anthropic, gpt/chatgpt/codex/openai, gemini/gemma/google, mistral/mixtral/mistralai,
     meta/llama/meta-llama, xai/grok/x-ai), on the vendor, the model's prefix and its family; a panel model matches by its
     vendor field or id prefix, both canonical. `options_used.writer` adds `maker` (canonical) and `excluded` (every name
     kept out, sorted), so the record shows what was kept out. Tests: class `WriterMaker` (RED first, 8 of 12 failing on
     1b2cff0, two of them the old record shape). Leading marks are stripped before a name is read (OpenRouter writes an
     alias as `~anthropic/...`; trilix's holdout on 4146c6a). Indie, the expected caller, records only a bare model id
     (`prices.NormModel` in onedroid-indie: `claude-opus-5-5`, `claude-opus-5-5:fast`; Bedrock and Vertex shapes already
     reduced) and sends `vendor` beside it; those strings are tested (RED bef9ba5, 1 of 8 failing).

### Builder decision, kept observation files in a blob store (232; branch feat/p3-blob-storage, rebased on main 4665e74)

Source: trilix's pin spec D107 draft 2, P3 "storage first" (`ideas/d107-pin-spec-2026-12-02/SPEC.md` @bddbf8db); design
`designs/2026-12-02-p3-blob-storage.md` in onedroid-claims-verification-notepad (d024b3d).

232. **A file moves to the blob store when its observation is kept, and only then.** Unkept files stay in
     `observation_files` and go after 24 h as before, so their volume is bounded by a day's traffic; kept files are the
     only part that grows without limit (on dev, 2 Dec: about 615 KB per kept observation, half of it the screenshot).
     (1) `claim_witness/blobs.py`: one `BlobStore` contract (`put`, `get` -> None when absent, `delete`, `list`) with
     `MemoryBlobStore`, `DirBlobStore` and `AzureBlobStore` (Blob REST over urllib, an Entra ID bearer token from the pod's
     workload identity, `x-ms-version` 2023-11-03; no SDK, no account key). `WITNESS_BLOB_URL` unset = no store and today's
     behaviour; an https:// URL needs `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_FEDERATED_TOKEN_FILE` (the workload
     identity webhook sets them) or the API refuses to start; `file:///path` = a directory; any other scheme, http://
     included, stops the start naming the variable, because every store request carries the bearer token (trilix's
     holdout, fix 3). (2) Key
     `obs/<observation id>/<name>`; the bytes are exactly what the row held: sealed boxes for a private observation, so
     custody (BD1) does not change and the store never sees a private file in clear. (3) Migration 011: `sha256`, `size`,
     `in_blob` on `observation_files`, `data` nullable, CHECK `in_blob OR data IS NOT NULL`. (4) The move puts each file,
     reads it back, compares sha256, then sets `in_blob` and drops `data` in one transaction. A failed move never fails the
     keep: the files stay in the database and the sweep retries. The sweep runs at start and at most hourly from request
     traffic; it also deletes blobs whose observation row is gone, but only blobs older than 24 h (a younger one may belong
     to a move whose database write has not committed), logging every key, and if more would go than 5% of `obs/` (at
     least 10 keys) it deletes none and reports `orphan_sweep: stopped` (trilix's review, change B). Once any file has
     moved, starting without `WITNESS_BLOB_URL` is refused, naming the count (`blobs.require_store`, change A): otherwise
     every kept bundle would silently answer 503. (5) Every read of a moved file checks it against the
     recorded sha256; a missing or altered blob, or an unreachable store, answers 503 `evidence-store-unavailable` naming
     the file, for the file and for the bundle, never a reply with the file left out. A single-file GET reads only that
     file. (6) Deleting an observation deletes its blobs first; if that fails the request answers 503 and the row stays,
     so no answer says "deleted" while bytes remain. An owner delete of a private record deletes its observations' blobs
     BEFORE any database row (kept evidence, index, shares, jobs, observations); a store failure there answers 503
     `evidence-store-unavailable`, the record is not deleted, every row stays and no receipt is stored, and the same
     DELETE succeeds once the store is back (trilix's holdout, fixes 1 and 2: before, shares were deleted and the answer
     was 500 `commit-failed`). With soft delete on the account the encrypted files stay recoverable
     for its window, and the delete answer says so under `kept` (`WITNESS_BLOB_RECOVERY_DAYS`, default 7, change C). The
     account has versioning on and prod keeps a second copy (the infrastructure, design section 3), because moved files
     leave the daily database dumps. Not in this step (they need the pin kind P1 and P4): pins kept by
     default, retention while a claim cites a pin, and a takedown deleting a pin's files. OPEN FOR P4 (change D): a
     takedown touches no observation, so a public observation's files stay kept after the record that kept them is taken
     down; P4 decides it and T3b tests it.
     No signed format, method, vector or methods tarball changes. Tests: `tests_claim/test_blob_store.py` (RED first, 12
     of 12 failing on 0358f1c; the review's changes added B9 and the B5 limits, failing first too) and
     `tests_claim/test_blob_store_pg.py` (the same on Postgres 16, plus the 010 -> 011 upgrade with rows and the CHECK).

### Builder decision, public time and two dates (233; branch feat/p5-public-time, on main 44eaac8)

Pin spec D107 P5 and test T5 (trilix `ideas/d107-pin-spec-2026-12-02/SPEC.md`); design
`designs/2026-12-02-p5-public-time.md` in onedroid-claims-verification-notepad (ad82d5b, accepted by trilix with its answers).

233. **A record's time is its earliest landed anchor on a PUBLIC chain, never a chain we run.** Before this, the server took
     the earliest anchor over every chain (`recordcheck.anchor_time`) while witness-verify --rpc read only Base Sepolia, so
     every public batch, anchored on lab-qbft about 2 s before Base Sepolia (all 36 r8 seals: 00:06:04Z against 00:06:06Z),
     showed our own chain's time on the server and the public one in the verifier. (1) `recordcheck.PUBLIC_CHAINS =
     {"base-sepolia"}`, equal to `verify.CHAIN` (a test pins the two); `anchor_time(seal)` is the earliest public anchor, and
     `own_chain_time(seal)` the earliest lab-qbft one, used only to date key validity of a record with no public time.
     (2) Key validity is judged at the public time on the server (`_seal_errors`) and in witness-verify alike, so a key
     revoked between the two anchors now fails on both (it already did in witness-verify --rpc); a seal on our own chain only
     is judged at that own-chain time as before, and witness-verify says so (`INFO time: no public time (...)`, and the seal
     and key-validity lines name "OneDroid's own chain time"). (3) Methods library 1.12.0: record.valid 1.1.0 states the
     public time in detail `anchor_time`, and an own-only seal gives `record-valid` with detail `{"seal": "anchored-own"}`;
     record.disclose 1.1.0's statement is "Record {id}, {sealed}, had the content shown here.", where `{sealed}` is "sealed
     at <public time>" (word for word the 1.0.0 text on a public original) or, for an original anchored on our own chain
     only, "with no public time (sealed on OneDroid's own chain only)" instead of our chain's time (trilix's answer 1: allow
     it, do not refuse). A disclose that finds nothing keeps the 1.0.0 vars. Records signed under 1.0.0 are not changed: they
     re-run from the 1.11.0 tarball their `code_sha256` names (the archive). (4) GET /v1/records/{id} carries
     `times: {sealed, no_public_time?, first_published, first_published_source, first_published_by?}`, a server view, not
     signed: `sealed` is the public time (null while pending, null with `no_public_time: true` for an own-only seal);
     `first_published` follows the same rule (trilix's answer 2, B with A as a stand-in): the publishing record's own public
     time once it has one (`public-chain`), until then its `kept_at` (`server`). The publishing record is the record itself
     when public; for a private record, shown to its readers only, it is the earliest kept, public, not taken down, not
     deleted record.disclose record derived from it (graph edge `wasDerivedFrom`), named in `first_published_by`; a
     record.valid naming it publishes no content and does not count. (5) Front ends that compute a time from
     `seal.notary.anchors` should read `times.sealed` instead: the BFF and the app are trilix's (answer 3). Vectors
     regenerated (`python -m claim_witness.vectors --write`: new code_sha256, record ids and method versions; every vector
     reproduces). Not in this step: the count of records sealed in private about a publisher (Michal's privacy decision).
     Tests: `tests_claim/test_public_time.py` (RED first on 44eaac8), `test_record_methods.py` (versions and template).

### Builder decision, a landed public anchor without a time (234; branch fix/public-anchor-block-time, on main 5b575e2)

trilix's note 2 on PR #8: notary.py stores `block_time` None when it cannot read the block's time.

234. **A landed anchor on a public chain without a readable block time fails the seal ("block-time"); our own chain's time
     never stands in for it.** Before this, a seal with a landed Base Sepolia anchor without a time and a lab-qbft anchor
     with one passed: `_seal_errors` failed block-time only when NO landed anchor had a time, so record.valid said
     record-valid with key validity judged at our chain's time, witness-verify printed PASS seal "(OneDroid's own chain
     time)", and the view and record.disclose called the record own-chain-only. (1) `recordcheck._seal_errors`: block-time
     also when any landed anchor on a `PUBLIC_CHAINS` chain has no readable block time, so record.valid 1.2.0 gives
     record-invalid with `failed: seal`. (2) witness-verify: FAIL seal "a landed base-sepolia anchor carries no block_time".
     (3) `recordcheck.own_only(seal)`: an own-chain time and no landed public anchor at all; the view's `no_public_time` and
     record.disclose use it, so such a seal shows `sealed: null` without `no_public_time`, and record.disclose 1.2.0 refuses
     its original with 422 `record-not-anchored` (nothing is signed or published). Methods library 1.13.0; records signed
     under 1.1.0 re-run from the 1.12.0 tarball their `code_sha256` names. Vectors regenerated. Tests:
     `tests_claim/test_public_anchor_block_time.py` (RED first on 5b575e2; `FakeNotary.no_time`).

### Builder decisions, compute.figure (235; branch feat/w2-compute-figure, stacked on fix/public-anchor-block-time 7cda631)

Brief-gaps W2 (R16a), trilix `ideas/brief-gaps-design-2026-12-02/WITNESS.md` W2: a code method for sums and tables.

235. **compute.figure 1.0.0 recomputes a stated figure from the selected cells of a table, by code, with no model.** Slot
     `table`: an object (CSV, UTF-8 with or without BOM, the first row is the header) or an observation (its
     `response.body`, so a CSV the witness fetched; a page that is a challenge or not 2xx gives that reason, as match.text).
     Params `{operation, stated, columns, rows?, decimals? | significant?}`: operation sum, difference, ratio, percentage,
     average or count; `stated` the number as written (optional sign, digits with optional comma thousands groups,
     optional decimals, a trailing % for percentage only; anything else is 422 at the params check, so "about 6" is never
     run); columns 1 to 20 header names; rows 1 to 1000 data row numbers from 1, the header not counted, every row when
     omitted. Decisions the design left open: (1) the cells are taken row by row, then by column in the order given;
     difference, ratio and percentage take exactly two cells a, b (a - b, a / b, a / b * 100), any other count is no
     finding with detail `{cells, needs: 2}`; count counts the selected cells, which need not be numbers. (2) Rounding is
     `decimals`, else `significant` figures of `stated` (decimals = significant - 1 - the stated number's exponent, so it
     can be negative: 13,000 at 2 significant figures has decimals -3), else the decimals of `stated` as written. (3) The
     figure matches when the recomputed value is within half a unit of that last place, inclusive, so a writer who rounds
     half up and one who rounds half even both match (6.65 written as 6.6 or as 6.7); 6.8 does not. (4) (changed by
     decision 282) detail is integers
     and enums only: operation, cells, decimals, computed_scaled and stated_scaled (the values times 10^decimals, rounded
     half even), so a NOT_SUPPORTED record carries the recomputed value (W2.1). (5) A cell that is empty or not a number
     as above (no currency signs, no %, no spaces inside), an unknown column, a row beyond the table, a division by zero
     (ratio, percentage, average of no cells) or bytes that are not UTF-8 CSV: no finding, reason unreadable, with the row
     and column or the cause in detail (W2.2). (6) Exact decimals (Python `decimal`, 60 digits), never floats. Priced as a
     mechanical check over objects (the price list's check, 1 credit; an observation line when the witness fetches).
     Pure: it ships in the methods tarball, and witness-verify re-runs it offline from the record and the table (W2.3).
     Methods library 1.14.0. Tests: `tests_claim/test_compute_figure.py` (RED first, 13 tests). (7) After trilix's holdout
     on d313719 (F1 to F5, RED 08b31af): a fully blank line (no cell with text) is not a data row and is skipped before rows
     are numbered; an empty or missing cell in the selection is unreadable for every operation, count included, so count
     counts cells that hold text; a selected column named more than once in the header is unreadable `{column}`; a row
     number given twice is refused at the params check (422); sum and average over no cells are unreadable `{cells: 0}`
     (count over no cells is 0 and can match); only ASCII digits are numbers, in cells and in `stated`.

### Builder decision, a seal naming a public chain (236; branch fix/public-anchor-any-state, stacked on feat/w2-compute-figure)

trilix's probes H8 and H9 on PR #9 (optional, not blocking).

236. **A seal that names a public chain is never read as sealed on OneDroid's own chain only; a public-chain anchor that did
     not land with a transaction fails the seal (not-landed).** The notary reports status "landed" only when every anchor
     landed with a tx_hash (notary.py), so only a hand-edited seal has a base-sepolia anchor "landed" with tx_hash null (H8)
     or "pending" (H9) next to a timed lab-qbft anchor. Before this, `landed_anchors` dropped such an anchor, so the record
     read as own-chain-only everywhere: record.valid record-valid `anchored-own`, the view `no_public_time`, witness-verify
     PASS seal with the own-chain INFO, record.disclose "with no public time". (1) `recordcheck.names_public_chain(seal)`:
     any anchor names a `PUBLIC_CHAINS` chain, whatever its state; `own_only` is false when it does. (2)
     `recordcheck.public_not_landed(seal)`: a public anchor whose state is not landed or that has no tx_hash; `_seal_errors`
     adds not-landed, so record.valid 1.3.0 gives record-invalid `failed: seal`. (3) witness-verify: FAIL seal "a
     base-sepolia anchor did not land with a transaction". (4) record.disclose 1.3.0 refuses such an original with 422
     record-not-anchored, and the view shows `sealed: null` without `no_public_time`. Methods library 1.15.0. Tests:
     `tests_claim/test_public_anchor_any_state.py` (RED first, 9 tests; `FakeNotary.overrides`).
237. **No reader takes a time from a seal that a public anchor breaks.** A second base-sepolia anchor that did not land with a
     transaction (236), or landed without a readable block_time (234), next to a landed, timed one (trilix H12): record.valid
     and witness-verify failed the seal, but `anchor_time` took the earliest landed public time and ignored the broken anchor,
     so the view showed `sealed` with the good anchor's time and record.disclose answered 200 "sealed at" it. The one rule:
     `recordcheck.public_time_broken(seal)` (a public anchor not landed with a transaction, or landed without a readable
     time) makes `anchor_time` None. The view then shows `sealed: null` without `no_public_time` and `first_published` falls
     back to kept_at ("server"); record.disclose answers 422 record-not-anchored. The 234 half was already on dev (#9); this
     fixes it with 236 in one place. Library stays 1.15.0 and record.* 1.3.0 (neither merged nor deployed before this fix;
     tarball re-archived). Tests: `tests_claim/test_public_anchor_second.py` (RED first, 6 of 12 fail; `FakeNotary.extra`).
238. **The claim and its evidence can't be the same text (judge.supports 1.3.0, D122): every occurrence of the claim in an
     evidence text is masked before any model sees it.** `judge_supports.self_reference_spans(statement, visible)`: the
     statement canon/1 normalised and both sides read as casefolded tokens (`_sr_tokens`: `[^\W_]+` words, the datamark a
     space; in a script written without spaces (Han, Hiragana, Katakana incl. halfwidth, Bopomofo, Thai, Lao, Khmer, Myanmar)
     every character is one token, so a claim inside a longer Chinese, Japanese or Thai sentence is found (trilix holdout on
     #12, H1/H2); Unicode format characters (soft hyphen, zero-width space/joiners, bidi marks, word joiner, BOM) inside a word
     do not split it and stay inside the masked span), so case,
     quote style, dashes, punctuation, line breaks and extra spaces do not matter; an occurrence is a contiguous run of the
     statement's words of at least min(len(S), max(5, ceil(0.6 x len(S)))) words (the whole claim, the claim inside a longer
     sentence, a long fragment; a price table's "$20 a month" against "Pro costs $20 a month" is not one), widened over the
     punctuation touching it. `mask_self_reference` replaces each span with spaces in a copy of the item (same length, newlines
     kept, so every other offset holds); `prepare` masks first, and the masked items are what every model sees (chat and
     decision) and what every quote is verified against, so a quote of the claim's own text never verifies. An item left with
     no word stays in place (sources keep their numbers, no unreadable stop); when something was masked and no item has a word
     left, no model is called: no finding, reason `self-reference` (a new no-finding reason in `schemas.NULL_REASONS`).
     `detail.self_reference` lists the masked spans as `{source, start, end}` (offsets only, never text; `schemas._detail`
     accepts this list). Tests: `tests_claim/test_d122_judge_a.py` `SelfReferenceRule`, `test_1_through_the_api_...`,
     `test_5_...`.
239. **The same-document note: an item that held the claim and still has other text, or the item `options.claim_source`
     names, is noted, and nothing else moves.** Michal's price-list case (the claim and the price table on the same page) is
     judged as usual. `detail.same_document` (source indices, from `judge_supports.same_document_sources` and
     `service.same_document`) and `detail.note` "the claim and its evidence are inside the same document". `options.claim_source`
     is exactly one of `{"sha256": <64 lowercase hex>}` (an evidence object with that sha256) or `{"url": <http(s) URL>}` (an
     observation whose requested or final URL is the same with scheme and host lowercased, path kept); anything else, or the
     option on another method, is 422 invalid-options; `options_used.claim_source` records it when given. Tests:
     `SameDocument`, `test_9_claim_source_note_through_the_api`, `test_claim_source_shape_is_checked`.
240. **Option A is the default: after an agreed judged-supports on an assertion-true claim the witness makes ONE exception
     check, and a broken check never lets a green through.** `WITNESS_JUDGE_CHECK_MODEL` (no default; a plain OpenRouter id,
     routers, aliases and variants refused at start as for an unlisted id, `judge.check_model_from_env`) is called as an
     unlisted chat model with the measured prompt `prompts/judge.supports-1.3.0-exceptions.txt` (PREAMBLE + EXC of the D116
     run, byte for byte) over the same masked, datamarked input (`Judge._exception_check`). `judge_supports.exception_check`:
     `exceptions` must be a list of objects in the answer's first JSON object; each is verified as a quote over the masked
     items, one wholly in reliance lines dropped. Any verified passage gives judged-partly-supported (NOT_SUPPORTED); a
     missing, empty, unparseable or wrongly shaped answer, or a failed call, gives no finding, reason
     `exception-check-failed` (CANNOT_WITNESS, trilix Q3); no passage keeps the support. No other finding and no
     assertion-false claim is checked. `judgment.exception_check` = {state ok|failed, model, version, prompt_sha256,
     raw_output_sha256, verified [{source, start, end}], rejected}; without a check model it is `{"state": "not-configured"}`
     on every supports record, never silent. The model's `what_it_limits` prose is never stored or returned, and the check's
     raw output is not kept in the 24 h judge-output store (Q4: only the judge runs' are). `js.decide(...,
     check_output=...)` replays it. GET /v1/methods: judge.supports gains `check_model` and `exception_prompt_sha256`.
     Methods library 1.16.0. Tests: `ExceptionCheckDecision`, `AThroughTheApi`, `CheckNotConfigured`, `Versions`.
241. **A judge.supports claim is priced per claim (D116, trilix Q1, Q2): max(10, ceil(sum of its calls' usage.cost x 1.055 x
     2 / US$0.001)) + the run fee 2, with no check line.** `judge.claim_lines`: a `judgment` line (model_run at least, with
     `cost_usd` = the sum of the usage.cost the calls reported, the exception check included, left out when none reported
     one) and a `run-fee` line (2). Each call adds its share, usage.cost x 1.055 x 2 / US$0.001, summed exactly and rounded up
     once (`judge._claim_share`): a listed call without usage.cost adds 0 (the floor covers it); an unlisted run of
     `options.models` keeps its own per-run cap inside the sum (WM-4, design note 2.5): its share is never above
     max_credits_per_run, an unlisted answer without usage.cost adds its estimate less the run fee (R4, R5), a failed unlisted
     call without usage.cost adds 0, and a claim whose only calls were such failed unlisted ones has a 0-credit judgment line
     (R4: the run fee only). model-over-cap still refuses before any call. The exception check has no caller cap (the witness
     chooses it). A claim that called no model (self-reference, injection, unreadable, untrusted evidence, too few models)
     costs the run fee only. Own key: the judgment line is 0 credits, paid_by own-key, the run fee stays (since decision 248: only when the
     caller named an unlisted model). The price factor of
     a listed model no longer sets a per-run floor for judge.supports (one floor per claim). Mechanical methods and
     observation lines are priced as before. Existing price tests moved from per-run lines to the judgment + run-fee lines
     (test_witness_pricing, test_witness_models, test_judge_api, test_integration, test_own_key, test_witness_reasoning,
     test_judge_writer_vendor). Tests: `PricePerClaim`, `test_1_through_the_api_nothing_left_no_model_run_fee_only`.
242. **A count-shaped selection falls through the ranking, and a run that never answered adds no judgment (D122 PR 1b,
     trilix f7bee4dd).** Dev's rank-1 judge answered HTTP 429 to every call, and `{count}` took the top `count` and nothing
     else, so every default judge.supports check ended model-unavailable and still cost 10 + 2. Now, for the default and
     `options.models {count, require?}` only: a run that ends `model-unavailable` or `timeout` passes its turn to the next
     ranked model (`Judge.run(fallback=...)`, the rest of the ranking from `_judge_checks`), until `count` runs have answered
     or the ranking runs out. W1b holds: with `options.writer` the fall-through list is the ranking after the maker's models
     are dropped. `require` holds: agreement counts answered runs only (`js.agree` already skips runs without a finding).
     `options.models.ids` never falls through (the caller named its models). On an own key a status that refuses the key
     itself (401/402/403) does not fall through, so model-key-rejected is decided as before. A run that answered, whatever
     it said (silent, no verified quote, wrong shape), is not replaced. The record: `judgment.runs` and `judgment.models`
     list every attempted run in calling order with its note, `agreement.count` stays the count asked, `options_used.models`
     keeps its shape (the ids the count first resolved to), and, only when a fall-through ran, `judgment.fallthrough`
     `{answered: [ids], failed: [{model, note}]}` (ids and notes, no prose). Price (`judge.claim_lines`): a run that ended
     model-unavailable or timeout (`ModelSpec.answered` False, now set for listed runs too) with no usage.cost adds no
     judgment, listed or not; a claim on which no model answered has a 0-credit judgment line and costs the run fee 2 only; a
     claim judged by a fallen-through model is charged once, max(10, ceil(sum usage.cost x 1.055 x 2 / US$0.001)) + 2.
     Unlisted caps and own key unchanged. LISTED_RULE (GET /v1/price, GET /v1/models) states the fall-through and the
     no-answer price. Nothing under claim_witness/methods changed (judge.supports stays 1.3.0, library 1.16.0). Replaced
     test: `test_witness_pricing.ListedAtCost.test_listed_failed_run_is_the_minimum` (now `..._is_the_run_fee_only`). Tests:
     `tests_claim/test_d122_fallthrough.py`, `test_witness_pricing.Texts.test_listed_rule`.
243. **The cascade is an option (judge.supports 1.4.0, library 1.17.0, D122 PR 2): `options.cascade: true` runs the measured
     D119/D120 cascade instead of `options.models`.** Config: `WITNESS_JUDGE_CASCADE_FILE`, exactly `{"stage1": [3 distinct
     decision model ids], "stage2": id, "stage3": id}`, plain OpenRouter ids (routers, aliases and variants refused); on dev
     the ConfigMap `claim-witness-judge-cascade` made from `k8s/claim-witness-judge-cascade.json` (`k8s/claim-dev.yaml` holds
     names only and no ConfigMap, as for the model list); unset or absent (the volume is optional) means `options.cascade` answers 503
     `cascade-not-configured`, as it does without `WITNESS_JUDGE_CHECK_MODEL`; a file that is there but invalid stops the
     process. The rule is pure, in the tarball (`judge_supports.run_cascade`; `Judge.run_cascade` only calls the models).
     Stage 1: the three decision models (in parallel) and one check call by the check model, SHOWS
     (`prompts/judge.supports-1.4.0-shows.txt`) when all three agree on judged-contradicted, else the exception prompt. Stage 1
     closes only when all three ran with note ok, agree, and the check answered with no verified quote: judged-supports
     (SUPPORTED), judged-contradicted (NOT_SUPPORTED), judged-silent (CANNOT_WITNESS). A failed or unparseable check, or the
     direction's field not a list, never lets Stage 1 close (an answer without the field holds no quote). Stage 2
     (`-stage.txt`, the D119 STAGE_TASK) closes when its verdict agrees with the Stage 1 majority (supports -> judged-supports,
     partly and contradicts -> judged-contradicted, silent -> judged-silent; no majority: any verdict agrees), no quote is
     rejected and it has a verified quote (or is silent). Else Stage 3: the stage prompt + `-others.txt` + what the earlier
     readers said (each Stage 1 model's finding, Stage 2's verdict and its verified quotes as text, the D120 `said`): no
     verdict -> no finding, `cascade-failed`; a non-silent verdict without a verified quote or with a rejected one -> no
     finding, `judges-disagree`; else supports/partly/contradicts/silent -> judged-supports / judged-partly-supported /
     judged-contradicted / judged-silent. Stage 2 and 3 ask with max_tokens 4096 (as measured). Refused, 422 invalid-options,
     nothing run or charged: with `options.models` or `panel`, with `second_question`, on an assertion-false claim.
     `options.writer` (Q5): every cascade model of the writer's maker is skipped and recorded `skipped: true`; a skipped
     Stage 1 model means Stage 1 cannot close; Stage 2 and 3 both skipped (or Stage 3 skipped after Stage 2 did not close) is
     no finding, `cascade-no-reader` (two new reasons in `schemas.NULL_REASONS`). A check model of the writer's maker is
     skipped too (trilix on #14: a checker of the writer's maker never decides whether a green closes): no check call,
     `check` {state "skipped", skipped: true, prompt_sha256 and raw_output_sha256 null}, and, as with a broken check, Stage 1
     cannot close (`tests_claim/test_d122_cascade_check_skip.py`). The plain option A path is unchanged. `judgment.cascade` = {closed_at (the last stage reached), stages [{stage, model, version, finding, note,
     verified [{source, start, end}], rejected, raw_output_sha256, skipped?}], check {direction, state, model, version,
     prompt_sha256, raw_output_sha256, verified, rejected}, prompt_sha256 {stage, others}, questions_sha256}; the rest of
     `judgment` is models (in call order), rubric_version, sampling, injection_flags, input_sha256, questions_sha256. No
     prose anywhere: the models' holds_for, what_it_limits, missing and note are parsed away, and no cascade or check raw
     output goes to the 24 h judge-output store (Q4). `options_used` = {accept_untrusted, allow_provider, cascade: true,
     writer?, claim_source?} (no `models`: the cascade fixes them); a plain call's has no cascade key. Price: decision 241 over
     every call made (Stage 1 x3, the check, Stage 2, Stage 3); a cascade call that ended model-unavailable or timeout never
     answered and adds no judgment (decision 242), so a cascade on which no call answered costs the run fee 2 only; it has no caller cap; own key: judgment 0 + run fee 2. A
     plain call is 1.3.0's in every byte but the version: the 1.3.0 prompt files are renamed to 1.4.0 byte for byte (same
     hashes). GET /v1/methods: judge.supports lists `cascade` {stage1, stage2, stage3} (null when not configured) and
     `stage_prompt_sha256`, `others_prompt_sha256`, `shows_prompt_sha256`. `js.decide(..., cascade_outputs={stage1, check,
     stage2, stage3})` replays it; the vectors replay seven cascades (closing at each stage, judges-disagree,
     cascade-failed, a broken check). The price texts already say "every model call made for the claim"; LISTED_RULE's
     parenthesis names the cascade's calls too. Tests: `tests_claim/test_d122_cascade.py` (RED d7df877 + 144a4cc),
     `tests_claim/test_d122_cascade_ops.py` (the manifest's env and optional mount, and the cascade file it names).
244. **A plain call does not ask a check model of the writer's maker (judge.supports 1.5.0, library 1.18.0, D122 option 2;
     trilix 336814f4, design note claims-verification notepad `designs/2026-12-02-d122-plain-check-writer-note.md`).** A
     checker of the writer's maker never decides whether the writer's green stands (W1b); decision 243 did the same for the
     cascade. Rule: on a plain judge.supports call (no `options.cascade`) with `options.writer`, when the exception check
     would apply (an agreed judged-supports on an assertion-true claim) and the check model's maker is among the writer's
     excluded makers (the cascade's maker test: `_canon_maker(vendor)` or `_canon_maker` of the id's prefix against
     `writer.excluded`), the check is not asked: no finding, reason `exception-check-skipped` (a new reason in
     `schemas.NULL_REASONS`), outcome CANNOT_WITNESS. Record: `judgment.exception_check` = `{"state": "skipped", "model": <the
     check model id>}` and nothing else. Price: the check is not charged (nothing is added to the model runs); the call's price
     is otherwise unchanged (decision 241 over the calls made). Where the check would not apply (judged-silent,
     judged-contradicted, or an assertion-false claim) nothing changes and there is no `exception_check`; a writer of another
     maker still gets the check once; with no check model configured the `not-configured` path is unchanged; the cascade
     path is unchanged. The rule is pure, in the tarball: `js.apply_exception_check` with state "skipped" gives (None,
     `exception-check-skipped`), and `js.decide(..., check_output=js.CHECK_SKIPPED)` replays it (`exception_check`
     {"state": "skipped"}); the witness calls `Judge.run(..., skip_check=True)`. The vectors replay one skipped check
     (`check_skipped: true`). Versions: judge.supports 1.5.0 (it changes what a record can conclude, and 1.4.0 records exist
     on dev), library 1.18.0; the six 1.4.0 prompt files are renamed to 1.5.0 byte for byte (same hashes). Tests:
     `tests_claim/test_d122_plain_check_skip.py` (RED bd5370e).
245. **One time limit for a whole judge.supports call (judge.supports 1.6.0, library 1.19.0, D122 follow-up; trilix chose
     option A, corr d122-judge-2026-12-02, message 928bc15c; design note claims-verification notepad
     `designs/2026-12-02-d122-total-deadline-note.md`).** Each model call had its own timeout and nothing bounded the whole
     call: since PR 1b fall-through, the check and the cascade's stages could hold one of the 8 job slots for minutes. Rule:
     `WITNESS_JUDGE_DEADLINE_S` is the seconds a judge.supports call may take from its first model call to its last answer,
     default 120, a number above 0 and at most 3600; anything else (empty, not a number, out of range) stops the process
     (SystemExit), as an invalid models file does. `Judge.deadline_s` holds it and GET /v1/methods shows it as judge.supports
     `deadline_s`; `k8s/claim-dev.yaml` sets "120". Each model call (decision, chat, the exception check, every cascade call)
     gets min(its own timeout, the time left) as its HTTP timeout and thread join. No new call or batch starts with less than
     `judge.DEADLINE_MIN_START_S` (10) left; the first batch (or Stage 1) always starts. Record shapes: (1) fall-through stops
     at the deadline: a model not asked is not in `judgment.runs`, and `judgment.fallthrough` (made when needed, answered and
     failed as before) gains `"stopped": "deadline"`; the finding is what the runs that answered give. (2) The plain exception
     check that cannot start: `judgment.exception_check` = `{"state": "not-run-deadline", "model": <the check model id>}`, no
     finding, reason `exception-check-failed`, outcome CANNOT_WITNESS (`js.apply_exception_check` with state
     "not-run-deadline"; replayed by `js.decide(..., check_output=js.CHECK_DEADLINE)`). (3) The cascade: the same deadline
     across Stage 1, the check, Stage 2 and Stage 3; a call that cannot start is never sent and `ask` answers (None,
     "deadline") to `js.run_cascade`. The Stage 1 check that cannot start is state `not-run-deadline` (prompt and output hashes
     null; Stage 1 cannot close); a Stage 2 or 3 that cannot start is a stage entry with note "deadline", no finding and no
     quotes, the cascade ends with no finding, reason `judge-deadline` (a new reason in `schemas.NULL_REASONS`), and
     `closed_at` stays the last stage that ran. Replayed by `cascade_outputs` {<stage>: `js.DEADLINE`}. Price: no new charge.
     A call never made costs nothing. A call the deadline cut short (it ended timeout at a timeout capped below its own) has
     no usage.cost and is priced as any call that did not answer (decision 242): it stays in `judgment.runs` /
     `judgment.models` and among the priced calls, plain runs, the exception check and cascade stages alike, so a claim on
     which no model answered has one shape whatever ended its calls: a `judgment` line of 0 credits plus the run fee (2)
     (trilix's review of #19, (a) and (b); the first cut of this decision left a cut call out of the priced calls, which gave
     a claim whose only call was cut no `judgment` line). A deadline under `DEADLINE_MIN_START_S` is accepted but leaves
     room for the first batch only (no fall-through, no exception check): the start-up says so in one line
     (`judge.deadline_line`, printed after the check model's line; review (c)). The vectors
     replay one plain check that could not start (`check_deadline: true`) and one cascade whose Stage 3 could not start
     (`deadline_cascade_outputs` = the outputs of the stages that ran, `deadline_stages: ["stage3"]`), both turned back into
     the sentinels on replay. The cascade case does not use the key `cascade_outputs`: a 1.4.0 reader replays those as they
     stand (as `test_d122_cascade` test_27 does), and without the sentinel the case would end `cascade-failed`, so it gets
     its own key that an older reader skips. Versions: judge.supports 1.6.0 (it
     changes what a record can say: `stopped`, `not-run-deadline`, `judge-deadline`), library 1.19.0; the six 1.5.0 prompt
     files are renamed to 1.6.0 byte for byte (same hashes). Tests: `tests_claim/test_d122_deadline.py` (RED ef8fd0d).

### Builder decision, an S3 blob store and the move command (246; branch feat/blobs-s3, merged with main 91d77df)

Source: trilix d607e595 (corr witness-blobs-homelab-2026-12-02); Michal, Slack C0C2V4LADEK 1796245326.455919: the homelab
cluster holds blob storage until Azure Poland roles are granted. The store itself (armarium-lab, its CA, the bucket, the
Secret) is loom-armarium's.

246. **An S3 blob store, the fourth BlobStore (`S3BlobStore`): an S3-compatible bucket, path-style, AWS SigV4 over urllib, no SDK; selected by an
     `s3+https://host:port/bucket` WITNESS_BLOB_URL; and `python -m claim_witness blobs move --to URL` to move every blob to
     another store later (homelab to Azure).** (1) Same contract as AzureBlobStore: `put`, `get` (absent -> None), `delete`
     (absent is not an error), `list`, `list_modified` (ListObjectsV2, paged by continuation token, LastModified as epoch);
     a store that is down or refuses (any status but the expected ones, a TLS failure, a timeout) is `BlobError`, so every
     P3 rule of decision 232 (503 `evidence-store-unavailable`, a failed move keeps the files in the database, the sweep
     retries) holds unchanged. (2) Selection by scheme, not a second setting: `s3+https://` cannot be mistaken for an Azure
     container URL, and `s3+http://`, `s3://` and anything else stop the start naming WITNESS_BLOB_URL (the credentials never
     travel in clear). The URL holds exactly one bucket and no credentials, query or fragment. Settings:
     `WITNESS_BLOB_S3_ACCESS_KEY_ID_FILE` and `WITNESS_BLOB_S3_SECRET_ACCESS_KEY_FILE` (one key each, printable ASCII without
     spaces), `WITNESS_BLOB_S3_CA_FILE` (PEM; unset = the system's trust), `WITNESS_BLOB_S3_REGION` (default `us-east-1`,
     signed into the credential scope). (3) Keys: read from their files on every request (a rotated Secret is used without a
     restart), never an attribute, never in a repr (`S3BlobStore(https://host:port/bucket, region r)`), an exception or a log
     line; an S3 error body (which can name the access key id) is never repeated; a bad key file stops the start naming the
     variable, never its content. (4) TLS is always verified (`ssl.create_default_context`, CERT_REQUIRED and hostname
     check, asserted at construction); there is no option to turn it off, and an `http://` endpoint is refused. (5) Both key
     files absent = the optional Secret is not mounted yet: no store, one start-up line says so, and the start-up guard of
     decision 232 (`require_store`) still refuses to start once any file lives only in the store (see (8)); one file
     without the other, or a CA file that does not load, stops the start. (6) The move command reads the source from WITNESS_BLOB_URL and builds the target
     from `--to` with the same URL rules and settings; it copies only the keys the target lacks (a target blob that exists is
     never overwritten, even when it differs), then reads every source blob on both sides and compares sha256, and prints one
     line of counts (`source target copied already verified mismatched missing target_only`), never a key. Exit 0 only when
     every source blob is in the target with the same bytes; a mismatch or a store failure is exit 1 and a re-run is safe.
     (7) `k8s/claim-dev.yaml` (store facts from loom-armarium, names checked by trilix 7193884f): the S3 settings on the
     api container only; `WITNESS_BLOB_URL` `s3+https://witness-blobs.armarium-lab.svc.cluster.local:9000/witness-dev`
     (Versity S3 Gateway v1.11.0, plain SigV4, path-style, bucket `witness-dev`), region `us-east-1`; the key files from
     the optional Secret `witness-blobs-s3` (keys `access-key-id`, `secret-access-key`; defaultMode 0440 with the pod's
     fsGroup, so the non-root container reads them); the CA from ConfigMap `armarium-ca` key `ca.crt` (the homelab CA
     already mounted for the notary); `WITNESS_BLOB_KEEP_DB_COPY` `1`. Nothing applied to a cluster; dev rolls only after
     trilix's holdout passes on the PR head. (8) The ADDENDUM (trilix 7193884f): **`WITNESS_BLOB_KEEP_DB_COPY=1` keeps the
     database copy** while the store is homelab (one 20 GiB disk, one node, no replica, no backup; Postgres has the
     `pg-backup` CronJob, so the database copy is the backed-up one). A move then puts, reads back and checks sha256 as
     before, and marks the row in_blob with sha256 and size but keeps `data` (the migration 011 CHECK allows it). Reads try
     the store first; when it does not give the recorded bytes back (down, missing, altered, or no store) and the row still
     holds a database copy with the same sha256, that copy answers (one log line, no key, the observation id's first 12
     characters); both bad is still 503 `evidence-store-unavailable`. The sweep never moves a kept copy twice. Unset, 0,
     false, no or off is decision 232's drop after a verified move; any other value stops the start naming the variable.
     ⚠️ **Only the manifest keeps the copy**: the code allows drop mode with any store, S3 included, so "keep the database
     copy while the store is homelab" holds only because `k8s/claim-dev.yaml` sets `WITNESS_BLOB_KEEP_DB_COPY` `1`. Never
     set it to 0 while WITNESS_BLOB_URL points at armarium-lab; the copies go only by `blobs drop-db-copies` after the move
     to Azure (trilix's review of PR #16). An HTTP error answer from any store (S3, Azure, the token exchange) is closed
     where it is caught, never left to the garbage collector (same review; `tests_claim/test_blob_store_close_httperror.py`).
     The start-up guard counts only the files that live in the store alone (`count_blob_only_files`: in_blob and no
     database copy), so it is right in both modes: in drop mode every moved file counts as before, in keep mode the pod
     starts without the store and reads from the database. The start line names the store and the mode
     (`blobs.mode_line`: "database copy kept" or "database copy dropped after a verified move"). (9) **`python -m
     claim_witness blobs drop-db-copies`**, the separate step after the move to Azure (`blobs move --to <azure url>`, then
     WITNESS_BLOB_URL set to Azure): refused (exit 2) unless WITNESS_BLOB_URL is an Azure store (`AzureBlobStore`), since a
     homelab file must keep its copy; needs WITNESS_DATABASE_URL. It lists every row in_blob with a database copy, checks
     each against the store (the key is listed and the blob's sha256 is the recorded one), and drops nothing unless every
     one verified (a mismatch or a missing blob is exit 1; a store failure is exit 1 with nothing dropped). The drop clears
     only rows whose sha256 still matches, in one transaction; a re-run finds no copy and drops nothing. One line of
     counts (`db_copies store_blobs verified mismatched missing dropped`), never a key. (10) **No NetworkPolicy is relied
     on**: prov-poland-aks runs with networkPolicy none, so nothing in the code, the manifest or this decision assumes the
     store is reachable only from the witness; the bucket-scoped key in `witness-blobs-s3` is the only guard (accepted for
     dev), and the files a private observation keeps are sealed boxes either way. No signed format, method, vector or
     methods tarball changes; `claim_witness/methods/` untouched. Tests: `tests_claim/test_blob_store_s3.py` (RED first):
     the module's signer and the test's own step-by-step signer both reproduce AWS's documented S3 SigV4 examples (GET
     Object `f0e8bdb8...`, GET Bucket Lifecycle `fea454ca...`, List Objects `34b48302...`; access key AKIAIOSFODNN7EXAMPLE,
     2013-05-24), and a local HTTPS fake S3 (throwaway CA from `fake_seal.make_tls`) checks every request's signature with
     the test's signer at a fixed clock; `tests_claim/test_blob_store_keep_db_copy.py` and its Postgres twin
     `test_blob_store_keep_db_copy_pg.py` (RED first) for (7)-(10).

### Builder decision, search says how each hit matched (247; branch feat/search-matched-by from main 00c9d2e)

247. **Label the hits, do not hide the meaning ranking.** A real embedder gives every text a small positive cosine to every
     other, so `_rank` (which keeps every candidate with cosine > 0) made hybrid answer a full page for any query: on production
     `https://onedroid.ai/evidence/search/zqxjvwkplm.md` answered 20 records titled "matching" (3 Dec 2026). A similarity floor
     cannot fix it: on dev, with `openai/text-embedding-3-small`, the made-up word had the highest top cosine of ten queries
     (0.368, against 0.345 for "page is live" and 0.158 for "banana smoothie recipe"; 43 embedded records), so any floor that
     drops it drops real queries too. Instead each hit says `matched_by` (`keyword`, `meaning`, or both, in that order) and the
     answer says `keyword_hits` (a yes or no over all pages: on a later page of keyword mode it is one extra one-row query,
     never a count, so it cannot include what the reader may not see). In hybrid, every record that holds the words comes
     before every record found by meaning only; within each group the reciprocal-rank order stands (so a record with no
     embedding that holds the words no longer falls below a meaning-only one). Semantic mode labels every hit `meaning` and has
     no `keyword_hits` (it runs no full-text match). A listing with no words carries neither field. No signed format, method,
     vector or methods tarball changes; `claim_witness/methods/` untouched. Tests: `tests_claim/test_search_matched_by.py`
     (RED first; `NoisyEmbedder` adds one shared axis to `FakeEmbedder`, the shape of a real embedding space) and its Postgres
     run in `test_graph_search_pg.py`.

### Builder decision, own key and the run fee (248; branch fix/own-key-listed-no-run-fee on main 00c9d2e)

248. **An own-key claim pays the run fee only when the caller named an unlisted model.** The BFF bills an own-key check
     nothing for listed runs and holds a run fee only for the unlisted ids the caller names (onedroid-bus
     `internal/bff/modelkeys.go:476-502`, `ownKeyCall` and `ownKeyRunFeeHold`), settling to this witness's price, never above
     the hold; Michal's word of 26 Nov ("use the service with zero credits", Slack C0CDYK0D6KW 1795683870.646739) and the BYOK
     design's rule 3 ("Own-key mode: 0 credits charged, no hold"); ruled by trilix on 3 Dec. This witness's own-key answers said
     `run-fee 2` on every claim ("listed models or not"), so a listed-only answer showed 2 credits the account was never
     charged. Now `judge.claim_lines(own_key=True)` gives `[{judgment, 0, paid_by own-key}]` (no judgment line when no model
     was called) plus `{run-fee, 2}` once per claim when any run is an unlisted model the caller named
     (`ModelSpec.named`, set in `Judge.resolve` for an `options.models.ids` entry that is not listed). The exception
     check and a cascade's stages are unlisted ModelSpecs the witness chooses (`named` False): they add no run fee on an own
     key. Paid claims are unchanged. `unlisted_models.own_key` on GET /v1/price says so. No signed format, method, vector or
     methods tarball changes. Tests (RED first): `test_own_key` (price shape, price-list text), `test_witness_pricing`
     (listed own-key 0), `test_d122_cascade` 25 (cascade own-key 0), `test_d122_fallthrough`
     `test_own_key_run_fee_only_for_a_model_the_caller_named_that_is_not_listed`; the unlisted own-key tests in
     `test_witness_pricing` and `test_witness_models` keep the run fee of 2.

### Builder decision, a search for a record id finds that record first (249; branch fix/search-record-id-first from main 16f7a49)

249. **A query that is one record id answers that record first.** On 3 Dec 2026 a search for a public record's own id answered
     it third on production and fifth on dev, with `keyword_hits` false on dev: a record's id is not one of its indexed words,
     so only the meaning ranking found it. When `q`, trimmed, is exactly 64 hex characters (either case) naming a public kept
     record that is not taken down and passes the method, outcome, since and browse filters (`_id_hit`, one
     `search_records([], ..., only={id})` call, so both storages decide visibility as they already do), that record is
     position 0 of the whole answer, in keyword and hybrid mode: `matched_by` starts with `keyword` (the query names it
     exactly) and `keyword_hits` is true, so the evidence site's "no public record contains" line (which reads only
     `keyword_hits` and the labels `keyword`/`meaning`) does not fire. It is never repeated on a later page. Semantic mode runs
     no full-text match and is unchanged. A private, taken-down, filtered-out or unknown id changes nothing, so an id
     reveals nothing a search would not. No signed format, method, vector or methods tarball changes. Tests (RED first):
     `tests_claim/test_search_record_id.py` and its Postgres twin in `test_graph_search_pg.py`.
250. **A page that did not load is not judged (judge.supports 1.7.0, library 1.20.0; brief witness-render-video-2026-12-04
     part 2).** In D106 (2 Dec, 48 public Bluesky claims) the one wrong finding was a page that builds its numbers in the
     browser: the capture still held its placeholder zeros and the judge read them as a contradiction. Part 1 makes the
     fetcher wait for the data and record `render.settled_by` (README_FETCHER, Render until loaded). Now
     an observation item is held back before any model is asked when (`judge_supports.page_not_loaded`, pure, in the
     tarball): its capture ended on the settle deadline (`render.settled_by` `deadline`) -> `settle-deadline`; its visible
     text holds two or more template expressions (`{{ stats.downloads }}`) -> `unfilled-template`; or its whole visible text
     is at most 200 characters and a line of it is only a loading or enable-JavaScript notice -> `loading-placeholder`.
     The stop is `page-not-loaded` (a new reason in `schemas.NULL_REASONS`; after too-large, possible-injection and
     unreadable), outcome CANNOT_WITNESS, and `detail.page_not_loaded` is `[{source, why}]` (the signer accepts exactly
     that shape, `why` one of the three). It is priced as every stop before a model: the run fee only (decision 241). One
     template example in a real page, or the word "loading" in a long one, is judged as before; an observation from an older
     fetcher (no `render`) is decided on its text alone. The six 1.6.0 prompts are renamed 1.7.0 byte for byte (their
     sha256 are pinned in the test). Tests (RED first): `tests_claim/test_page_not_loaded.py`.

     **What page-not-loaded does not do (1.7.0's limits, from trilix's review of #32).** The text rules are a short list
     of shapes, not a judgment that a page loaded:
     - **Held back although it loaded:** a real tutorial page that shows two template examples (`{{ user.name }}`,
       `{{ user.email }}`) is `unfilled-template`. That is a judgment the witness does not make (CANNOT_WITNESS), never a
       wrong finding.
     - **Not caught, so the text goes to the model as before:** "Loading data, please wait..." (the comma breaks the
       loading-line rule), JavaScript template literals (`${stats.members}`), Handlebars blocks (`{{#if stats}}`,
       `{{#each rows}}`), and skeleton values such as `--` on a capture that ended `network-idle`. Only the settle
       deadline label is reliable for a page that builds its numbers from a data request; the text rules catch the common
       unfilled shapes and nothing more.
     - **Judged on purpose:** a long loaded page with one loading line in it ("Loading comments..." under an article): the
       loading-placeholder rule applies only when the whole visible text is at most `PLACEHOLDER_MAX_CHARS` (200).
251. **The judge can be shown the screenshot (judge.supports 1.8.0, library 1.21.0; brief witness-render-video-2026-12-04
     part 3).** Opt-in with `options.screenshot: true` (a plain call; refused with `options.cascade`, 422 invalid-options).
     Each observation's `screenshot.png` is cut to its top 2000 rows (`judge_supports.screenshot_for_model`, pure: the
     scanline stream is truncated and IHDR/IDAT/IEND written again, so the pixels are never re-encoded and the cut's rows
     are the observation's own first rows; an interlaced or non-truecolour 8-bit PNG taller than that, or a file that is not
     a PNG, is not sent) and goes after the text, as an `image_url` data-URL part of the user message, to every chat model
     the models file marks `"images": true` (chat only; a decision model, the exception check and an unmarked model get the
     text alone, byte for byte as 1.7.0). The consent rule is the text's: a private claim needs `options.allow_provider`.
     Quotes are verified against the visible text exactly as before: an image is never a place a quote can point into, so
     the screenshot helps a model read the page and never replaces its text. The record says what was sent and to whom:
     `judgment.screenshot {items: [{source, sha256, rows}], models: [ids]}` (empty lists when nothing was sent or no model
     was asked) and `options_used.screenshot: true`. The image tokens are in each run's `usage.cost`, so the per-claim
     price (decision 241) includes them; an unlisted model's over-cap estimate does not count them. Without the option
     every request and record is 1.7.0's but the version. The six 1.7.0 prompts are renamed 1.8.0 byte for byte. Tests (RED
     first): `tests_claim/test_judge_screenshot.py`.

     **What a verifier can reproduce, and what a screenshot costs (trilix's review of #33).** The record's
     `screenshot.items[].sha256` is the sha256 of the PNG bytes sent. For a screenshot of at most 2000 rows that is the
     observation's own `screenshot.png`, byte for byte, so anyone holding the observation reproduces it. For a taller one
     the cut is compressed again by the witness's zlib, and another zlib build (zlib-ng, another level) gives other bytes:
     what anyone can reproduce from the observation's file is the cut's **decompressed scanlines**, the first
     `rows x (1 + width x 4)` bytes (`x 3` for RGB) of the observation's own scanlines; the sha256 itself is reproduced only
     with the same zlib. A screenshot raises a run's price: the model's provider bills the image tokens, and they are in
     the run's `usage.cost` like the text's. How many tokens a 2000-row image costs depends on the model and its
     provider's image pricing, so the price list cannot give one figure; the record's per-run credits show what each run
     cost. Without `options.screenshot` nothing changes.
     Mutant-killing tests added after the review: a palette, greyscale or 16-bit tall PNG is not cut, a chunk with a wrong
     CRC is not sent, a stream shorter than its IHDR is not cut, and a witness whose models file marks no model `"images"`
     records `{"items": [], "models": []}`.
252. **The witness watches a video (`capture: video`; brief witness-render-video-2026-12-04 part 4, the capture half).** In
     D106 three claims were "cannot tell" because their evidence was a video. The fetcher now captures one public video in
     its own sandbox with the binaries and flags social-transcribe uses (yt-dlp through the capture's egress proxy only,
     ffprobe/ffmpeg on the one local file, whisper.cpp `small-q5_1`; README_FETCHER.md, capture: video): `transcript.txt`
     with `[hh:mm:ss]` marks, a frame every 10 s, the media's sha256 (the media itself is not kept). The witness:
     - signs `video {media_sha256, media_bytes, duration_s, frame_interval_s, frames, transcriber {engine, model,
       model_sha256}}` into the observation exactly as part 1's `render`: optional, absent on every other capture, a
       malformed one dropped (`observation.video_of`), a bad one refused by the signer (`schemas.check_observation`);
     - makes `text.canonical.txt` canon/1 of `transcript.txt` (plain text), so judge.supports, match.text and every method
       that reads an observation's text read a video as its transcript, with no method change and no new library version
       (judge.supports reads it as any observation's text; a paraphrase of a sentence the video says is SUPPORTED through
       the fake models);
     - takes `POST /v1/observe {url, capture: "video"}` and url evidence `{kind: "url", url, capture: "video"}` wherever
       `capture: "page"` is taken (not post.by-author, which observes with `capture: post` only); a video observation is
       reused only for a video request (the capture is in the lookup tag);
     - answers a YouTube URL (host `youtube.com`, `youtube-nocookie.com`, `youtu.be`, `youtubekids.com` or
       `youtube.googleapis.com`, or any subdomain of them: `www.`,
       `m.`, `music.`, `gaming.`) without calling the fetcher when the witness has no Apify key (with one, decision 266:
       the video is downloaded through Apify). `POST /v1/observe` is 422 `method-not-applicable` with detail
       `youtube-needs-witness-apify-key`; a claim is CANNOT_WITNESS `method-not-applicable` with
       `detail.note: "youtube-needs-witness-apify-key"`, no fresh observation and no url of that claim fetched (the
       precedent: X, LinkedIn, TikTok for post.by-author). A URL whose host is not YouTube but that yt-dlp resolves to
       YouTube (a page embedding a YouTube player, a short link redirecting there) is refused by the fetcher after its
       metadata call and before any download (`bad-request`, detail starting with the note), and the witness answers it
       exactly as a typed YouTube URL (trilix's review of #35). The video capture's egress proxy refuses every YouTube
       host (`youtube.com`, `youtube-nocookie.com`, `youtu.be`, `googlevideo.com`, `ytimg.com` and their subdomains)
       before any lookup, so even yt-dlp's metadata step sends YouTube no request; that refusal carries the same note;
     - waits for a video capture `FETCHER_VIDEO_TIMEOUT_S` (default 240, the fetcher's own bound) plus 30 s, read from the
       same variable as the fetcher; page and post captures keep `FETCHER_CLIENT_TIMEOUT_S` (45).
     The frames are in the observation for a person and for a later image-reading judge; judge.supports does not send them
     to a model yet. Tests (RED first): `tests_claim/test_video_observation.py`, `tests_fetcher/test_video.py`.
253. **The judge can be shown a video's frames (judge.supports 1.9.0, library 1.22.0; brief witness-render-video-2026-12-04
     part 4b).** The consent is decision 251's, unchanged: `options.screenshot: true` (no new option; refused with
     `options.cascade`, 422 invalid-options, as before; a private claim needs `options.allow_provider`). It now also covers
     every evidence item that is a `capture: video` observation (its observation carries `video`, decision 252; its files
     hold `frame-NNNNNN.jpg`): at most `VIDEO_FRAMES_MAX` (8) of its frames are sent, chosen by
     `judge_supports.frames_for_model` (pure): the frames in time order that are JPEGs (start `FF D8 FF`) of at most
     `VIDEO_FRAME_MAX_BYTES` (1,000,000), a file that fails skipped and not counted toward the 8; with n of them and
     k = min(n, 8), the indices round(i x (n-1) / (k-1)) for i = 0..k-1 (k = 1: the first frame), so a 20-frame video sends
     seconds 0, 30, 50, 80, 110, 140, 160 and 190 at the fetcher's 10 s interval. An audio-only video (no frames) sends
     none; an observation without `video` (any page, or a video whose `video` block the witness dropped as malformed)
     sends no frame. A page observation's screenshot is sent exactly as 1.8.0 sends it. The images go to the same models
     as the screenshot (chat models marked `"images": true`; never the exception check, a decision model or an unmarked
     model), after the text, in evidence order and, within a video, in time order; each `image_url` data URL carries the
     image's own media type, detected from its bytes (`judge_supports.image_media_type`: `data:image/jpeg` for a frame,
     `data:image/png` for a screenshot). The record says what was sent: `judgment.screenshot.items` gains one
     `{source, sha256, frame, second}` per frame (`frame` the file name, `second` its integer second, `sha256` of the exact
     bytes sent, which are the observation's own frame file byte for byte, so anyone holding the observation reproduces
     it); a screenshot's item stays `{source, sha256, rows}`; `models` as in 1.8.0. The over-cap estimate (WM-4) counted
     no image in 1.8.0 (`Judge.estimate` took the text's `input_tokens_est` only); it now adds `IMAGE_TOKENS_ESTIMATE`
     (1500) prompt tokens per image sent, for a model marked images only, screenshots and frames alike. The estimate is
     made only for an unlisted model, and an unlisted model is never marked images, so no call's estimate changes today;
     the rule is there for the day an unlisted model can read images. What a run is charged is still its `usage.cost`.
     A call without `options.screenshot`, or with it on page observations only, is 1.8.0's in every byte but the version.
     The six 1.8.0 prompts are renamed 1.9.0 byte for byte. Tests (RED first): `tests_claim/test_judge_video_frames.py`.
254. **Whole frames and labelled images (judge.supports 1.10.0, library 1.23.0; brief J110, trilix's two non-blocking
     points on #39).** (1) A video frame is sent only if it is a whole JPEG of a plausible size
     (`judge_supports.whole_frame`, used by `frames_for_model`): its bytes start `FF D8 FF` (1.9.0), end `FF D9` (the JPEG
     end marker, which a frame cut short lacks) and number at least `VIDEO_FRAME_MIN_BYTES` (1000) and at most
     `VIDEO_FRAME_MAX_BYTES` (1,000,000). A file that fails any of these is skipped and does not count toward
     `VIDEO_FRAMES_MAX` (8); the even spacing of decision 253 is over the frames that pass. A page screenshot (PNG,
     decision 251) is unchanged. (2) Every image sent to a model is immediately preceded, in the same user message, by a
     text part that labels it (`judge_supports.image_label`, pure): `evidence N, video frame at M:SS` for a frame (minutes
     unpadded, seconds two digits: second 0 is `0:00`, 75 is `1:15`, 600 is `10:00`) and `evidence N, screenshot` for a
     page screenshot. N is the number the input already gives that item (`EVIDENCE N` in `build_input`, counted from 0),
     which is also the `source` of its `judgment.screenshot` item. The user message is then
     `[text: the input, text: label 1, image 1, text: label 2, image 2, ...]`. What the record covers is unchanged in kind:
     `prompt_sha256` is the system prompt's, `input_sha256` the input text's, and each image's `sha256` is in
     `judgment.screenshot.items`; a label is a pure function of its item's `source` and `second` (none for a screenshot),
     so anyone holding the record and the methods tarball (`code_sha256`) rebuilds every label exactly as they rebuild the
     data URLs from the image bytes. The same models get images (chat models marked `"images": true` only), in the same
     order (evidence order, then time order), and `judgment.screenshot` is 1.9.0's. A call without `options.screenshot`, or
     one whose evidence has no image, is 1.9.0's in every byte but the version. The six 1.9.0 prompts are renamed 1.10.0
     byte for byte. Tests (RED first): `tests_claim/test_judge_video_frames.py` (WholeFrame, Labels, LabelledRecord).
255. **The exception check leaves out context that keeps the claim true (judge.supports 1.11.0, library 1.24.0; trilix's
     gate on #41).** The 1.10.0 exception prompt asks for every "condition, limit, exception or qualification which the
     STATEMENT leaves out". It fired, deterministically, on "with our partners at the American Medical Association, ..."
     beside "The CDC launched its first ever prediabetes awareness campaign in January 2016" (record 917e5ad8, judge.supports
     1.8.0; regression row `cdc-campaign-with-partners`). A joint launch is still a launch by the CDC. 1.11.0 adds one
     sentence right after the task: "A passage that only adds detail, context, a co-actor, a partner, a means or a place,
     while the STATEMENT stays true as worded, is not such a passage", with an example that is not one of the public
     regression set's cases (the museum and the city grant). The rest of that prompt, the five other prompts and all code are
     1.10.0's; a record shows which prompt the check used as `exception_check.prompt_sha256`. Why only one sentence: a
     rewrite that asks for exceptions "which make the STATEMENT false" also stopped the CDC firing, but it moved C-828's
     quote from "plus the run fee 2" to the formula and the own-key passages, so the strict row `c828-run-fee` stopped
     matching its span; the one-sentence change kept every row's behaviour except the CDC one (probes on dev's check model
     google/gemma-4-31b-it, 4 Dec: 3 of 3 tries per row on the set, 2 of 2 on 8 written falsifying candidates, all firing as
     with 1.10.0). This is measured on public cases, which is not a quality measure; trilix's D106 re-run measures it.
     Tests (RED first): `tests_claim/test_judge_exception_context.py`.
256. **Base mainnet is a public chain (D6, Michal, 4 Dec 2026: "let's enable Base mainnet"; record.valid and record.disclose
     1.4.0, library 1.25.0).** (1) `WITNESS_NOTARY_PROFILE` names the profile public batches are sealed with (default
     `hash/1`: lab-qbft + Base Sepolia). Prod will set `hash/1-base` (lab-qbft + Base mainnet), and dev keeps `hash/1`, so dev
     never spends real ETH. `/.well-known/witness.json` reports the profile in use as `seal.profile`. An own profile is never
     the public one, either way round: `WITNESS_NOTARY_PROFILE` may not be `hash/1-own` or `WITNESS_NOTARY_OWN_PROFILE`'s
     value, and `WITNESS_NOTARY_OWN_PROFILE` may not be `hash/1` or the configured public profile. The sealer also refuses an
     own client with the public profile, and an own answer for it (`own_seal_guard`). (2) `base` (chain id 8453) is a public
     chain beside `base-sepolia` (84532): `recordcheck.PUBLIC_CHAINS` and `verify.PUBLIC_CHAINS` (pinned equal). A base anchor
     gives the public time, a landed one must carry a block time, and a base anchor on an own batch fails the seal, as
     base-sepolia always did. The two record methods read recordcheck, so they move to 1.4.0. A key list may name a `base`
     sealer (`signer.SEALER_CHAINS`), so a key-list rotation can add the mainnet signer. (3) witness-verify reads each public
     anchor through its own chain's RPC: `--rpc CHAIN=URL`, repeatable (`--rpc base=https://mainnet.base.org --rpc
     base-sepolia=https://sepolia.base.org`). A bare URL is base-sepolia, the form before D6. Before reading a transaction,
     the RPC must answer `eth_chainId` with that chain's id; an RPC for another chain is `FAIL seal-chain` by name. A public
     anchor whose chain has no RPC given is `SKIP seal-chain` naming the missing `--rpc CHAIN=URL`. The sender is judged against
     that chain's sealers only: the key list's entries for the chain, or `--sealer CHAIN=ADDRESS` (a bare address is
     base-sepolia). (4) The seal price stays uncoded (line 486). Michal decided it on 28 Nov 2026 (#loom-notepad-claims-
     verification, thread 1795859582.798959, message 1795894038.644049): "zero until mainnet, 3x the exact amount, with a 1
     credit minimum". Coding the charge needs two things that decision does not settle: an ETH-to-US$ rate (gas is paid in
     ETH, a credit is US$0.001), and a charge settled after the answer (a seal lands when its batch closes, after the answer
     was priced; the BFF holds and settles credits). Until those are decided, a seal costs 0 credits on either chain. (5) What
     the charge will need is recorded now (trilix's implementation choice under that rule): `WITNESS_CHAIN_RPC`, one
     `CHAIN=URL` per public chain (`base=https://mainnet.base.org,base-sepolia=https://sepolia.base.org`; never lab-qbft, never
     a bare URL), names the RPC the sealer reads each landed anchor's transaction receipt through (`claim_witness/receipts.py`),
     after that RPC has answered `eth_chainId` with the chain's id. The anchor in the stored notary result, and so in
     `GET /v1/records/{id}/seal`, gains `receipt: {gas_used, effective_gas_price, l1_fee, total_wei}`, decimal strings in wei
     (a wei amount overflows a JSON double): `total_wei = gas_used x effective_gas_price + l1_fee`, `l1_fee` being the OP
     Stack receipt's `l1Fee` (Base's L1 data fee), null when the receipt has none. A receipt that cannot be read (the RPC
     down or for another chain, no receipt yet, a receipt for another transaction, an unreadable amount) is `receipt: null`
     with `receipt_error` saying why, naming the RPC by scheme, host and port only (a path may carry an API key). It never
     holds the seal back: the state stays the notary's. A receipt read once is kept when the notary is asked again (the batch
     waits for every anchor to be final), and an error is read again then; a batch already anchored is not read again, so an
     anchor whose last read failed stays without a receipt (trilix, 4 Dec 2026: no backfill; the charge PR prices such a record at the 1-credit minimum and says so). An
     anchor on a chain without an RPC, and an anchor on lab-qbft, get no `receipt` field. The receipt is not signed: it is
     what the RPC answered, checkable by anyone against the chain (`eth_getTransactionReceipt`). Dev sets
     `base-sepolia=https://sepolia.base.org`. Tests (RED first): `tests_claim/test_base_mainnet.py`,
     `tests_claim/test_anchor_receipts.py`.
257. **The seal charge is computed per record from the Base mainnet anchor (Michal, 28 Nov 2026: "zero until mainnet, 3x the
     exact amount, with a 1 credit minimum"; trilix 3f13d5de point 3 and 4 Dec 2026).** (1) The rate: the Chainlink ETH / USD
     feed on Base, Shared SVR `0x50015f8b17fb2C290Dde41fDc246ed0dcEE93a8b` (Chainlink's docs list only SVR feeds for ETH / USD
     on Base, and Shared SVR is the one "for use by any protocol"; the Aave and Compound ones are reserved). The sealer reads
     `latestRoundData()` and `decimals()` with `eth_call` at the anchor's own block, through the RPC of `WITNESS_CHAIN_RPC`
     that read the receipt (after the same `eth_chainId` check), so anyone can read the same figure again. A landed `base`
     anchor keeps it as `rate: {feed, round_id, answer, decimals, updated_at}` (round_id and answer decimal strings, answer
     signed), or `rate: null` with `rate_error`. It is kept and read again like the receipt. No other chain gets a `rate`.
     (2) The charge (`claim_witness/seal_charge.py`, `charge_of`): every record of a batch whose first landed `base` anchor
     has a receipt costs `max(1, ceil(3 x usd / 0.001))` credits, with `usd = (total_wei / leaves) x answer / 10^decimals /
     10^18` in decimal arithmetic (28 digits). `leaves` is the batch's size: every leaf, headers and receipts included,
     carries its exact share. (3) The 1-credit minimum, naming why in `reason`: `no-receipt` (no backfill, trilix 4 Dec),
     `receipt-invalid`, `no-rate`, `rate-invalid` (unreadable, or an answer <= 0), `no-block-time`, and `rate-stale` (an
     answer older than 2400 s, 2 x the feed's 1200 s heartbeat, at the anchor's block time; an answer newer than the block is
     not stale). The reading is kept even when it is not used. (4) `GET /v1/records/{id}/seal`, and every seal the witness
     serves or bundles, gains `charge: {credits, usd, share_wei, chain, tx_hash, rate, reason}` when the batch has a landed
     `base` anchor, and nothing otherwise (Base Sepolia, lab-qbft, own batches: no charge). A charge that cannot be computed
     is left out, and a seal is never withheld for its charge. (5) The witness holds no balance (BD3): the BFF settles the
     charge as the record's own ledger line, which comes in a separate change, and until then nothing is billed. The price
     list's seal sentence is unchanged. Tests (RED first): `tests_claim/test_seal_charge.py`. (6) trilix 9329449f: the credits
     are computed in integers only, `max(1, ceil(3 x total_wei x answer x 1000 / (leaves x 10^(decimals + 18))))`, with `usd`
     and `share_wei` decimal strings for display; the charge names the anchor's `block`, the block the rate was read at.
258. **The seal-charge feed: one signed statement per record, for the BFF to settle (trilix 9329449f and 625371fa, design
     d8678d2a; `WITNESS_SEAL_CHARGE`, default 0).** (1) With the switch on, each PUBLIC-tier claim record's signing-log row
     keeps the account it was signed for (migration `012_seal_charges.sql`, `signing_log.account`), taken at sign time; the
     service writes it right after the signer answers (the signer protocol is unchanged), so a failure between the two leaves
     that record uncharged, never charged twice. Rows signed while the switch is off, own-tier rows and rows from before 012
     have no account and are never charged. (2) Each sealer tick reads up to 500 rows that still hold an account and are in a
     batch. A pending batch waits (its receipt and rate are final only once every anchor is). For an anchored batch with a
     landed `base` anchor, a claim row gets ONE statement, predicateType `https://onedroid.ai/witness/seal-charge/v1`, signed
     by the witness key like any payload (DSSE, the keyid in the signature): `{record_id, account, batch_id, leaves, chain
     "base", tx_hash, block, block_time, total_wei, rate, credits, usd, share_wei, reason, at, witness}` (decision 257's
     figures), stored once per `charge_id = sha256(batch_id + record_id)` in `seal_charges`; then the row's account is set to
     NULL, so the statement is the only place it is kept. A batch without a landed base anchor (Base Sepolia, lab-qbft only,
     unanchored) charges nothing and clears the accounts. A failure leaves the account and is tried again next tick. (3) A
     statement is a payload of the signing log, so it is a leaf of a later batch and is sealed like the rest; it carries no
     account on its row, so it is never charged and the statements cannot loop. (4) A record the owner deletes before its
     batch is anchored keeps its account until its statement is signed, so its seal is still charged (the option sent to
     trilix in bb0e85d2 while its answer was pending; the other option NULLs it at the delete and never charges it). (5) `GET
     /v1/seal-charges?after=<seq>&limit=<1..500>` (default 0 and 100), operator accounts only (`WITNESS_OPERATOR_ACCOUNTS`:
     the BFF's settler), answers `{items: [{seq, charge_id, envelope}], next}`, oldest first, `seq` strictly increasing,
     `next` the last seq answered. The account never leaves the witness except to an operator: the leaf is only its hash. The
     BFF verifies each envelope against the published key list (Ed25519 over PAE, key_list_seq checked), looks the API key up
     in its own hold for the record (the witness never sees a key id), and settles min(credits, available) as the record's own
     ledger line (trilix's change, after this one). (6) The cross-language vector: `claim_witness/vectors/seal_charge.json`
     (`python3 -m claim_witness.vectors.seal_charge --write` / `--check`), one statement signed by the vector key, the key list
     it verifies under, the public key and the PAE bytes in hex. Tests (RED first): `tests_claim/test_seal_charge_feed.py`
     (also run on Postgres by `tests_claim/test_seal_charge_pg.py`), `tests_claim/test_seal_charge_vector.py`.
259. **A pending batch never holds up the seal charge (trilix 081fd49e, the review of decision 258).** The sweep's read of up
     to 500 rows (decision 258 (2)) now leaves out rows whose batch is still pending, in the storage query itself (Postgres:
     a join on `batches`, `state <> 'pending'`), instead of reading them and skipping them in Python. Before, a pending batch
     holding more than 500 charged rows filled every tick's window, so no later batch was charged until it left pending. The
     sweep still skips a pending batch itself (a batch can change state between the read and the charge). The rotation's 422
     for an unknown field now lists `sealers?` beside `reason?` and `revoke?` (W-9 had added the field, not the text). Tests
     (RED first): `test_a_pending_batch_never_holds_up_a_later_anchored_one` and `test_uncharged_rows_leave_out_pending_batches`
     in `tests_claim/test_seal_charge_feed.py` (memory and Postgres), `test_an_unknown_field_is_refused_and_the_answer_names_sealers`
     in `tests_claim/test_key_list_sealers.py`; the storage contract in `tests_claim/test_seal_charge_pg.py` now expects a
     pending batch's rows to be left out until the batch is anchored.
260. **A loaded page with a heartbeat settles (fetcher; D106 run 3, trilix a89d9aec).** Two run-3 claims came back
     CANNOT_WITNESS `page-not-loaded` (decision 250) on pages with 9,039 and 14,947 visible characters: their text never
     changed after `load`, but a short first-party request (CDP type Other, open well under 100 ms) kept coming and going, so
     the network was never quiet for 500 ms and `text-stable` never applied (Other can carry data). Every capture ended
     `deadline` at the 10 s cap. The fetcher now also ends the wait as `text-stable` when the visible text has been unchanged
     for `BUSY_STABLE_MS` (6 s, at least the 3 s floor after `load`) while every counted request still open is younger than
     `SHORT_REQUEST_MS` (1 s). A request open 1 s or more (a slow data API, a fetch long poll) still holds the capture to its
     cap and `deadline`, so decision 250's D106 case (zeros while the data request is open) is unchanged. What it does not
     catch: data a page requests with a short request more than 6 s into an unchanged page (the same class as the
     network-idle floor's timer limit). No witness change: `settled_by` keeps its three values. Tests (RED first):
     `tests_fetcher/test_settle.py` (four unit tests and `test_a_loaded_page_with_a_heartbeat_settles_text_stable`, a synthetic
     page: static text and `fetch('/beat')` every 200 ms, which ended `deadline` at 10001 ms before the change).
261. **The exception check does not quote a passage that restates the claim (judge.supports 1.12.0, library 1.26.0; D106 run
     3, trilix a89d9aec, point 2).** Run 3 turned two judged-supports claims down to `judged-partly-supported`
     (NOT_SUPPORTED) on a check quote that limits nothing. In both, the page says the statement and the check quoted the
     passage that says it: once with an origin added (where the claim's own fixes came from, a kind of passage 1.11.0's
     carve-out did not name), once a lone word of a heading above the restated line. Both reproduced on dev's check model
     (google/gemma-4-31b-it) 3 of 3 with the 1.11.0 prompt. 1.12.0 makes two changes to the exception prompt: the
     carve-out list ends "a means, a place, or where something came from (its source or origin)", and right after the
     example one test the model applies before quoting: "Before you quote a passage, ask: if the passage is true, is every
     word of the STATEMENT still true? If yes, do not quote it." The five other prompts and all code are 1.11.0's. Probes on
     dev's check model, 4 Dec, 3 tries a row unless said: the heading case is fixed (0 of 3 fire; 1.11.0 3 of 3); the
     origin case is NOT (3 of 3 still fire: the model reads "from <a beta release>" as narrowing which fixes); the public
     set's new row `restated-with-origin` (written for the set in that shape) fires 2 of 3 (1.11.0 3 of 3);
     `restated-number-change` stays silent; the five older rows and the eight written falsifying candidates of decision
     255 behave as with 1.11.0 (every must-fire row fires, 2 of 2 on the candidates; the CDC row stays silent). Ten other
     wordings were measured and rejected: none stopped the origin case on this model, and one that asked the model to name
     the statement's over-claiming words made it quote the restated line in the heading case. A check model of another
     maker (qwen/qwen3-235b-a22b-2507) with this prompt stopped the origin case 3 of 3 but fired on the restated line in
     the heading case 2 of 3: the model choice is a separate setting (`WITNESS_JUDGE_CHECK_MODEL`), not this method. The
     run-3 cases are private (trilix's file) and are in no file of this repository; this is measured on public cases and
     two private ones, which is not a quality measure; trilix's D106 re-run measures it. Tests (RED first):
     `tests_claim/test_judge_exception_restated.py`, and the two rows in `tests_claim/fixtures/judge_regression/cases.jsonl`. trilix's review of #54 (4 Dec): the origin
     case is accepted as a known miss of this version (its record says partly supported), and the check model stays as it
     is (qwen fixes the origin case but breaks the heading case). Asked whether naming "where something came from" makes
     the check skip an attribution hedge, measured on the same harness, 3 tries a row: "The manufacturer says ..." and
     "..., according to a reseller's forum post" beside a statement without them fire 0 of 3 with 1.12.0 AND with 1.11.0
     (written verbatim, the self-reference rule also masks the restated words; reworded, still 0 of 3): the check has never
     caught an attribution hedge, so the carve-out is not what lets one through. "(source: city archive)" stays silent, as it
     should. Narrowing the carve-out to "where the thing itself came from" changed nothing on the hedges and brought the
     heading case back (2 of 3): rejected. An attribution hedge is a known gap of the exception check, not of this version.
     **Known limit of judge.supports:** a claim that drops an attribution ("the manufacturer says", "according to a forum
     post") can be judged SUPPORTED, because the exception check does not take an attribution as a limit on the claim; the
     record then shows the claim as supported by a source that only reports someone saying it.
262. **The price list's seal sentence follows `WITNESS_SEAL_CHARGE` (trilix's seal-charge launch gate, 4 Dec 2026, under
     Michal's 28 Nov rule and decisions 256-259).** Before, GET /v1/price said sealing costs 0 credits "while records are
     anchored on Base Sepolia" and that a Base mainnet seal "will" cost 3x, while production already anchored on Base
     mainnet. `judge.seal_rule(cfg.seal_charge)` now gives one sentence for each state, and GET /v1/price (`seal`) and GET
     /v1/models (`seal`, new) serve the one in force. Off (`SEAL_RULE_OFF`): sealing costs 0 credits, the charge is not
     switched on, and once it is a public record sealed on Base mainnet will cost 3x its exact share of the anchor's gas fee,
     at least 1 credit. It names no chain the records are on, so it is true on a Base Sepolia deployment too. On
     (`SEAL_RULE_ON`): a public record sealed in a batch anchored on Base mainnet costs 3x its exact share of the anchor's gas
     fee, at least 1 credit, including checks made under a free allowance (service.py charges every public-tier record);
     records sealed only on Base Sepolia or on OneDroid's own chain, and own-tier records, cost 0 for sealing. The old
     `SEAL_RULE` is gone. Tests (RED first): `tests_claim/test_seal_rule_switch.py`.
263. **A link prefetch never holds the settle wait (fetcher; D106 run 3 point 3, trilix a89d9aec).** Decision 260 (#53) did
     not change the two run-3 pages: on dev they still ended `deadline` at 10002 ms. The fetcher now logs one
     `settle-deadline` line when the wait hits its cap (README_FETCHER, Render until loaded; never signed, no URL or host). It
     named the requests that held both pages: four of type Script, priority VeryLow, initiator other, no headers, 0 bytes,
     open about 11 s, while every egress proxy tunnel was established. The captured HTML declares 208
     `<link rel="prefetch" as="script" fetchpriority="low">` and a speculation-rules block. Chromium reports such a prefetch
     as type Script, so the type rule (`UNCOUNTED_TYPES`, which has Prefetch) did not catch it; it gives every link prefetch
     the priority VeryLow, which no request that loads this page's data has. `sandbox.counted(e)`: a request counts only
     when its type is counted and its priority is not VeryLow (open requests, the network-quiet clock and the deadline log
     alike). A slow data API (Fetch or XHR, priority High) still holds the capture to its cap, so decision 250's D106 case is
     unchanged. Tests (RED first): `tests_fetcher/test_settle.py`
     `test_a_link_prefetch_that_never_answers_does_not_hold_the_capture` (a fixture page with one prefetch that hangs 14 s
     ended `deadline` at 10001 ms before the change) and `test_a_very_low_priority_request_is_not_counted`. **Decision 260's
     busy-stable rule is withdrawn.** CI run 47406401046 (#55) failed two tests whose data request hangs 14 s (they ended
     `text-stable` at 10003 ms), and one local run failed a third the same way. The egress proxy gives up on a response
     head after 10 s, so the data request fails just before the settle cap; with nothing open, the busy-stable rule read
     "text unchanged" as loaded, over the zeros. That is decision 250's case returning through a race. The rule was written
     for a heartbeat diagnosed outside the sandbox; the pages were held by prefetches, and both settle `network-idle` without
     it. Its four unit tests and the synthetic heartbeat page test go with it. Test (RED first):
     `test_a_data_request_that_just_failed_does_not_make_the_page_loaded`.
264. **A verified exception must narrow the claim (judge.supports 1.13.0, library 1.27.0; D106 run 4, trilix 8a3a8e65).**
     Run 4 (judge.supports 1.12.0, prod) scored 14 of 18; every wrong answer came from the exception check: a
     judged-supports at 96 to 98% turned `judged-partly-supported` (NOT_SUPPORTED) on a check quote that narrows nothing.
     Read on dev captures of the same pages (same text lengths, 14,938, 9,030 and 11,400 characters), the three new quotes
     are body text, not navigation: a sentence that says the claim again with its day added (the claim names the month), the
     start of a sale window whose end the claim states, and a sentence that says the claim in another order (decision 261's
     target, which the 1.12.0 prompt did not stop); run 3's origin quote is unchanged. Two prompt changes did not hold on the
     check model, so 1.13.0 decides in code, after the quotes are verified and the reliance lines dropped
     (`exception_narrows`, pure, in the tarball). A verified passage is dropped, recorded in `exception_check.dropped` as
     `{source, start, end, why}`, and does not count, when: (1) `menu`: every line it touches is a short line (at most 3
     words, no closing punctuation) in a run of at least 4 such lines; (2) `provenance`: the first line it touches starts by
     naming where something came from (`Source:`, `Credit:`, `Photo:`, `By <Name>`, `Originally published`, `Written by`,
     `Read more`, `©`, ...); (3) `no-narrowing-mark`, on an English item (at least 3% of its words in a list of common
     English words): the passage's sentence (a transcript's `[00:01:12]` cue times taken out) holds no narrowing word or
     phrase the statement does not hold (scope: only, except, limited, some, up to; condition: if, unless, requires,
     optional; negation: no, not, never, without, can't, no longer; an added cost: plus, fee; time: until, through,
     temporary, ended, expired, closed, sold out, weekdays, weekends, the days of the week; stage: beta, preview, pilot,
     waitlist; platform: iOS, Android, desktop, web, app; place: country, city, region, single; a kind of seller: partner
     (singular, "partner shops": the plural "partners" is a co-actor, decision 255); plan: plan, tier, paid, pro,
     enterprise, free, basic; role: admins, owners, staff, verified), no capitalised name the statement does not hold (a
     place, a language, a group: "in Germany", "London addresses", "in English", "residents of the EU"; not the first word
     of the sentence or after a colon, not a month, not "I", not after a co-actor word such as partners, partnership,
     funding, grant, thanks or together, and not in the run of names right after "from", which says where something came
     from), and no number the statement does not hold. A number word or an ordinal is its number; a day or a year beside
     a month (or a four-digit year) is a date's detail when the statement names a month or a year, and a part of a version
     string (`3.1.rc2`) is detail when the statement holds a version; any other new number counts as narrowing ("cost 0
     credits" beside "at least 10"). On an item that is not English only (1) and (2) apply. The rules only ever drop a
     quote, so they can move a finding from `judged-partly-supported` to `judged-supports`, never the other way.
     **trilix's probe on the first cut** (msg 63df2ec0, eleven synthetic real limits on English filler pages): seven were
     dropped (a country, a city, a language, EU residents, partner shops, "ended last week", weekdays); the capitalised
     names, the time words and "partner" were added for them, and all eleven are kept now. **Known limits**: a real limit
     worded with no listed word, no capitalised name and no new number on an English page is dropped; a place named
     beside a restatement now counts as narrowing ("opened its doors on Quay Street" keeps the quote, a test says so),
     the price of catching "available in Germany"; a capitalised name after "from" or after a co-actor word does not
     count ("from Germany only" still counts through "only"); a real limit in a list of short lines is read as a menu; the
     word lists are English only. The cascade's Stage 1 check is unchanged. Measured on dev captures of the private run-3
     and run-4 cases (trilix's files, in no file of this repository): all five wrong quotes are dropped
     (`no-narrowing-mark`); the public regression set's three falsifying rows keep their quotes and its three
     not-falsifying rows drop theirs. Run 3's real limits, measured by trilix on their copies where they line up: 75d5bb56,
     85736248 and 96e7a7d6 kept on the first cut (the second cut only adds marks). The prompts are 1.12.0's byte for byte,
     renamed. Tests (RED first, d92989d and d718cc6): `tests_claim/test_judge_exception_narrows.py`.
265. **No free allowance: every fresh observation is paid (Michal's rule, 8 Dec 2026, Slack C0C2V4LADEK 1796725275.658049;
     trilix d94565ed).** People get a credit balance on signup, which OneDroid can renew, and every service is billed against
     it; there is no "N free a day". Every fresh observation now carries an `observation` line at the observation price (5),
     the first of the day as the 51st, on credits and on an own model key; a `page.live` whose page is gone pays its
     confirmation too (two fresh observations, 10); reuse is free as before. The allowance is dropped, not set to 0: a knob
     at 0 is a free allowance one setting away from coming back. Gone: `Config.free_observations_per_day` and
     `WITNESS_FREE_OBSERVATIONS_PER_DAY`, `free_left_today` in answers, `free_observations_per_day` in GET /v1/price,
     `observations.free_per_day` in GET /v1/methods (now `{price}`), and the own-key observation limit with its 402
     `own-key-observation-limit` (decision 168 is superseded; decision 167's "every line credits 0" now leaves observation
     lines at their price). Every reader on main takes the fields' absence (the BFF reads check, observation, model_run,
     models and unlisted_models; the site maps a missing free_observations_per_day to null). The daily `fresh_observations`
     counter table stays, unused, so no migration is needed. The seal sentence (`SEAL_RULE_ON`, decision 262) no longer
     names "checks made under a free allowance". `WITNESS_OBSERVATION_PRICE` unset now leaves the price list's
     `observation` in charge (`observation_price_from_env`; the API used to pass 5, so a price list file's observation
     never applied). The witness holds no balance: a 0-credit account is refused by the BFF's hold, and own-key mode in the
     BFF holds the observation credits from this version on (onedroid-bus, same change). Not changed here (listed for
     Michal): an own-key mechanical check's `check` line, and match.image-text's on an own key, are 0 credits (decision 267
     changes both). Tests (RED first, 7bd5c6b): `tests_claim/test_no_free_allowance.py`.
266. **A YouTube video through the witness's Apify key (D125, Michal "D125 - A", Slack C0C2V4LADEK 1796725313.956539;
     trilix ae89f90c).** YouTube refuses downloads from cloud IPs (Engram f1e1d3ef), so with `WITNESS_APIFY_TOKEN_FILE`
     (k8s: Secret `witness-apify`, key `token`, mounted optional) a `capture: video` of a YouTube URL starts ONE run of
     the actor `streamers/youtube-video-downloader` (144p mp4 kept in the run's key-value store) with `maxItems=1` and
     `maxTotalChargeUsd` = `WITNESS_APIFY_MAX_CHARGE_USD` clamped to 0.50-3.00 (default 0.50; the actor refuses less),
     both enforced by Apify. The witness, not the fetcher, calls Apify (`claim_witness/apify.py`): the key stays in the
     witness pod, sent only in the Authorization header, never in a URL, a log, an error or a record. The file the run
     returns (https on apify.com only) is then captured by the fetcher as any public video (same egress proxy, byte and
     duration caps, whisper; robots.txt is api.apify.com's), so the fetcher image does not change. The signed observation
     names the YouTube URL as `requested_url`, the file (query string dropped) as `final_url`, and `video.via =
     {service: "apify", actor, run_id}` (optional, exact keys, checked by the signer's schema); the observation is reused
     under the YouTube URL, and a reuse starts no run. Price: the run's own charge, its `usageTotalUsd` read after it ends
     until two reads agree (the actor bills per event 10-30 s after SUCCEEDED; at most 90 s), as a `video-download` line,
     1 credit per US$0.001 rounded up, with `cost_usd` and `run_id`, on an own model key too (the run is OneDroid's
     money); a charge that cannot be read is 0 credits with `charge_read: false` and a note, one still moving at 90 s is
     the last value read with `settled: false`. A run that reaches its cap without a file is CANNOT_WITNESS `too-large`,
     `detail.fetch_error: "apify-capped"`; one that fails or returns no usable file is `unreachable`, `apify-failed`; one
     that times out (`WITNESS_APIFY_TIMEOUT_S`, 180) is `timeout`, `apify-timeout`; the run's charge is a price line in
     every answer that carries a price (a claim's), and `POST /v1/observe` answers such a failure 422 with no price, as
     any failed fetch. A URL that is not a YouTube host never reaches Apify; no key keeps decision 252's answer
     (`method-not-applicable`, `youtube-needs-witness-apify-key`). A page that embeds a YouTube player (the fetcher's
     resolved-to-YouTube refusal) is still answered that way: its video URL is not known to the witness. The methods
     library does not change (`claim_witness/methods/` untouched). Tests (RED first): `tests_claim/test_youtube_apify.py`.
267. **No free allowance, the follow-ups: the own key pays for model calls only, and kept evidence is charged (Michal's rule of
     8 Dec 2026, Slack C0C2V4LADEK 1796725275.658049; trilix 56e67dad).** (1) An own-key mechanical check over objects keeps
     its `check` line (1 credit), as without a key; `billing: own-key` and `anchoring: own` are unchanged. (2) So does
     match.image-text on an own key: the transcription goes on the user's key, the check is paid (`IMAGE_TEXT_PRICE_RULE`
     says so). Both are one rule in `_price`: `OWN_KEY_PAID_ITEMS` (observation, check, and decision 266's video-download)
     keep their price on an own key; only model calls (model-run, judgment) go on the key. (3) Kept evidence was
     listed at `kept_evidence_mb_month` 1 and never charged. `keep_evidence_days` is fixed when the record is kept (0 to
     3650, no extension), so the whole charge is known then and needs no scheduler: the keep answer's `price` has a
     `kept-evidence` line of kept_evidence_mb_month x MB (the evidence files' bytes, 1 MB = 1,000,000 bytes, rounded up) x
     months (30 days, rounded up), with `bytes`, `mb`, `days`, `months`. A keep without evidence, a repeat keep (already
     kept) and a keep that lost a concurrent race cost 0 (`{credits: 0, lines: []}`); deleting the evidence early returns
     nothing. `GET /v1/price` states it under `kept_evidence`. The BFF holds and settles the keep price (onedroid-bus, same
     change); until it does, the line is reported and not charged. Tests (RED first, 297c120):
     `tests_claim/test_no_free_followups.py`; `test_own_key` and `test_match_image_text` now expect the paid check line.
268. **GitHub Actions expressions are not an unfilled template (judge.supports 1.14.0, library 1.28.0).** Decision 250's
     `unfilled-template` counts `{{ expression }}`; a GitHub Actions workflow file is full of `${{ github.token }}` and
     `${{ steps.v.outputs.version }}`, its real content, so on 9 Dec 2026 every judge call citing an observation of a raw
     workflow file (6 of 6) stopped CANNOT_WITNESS `page-not-loaded` with no model asked. A `{{ ... }}` right after a `$` no
     longer counts; two or more bare `{{ ... }}` still hold the page back, as before. And only an HTML page can be an
     unfilled template: the check exists for a rendered page whose script never filled its `{{ x }}`, while in a raw text
     file a template expression is content. The expressions count only when the observation's response body is HTML (the
     manifest's `files` entry `response.body`, `canon.is_html`, as `match.text` tests it); a `text/plain` or
     `application/json` body is never `unfilled-template`; a manifest with no media type (an older fetcher) counts as
     before, so nothing held back before silently stops being held back. Remaining limit: an HTML docs page that shows
     template code in a code block can still be held back. `settle-deadline` and `loading-placeholder` are unchanged. The
     published limits were false for a decision model ("kept only with exact quotes": a decision model writes no text);
     they now read "A language model's reading of the visible text of the evidence. A chat model's reading is kept only
     with exact quotes the witness verified; a decision model gives no quotes, and its choice counts only at 80% confidence
     or more. It is not proof ...", 80% being `DECISION_THRESHOLD` (0.8). No other pre-check changes; the prompts are
     1.13.0's byte for byte, renamed. Tests (RED first, ffb7058 and c3c2af6): `tests_claim/test_page_not_loaded_gha.py`,
     `tests_claim/test_page_not_loaded_media.py`.
269. **A negative needs a verified contradicting passage (judge.supports 1.15.0, library 1.29.0; fix (a), trilix's option B,
     msg b35e0194).** On a plain call (no `options.cascade`) a `judged-contradicted` could rest on decision-model votes
     alone: a decision model writes no text, so nothing in the record showed the passage that carries the negative. Now,
     when the agreed finding is `judged-contradicted` and no run that gave it carries a verified quote
     (`js.contradicted_check_applies`), the witness makes ONE more chat call to the check model (`WITNESS_JUDGE_CHECK_MODEL`,
     the exception check's) with the stage prompt (the cascade's Stage 2 reader, `STAGE_PROMPT_FILE`, max_tokens as Stage 2)
     over the same masked input, read by `js.stage_judge`. The finding stands only when that reader says `contradicts` with
     at least one verified quote and none rejected; any other verdict, no verdict, or `contradicts` without a verified quote
     or with a rejected one is no finding, reason `judges-disagree`. A check that never answered is no finding with its own
     reason: no answer, an empty one or no JSON object -> `contradicted-check-failed`; the check model's maker is the
     writer's (the exception check's writer rule, no call) -> `contradicted-check-skipped`; it could not start before the
     call's deadline -> `judge-deadline`; no check model -> `contradicted-check-not-configured` (three new reasons in
     `schemas.NULL_REASONS`). Record: `judgment.contradicted_check` {model, version, state, verdict, verified
     [{source, start, end}], rejected, prompt_sha256, raw_output_sha256} (offsets and hashes only; the reader's text is never
     kept, not even in the 24 h judge-output store); a state that asked nothing is `{"state": "not-configured"}`,
     `{"state": "skipped", "model"}` or `{"state": "not-run-deadline", "model"}`. Replay:
     `js.decide(..., contra_output=<raw text | None | js.NO_CHECK | js.CHECK_SKIPPED | js.CHECK_DEADLINE>)` (default
     NO_CHECK). Price: charged as the exception check is (its usage.cost joins the claim's judgment line; own key 0).
     A contradicted backed by a chat run's verified quote asks no check; supports, silent and the cascade are unchanged.
     The limits text now also says a decision model's contradiction stands only when a reader model quotes the passage.
     The prompts are 1.14.0's byte for byte, renamed. Changed expectation: `test_witness_models.DecisionModels.
     test_a_contradiction_at_high_confidence` (no check model configured: now no finding, `contradicted-check-not-
     configured`). Tests (RED first): `tests_claim/test_contradicted_check.py`.
270. **An exception names the claim words it limits, and two models must agree on it (judge.supports 1.16.0, library 1.30.0;
     D135, Michal "135 A", Slack C0C2V4LADEK 1796890335.885129; trilix gates).** Decision 264's word lists kept a verified
     exception passage whenever its sentence held any `NARROW_MARKS` word or a capitalised name the statement lacks, so
     almost every passage "narrowed": a chain name in a headline, "only" beside a restated claim. On 9 Dec 2026 nine
     judged-supports claims came out `judged-partly-supported` (NOT_SUPPORTED), only two of them fairly. Now, on a plain
     call: (1) the check model is asked `EXCEPTION_WORDS_PROMPT_FILE` (decision 261's exception prompt with `claim_words`,
     the words of the STATEMENT the passage limits, copied exactly, in place of `what_it_limits`); a passage is kept only
     when its claim words are a verbatim span of the statement (`js.claim_words_span`: canon/1, quote styles and white
     space unified, as the second question's facts are matched), else it is dropped with why `no-claim-words` or
     `claim-words-not-in-statement`; and only when those claim words hold at least one content word
     (`js.claim_words_enough`: a word of 4 or more letters, `js.MIN_CLAIM_WORD_LETTERS`, that is not in
     `js.CLAIM_WORD_STOPWORDS`, a short explicit list of English function words: articles, pronouns, auxiliary and modal
     verbs, prepositions, conjunctions), else it is dropped with why `claim-words-too-short` (`js.CLAIM_WORDS_TOO_SHORT`;
     trilix's gate, mutant M8: the quote floor of 2 characters let claim words "is" or "on" through, a verbatim span of
     almost any statement that both models then "agree" on). Words that limit or quantify ("only", "never", "every",
     "each", "none", "without", "unless", "until", "before", "after") are content, never stopwords: "only" alone passes.
     The floor holds in the check model's reading and the agree model's alike (both are `js.exception_check`), so a
     passage that fails it never narrows and the judge's finding stands; (2) when the check keeps a passage, ONE more call asks the agree model
     (`WITNESS_JUDGE_AGREE_MODEL`, a plain OpenRouter id checked as the check model's; the same id as the check model stops
     the process, since at temperature 0 a second call to one model is the same reading) the same prompt over the same
     input. The passage narrows the claim (`judged-partly-supported`) only when the agree model kept a passage of the same
     source whose span overlaps it AND whose claim words overlap its claim words (`js.exception_agreement`). Otherwise the
     judge's finding stands (fail open): the agree model answered and confirmed none (`disagree`), or no agree model is
     configured (`agree-not-configured`, `js.AGREE_NOT_CONFIGURED`: its own state, never `disagree`'s and never the
     `not-configured` that `exception_check` itself says when there is no check model; trilix 857a5281). An agree model of the writer's maker is not asked (`skipped`: no finding,
     `exception-check-skipped`, as the check model's writer rule); one that gave no answer or no answer of the shape
     (`failed`) or could not start before the call's deadline (`not-run-deadline`): no finding, `exception-check-failed`.
     The check that kept nothing asks no second call (`not-asked`). (3) Decision 264's menu, provenance and no-narrowing-mark
     rules are a pre-filter now: they can drop a passage, never make one narrow; `test_judge_exception_agree.PreFilter`
     shows they drop none of the fair passages the repository holds. Record: `judgment.exception_check` gains `agreement`
     {state, model, version, prompt_sha256, raw_output_sha256, verified, rejected, dropped, agreed} (states that asked
     nothing: `{"state"}` plus the model's id where one is configured), and each kept passage, the check model's and the
     agree model's, carries `claim` {start, end, words} (offsets into the canon/1 statement and those words, the statement's
     own); the models' prose is never kept. `exception_check.prompt_sha256` is the new prompt's; the cascade's Stage 1
     check keeps `EXCEPTION_PROMPT_FILE` unchanged. GET /v1/methods lists `agree_model` and
     `exception_words_prompt_sha256`. Replay: `js.decide(..., agree_output=<raw text | None | js.NO_CHECK |
     js.CHECK_SKIPPED | js.CHECK_DEADLINE>)` (default NO_CHECK = not configured). Price: at most one added model call per
     claim, only when the check kept a passage; its usage.cost joins the claim's judgment line as the check's does (own key
     0). Deploy: **without an agree model, exceptions never narrow** (`WITNESS_JUDGE_AGREE_MODEL` unset: every kept passage
     fails open, `agreement` `agree-not-configured`); a check model set without one logs a start-up WARNING
     (`judge.agree_warning_line`, logged by `judge.from_env`). The hosted dev witness sets `openai/gpt-5.6-terra`
     (`k8s/claim-dev.yaml`), and `tools/private_render.py` sets the same by default (`--judge-agree-model`). The six
     earlier prompts are 1.15.0's byte for byte, renamed. Tests (RED first): `tests_claim/test_judge_exception_agree.py`
     (the nine 9 Dec records: four public ones verbatim, five private ones synthesised),
     `tests_claim/test_judge_claim_words_floor.py` (the claim-words floor).
271. **The contradicted check is off by default (judge.supports 1.17.0, library 1.31.0; the owner took #66 out of service
     until it is revised).** Decision 269's check now runs only when the witness turns it on: `WITNESS_JUDGE_CONTRADICTED_CHECK`
     (`judge.contradicted_check_from_env`: `on`, `1`, `true`, `yes` -> on; unset, empty, `off`, `0`, `false`, `no` -> off;
     anything else stops the process), read by `judge.from_env` into `Judge(contradicted_check_on=...)` (default False);
     the start-up log says which (`judge.contradicted_check_line`). Off, the default everywhere (no manifest in this repo
     sets it: `k8s/claim-dev.yaml` and `tools/private_render.py` leave it unset), a `judged-contradicted` that no run backs
     with a verified quote is not sent to a second model: no check call, no `judgment.contradicted_check`, nothing added to
     the price, and the panel's finding and reason stand, as until 1.14.0. On, decision 269 holds exactly (the code is
     kept, to be revised and turned on again). Replay: `js.decide(..., contradicted_check_on=False)` by default, so
     `contra_output` is read only with `contradicted_check_on=True` (the vectors' contradicted-check cases carry
     `contra_on: true`). Decision 270 (the exception check, claim words, the agree model, the claim-words floor), the
     cascade, deadlines and the pricing of every other run are unchanged. The limits text is 1.14.0's again (decision
     269's sentence about a quoting reader does not hold while the check is off). The seven prompts are 1.16.0's byte for
     byte, renamed. Existing tests of the check (`test_contradicted_check`) run with it on; changed expectation:
     `test_witness_models.DecisionModels.test_a_contradiction_at_high_confidence` (NOT_SUPPORTED on the vote again).
     Tests (RED first): `tests_claim/test_contradicted_check_off.py`.
272. **compute.figure 1.1.0 adds percent-change, the change from one cell to another as a percentage of the first (library
     1.32.0; trilix's verification-tools scan of 21 Dec 2026, item 4, under Michal's word of 21 Dec in C0C2V4LADEK
     1797850059.884249).** A sixth two-cell operation: `percent-change` takes cells a, b in decision 235's order (row by
     row, then by column as given, so columns [old, new] on one row, or one column with rows [old, new]) and computes
     (b - a) / a x 100 with exact decimals. `stated` may carry a sign and a trailing % (`+24.2%`, `-1.8%`), as
     `percentage`'s may (`compute_figure.PERCENT`); a trailing % is still refused for every other operation. a = 0 is a
     division by zero: no finding, reason unreadable. a < 0 gives no finding either, reason unreadable, detail
     {"base": "negative"} (trilix's gate of this change, 21 Dec 2026): from -10 to -5 the signed formula gives -50% while
     a writer taking |a| ("the loss narrowed by half") writes +50%, and both conventions are in use (Wikipedia "Relative
     change", read 21 Dec 2026: with a negative reference value the signed formula "gives negative values for positive
     increases", and "it is common to take the absolute value"). Picking one would turn the other's correct figure into a signed computed-differs, which is
     worse than no finding, so the witness picks neither. A positive a with a negative b is unambiguous and is computed
     (10 -> -5 is -150%). The rounding rule, the statement template, the limits text, the
     findings and the price (one check line, 1 credit) are unchanged, and so are the other five operations. It is what a
     figure such as "Arm +24.2% (157.04 -> 195.04)" states. Great Expectations was weighed for figures in tables and not
     taken: a data-pipeline framework does not belong in the pinned methods tarball. Tests (RED first):
     `tests_claim/test_compute_figure_change.py`.

273. **Each public batch is also logged in Sigstore's Rekor v2, beside the Base anchor, best-effort (trilix's option A of 21
     Dec 2026, under Michal's word of 21 Dec in C0C2V4LADEK 1797850059.884249).** Base keeps the time; the Rekor entry shows
     the signed batch header sits in an independent public append-only log that anyone can check with standard tools. Facts
     it rests on (checked word for word): Rekor v2 takes only `hashedrekord` entries, Ed25519 only pre-hashed
     (`PKIX_ED25519_PH`), and returns no signed entry timestamp (sigstore/rekor-tiles CLIENTS.md); its checkpoints are signed
     with Ed25519 (Sigstore's trusted_root.json). (1) **The key.** A dedicated ECDSA P-256 key signs the entries, held by the
     signer sidecar only (`WITNESS_TLOG_KEY_FILE`, PEM; `signer.read_tlog_key` refuses any other key). It is listed in the
     key list's new `log_keys` (`signer.check_log_keys`, like W-9's `sealers`; added only when given, carried over by a
     rotation, replaced by `signer rotate --log-keys-file`): exactly {purpose `rekor-entries`, alg `ecdsa-p256`, public
     (SPKI), log {url, origin, key (the log's Ed25519 SPKI)}, valid_from, valid_to}. (2) **Signing.** The signer's
     `tlog_sign` signs sha256(canonical signed batch header) (the notary's `over`) only for a header carrying a valid
     batch-header signature by a key of the key list, and only while its log key is listed with that purpose now. (3)
     **Sealing.** After the notary, the sealer submits one entry per PUBLIC batch (`tlog.RekorClient`, `WITNESS_REKOR_URL`,
     `WITNESS_REKOR_ORIGIN`, `WITNESS_REKOR_LOG_KEY` from Sigstore's LIVE trusted root, `WITNESS_REKOR_TIMEOUT_S` 20-120,
     default 30; a URL without the rest stops the process). The answer is kept only after it verifies offline against the
     pinned log key, the batch's own digest and the listed log key. Nothing waits for it. The sealer loop never calls Rekor
     (it runs `tick(ndim=False, tlog=False)`; a bare `tick()`, which the tests and tools/e2e_*.py call, still ends with a log
     round after it has released the sealer lock):
     closing a public batch (with a client configured) only marks it {state: pending}, and the log round (`tlog_tick`) runs
     in its own thread ("tlog", beside "ndim") under its own lock (trilix's #81 gate: a log that accepts connections and
     never answers had held every close and notary call for (batches + 20) x timeout). Each round submits the pending and
     failed batches, newest first, 20 a round; it stops at the first `unreachable` answer (a refused connection or a
     timeout), so a down log costs one timeout and one attempt per round. The timeout is ONE deadline for the whole submit,
     not per read (trilix's #81 re-gate F1: a log trickling a byte every 0.3 s held a submit with timeout 1 s for over 6 s):
     the default transport uses http.client with a watchdog that shuts the socket down at the deadline, and the submit then
     answers unreachable (TimeoutError). The lookup and the TCP connect run before the socket exists, so the transport
     connects first and gives up at once when the deadline passed meanwhile (trilix's H7: a lookup slower than the timeout
     had left the trickle after it with no deadline). Tests: `SubmitDeadline` in tests_claim/test_tlog_sealer.py, a
     real-TLS log that trickles its answer (RED ac7363d) and the same behind a 1.3 s lookup (RED bba9efa). The pending mark is in storage, so a restart
     submits it; a batch closed with no client (or before this decision) has no mark and is never submitted. A failure
     (unreachable, an HTTP error, an unverified answer, the signer refusing) is kept as {state: failed, reason, attempts} and
     tried again at most 48 times in all; the anchor, the seal state and the seal charge are untouched. Own batches are never
     logged. Storage: `batches.tlog` (migration 013), `batches_tlog_due`. (4) **The seal view** always carries `tlog`:
     {state: logged, url, entry}, {state: pending} (closed, not yet submitted), {state: failed, reason, attempts}, or
     {state: off} when no submission is due. (5)
     **witness-verify step 4b** checks a logged entry offline (`verify.tlog_verify_entry`, standard library only): the RFC
     9162 path of sha256(0x00 || canonicalized body) gives the root; the checkpoint is a C2SP signed note signed by the log
     key pinned for its origin (`--tlog-key ORIGIN=SPKI_B64`, else the key list's `log_keys`); the checkpoint's size and root
     are the proof's; the body's digest is the batch's `over` and its verifier key the listed log key. `verify_entry` does
     NOT check the hashedrekord ECDSA signature in the body against the digest: it relies on Rekor having checked it before
     logging the entry (Rekor refuses an entry whose signature does not verify), and on the checkpoint signature binding the
     body. Anyone who wants that check too can run it with the body's signature, digest and the listed key. PASS or FAIL; a
     failed or pending submission is a NOTE line; a seal without a log result adds no line, so older seals verify as before. Not in the methods
     tarball: no library change. (6) **Turning it on.** Off by default (no manifest sets `WITNESS_REKOR_URL`). Dev logs to
     Sigstore's STAGING Rekor v2 (sigstage) first; production logs to the production Rekor v2 named in the live trusted root,
     after trilix's gate, and the first production entry is announced before it is written (an entry is a permanent public
     record holding only the header's hash and the log key). The Rekor-only tier (no Base anchor, no seal charge) waits for
     Michal's D164 a and is not built. Tests (RED first): `tests_claim/test_tlog.py` (a REAL staging Rekor v2 entry from
     sigstore-python's fixtures, Apache-2.0: it verifies; a changed checkpoint, signature, proof or body fails),
     `tests_claim/test_tlog_sealer.py` (the purpose line, tlog_sign, a batch that seals normally while Rekor is unreachable,
     retries, an unverified answer not kept, settings, verify PASS / FAIL on a tampered checkpoint / NOTE; the log thread: a
     silent log that accepts and never answers does not hold the next batch's close and notary, a pending mark submitted by
     the round, one attempt per round on a down log, no submission for a batch closed without a client, the tick never waits
     on the log lock), `tests_claim/test_tlog_storage_pg.py` (`batches_tlog_due` on memory and Postgres).

274. **claim.matches-quote 1.0.0: does the claim keep what its quote says? By code, no model (library 1.33.0; D13 W1,
     Michal's "D13 A", Slack C0CDYK0D6KW/1797816709.669759; the Xyntherium lessons page, W1).** A quote.in-source record
     says only that the source holds the passage, and readers take it as "the claim is true". The new method takes params
     `{claim, quote}` (each 1 to 4000 characters of NFC text) and one object in slot `source`, read as quote.in-source reads
     it. The quote must be in the source (else quote-absent). The claim is then compared with the CONTEXT, the sentence or
     sentences that hold the quote (a sentence ends at a line break or at . ! ? before a space or the end), because a writer
     can quote around a condition or a "not". Decisions: (1) Numbers keep their unit (%, x, or a scale k/K/thousand,
     M/million/mn, B/billion/bn, T/trillion/tn): equal values match (52% for 52.0%, 4000 for 4,000, 4 thousand for 4,000);
     a claim's number within half a unit of its last written place is claim-rounded, positive (422B for 422.1B), anything
     else is number-absent; a month name in the claim must be in the context. (2) Names are runs of capitalised words with
     the numbers inside or after them (Gemini 3 Pro, GPT-5), compared case ignored; a sentence's first word is not a name
     when it is a common opening word (The, It, In ...). A name the context lacks is subject-missing, NEUTRAL: the passage
     does not say whom it is about (Google's "it scores 52.0%"), which is no proof either way. (3) Negation words in the
     claim and in the quote with the three words before it must agree; "no more/less/fewer than" are bounds, not negation.
     A "not" further back in the sentence is not counted, so an unrelated clause does not flip the result. (4) Conditions
     are a closed list over the context: a bound before a number is kept by any bound of its class (upper: up to, at most,
     as much as, no more than, under ...; lower: at least, more than, over ...; approximate: about, around, nearly, ~ ...),
     a hedge (may, might, could, expected to, estimated, projected, plans to) by any hedge, and if, unless, except,
     excluding, provided that, as long as, subject to, only, beta, preview, pilot only by themselves. "may" counts only in
     lower case, so the month May is not a hedge. (5) One finding, the first that applies: quote-absent, number-absent,
     negation-differs, condition-dropped (all negative), subject-missing (neutral), claim-rounded, claim-matches (positive):
     a known problem outranks an unknown one. (6) detail is scalars only, as the signer's schema requires
     (`schemas._detail`: never evidence text): the counts numbers_missing, numbers_rounded, names_missing,
     conditions_dropped; offsets of the first missing number and name into the claim (after canon/1's character step, as
     compared); the first dropped condition in the closed list's words; the two negation booleans; the quote's and the
     context's offsets in the source. (7) Exact decimals, never floats. (8) trilix's gate of 968be41 (FAIL, four ways a
     finding misstated the claim; RED cd3c252): F1 a sign before the digits is part of the value, so -12.5% (U+2212 reads
     as -) is neither 12.5% nor +12.5%, and a hyphen after a word or a digit is no sign ("5-10%", "COVID-19"); F2 a currency
     sign or code before the number (or a code after it: $ € £ ¥, US$ C$ A$, USD EUR GBP JPY CHF PLN CAD AUD; $ is read as
     USD) is part of its unit, two numbers that both carry one must agree, and a number with none matches either; currency
     codes are no names; F3 a range in the context (a-b, a to b, between a and b; never inside an ISO date) is the condition
     "range", kept only when the claim has both ends; a range is written low to high, and "from a to b" is a change
     ("rose from 100 to 300"), a range only after a range word (range, ranging, vary, varies ...); a sentence-opening bound word (Between, About, Over ...) is no name;
     F4 a quote found more than once is compared at each occurrence and the most favourable finding is kept
     (detail.occurrences counts them); "3 times" is 3x. (9) trilix's gate of 68e7c14 (FAIL; RED 4e6396f): F6 number
     words are numbers, in the claim and in the context alike: zero to nineteen, the tens and their compounds (twenty-five,
     twenty five), hundred and dozen, thousand/million/billion/trillion after a number word or "a" ("a million" is
     1,000,000, rounded to the nearest half million as "1 million" is), "and" only after a multiplier ("three hundred and
     twenty"); "percent"/"per cent" after one is %, "times" is x; twice and double are 2x, triple and thrice 3x, half is 0.5
     (not after first or second; "double-digit" is no number); a lone "one" before of/another/by or after no/any/each/the
     is no number; a number word never starts a name ("Ten users" is 10). Floor: a quantity word with no value (dozens,
     hundreds, thousands, millions, billions, trillions, several, a few, a couple, a handful, tens of) or a fraction ("a
     third", "two-thirds", "one and a half"; its numerator is not read on its own) is number-absent unless the context has
     the same words, never kept by a number. F5 in a pair written a-b, a to b or between a and b,
     the second number's unit carries to a first one written without one ("5-10%" holds 5%), so "5%" against "5-10%" is
     condition-dropped "range", not number-absent; a change ("rose from 5 to 10%", F3b) carries it too but drops no range.
     (10) trilix's gate of 781af29 (FAIL; RED 9475c3e): F7 a quantity word with no value is the whole phrase, the vague
     word with every multiplier attached to it ("hundreds of thousands", "a few hundred", "several thousand", "a couple
     hundred", "tens of millions"); claim and context agree only on the same phrase, "of" and a multiplier's plural aside
     ("a couple of hundred" is "a couple hundred"), so "hundreds" is not kept by "hundreds of thousands" nor "several
     thousand" by "several hundred". "half a dozen" is 6 and "half a million" 500,000 (rounded to a quarter million), numbers,
     not halves. F8 a range with a scale after its high end ("5-10 million", "between 5 and 10 million", "$5-10 billion") is
     read at that scale, in the context and in the claim, so the claim restating it is claim-matches, and "5-10%" in the
     claim holds 5% as it does in the context. F9 the high end's scale carries to a bare low end as its unit does: "5
     million" against "5-10 million" is condition-dropped "range"; a carried scale replaces the low end's bare reading, so
     "5 users" against it is number-absent.
     (11) trilix's gate of ca86c14 (FAIL; RED ecf3594): F10 a range or change is read on the numbers already read, so each
     end keeps its own unit, scale and currency and an end may be words: "5 million to 10 million", "between 5 million and
     10 million", "5 million-10 million" (also with spaces or an en dash), "$5 to $10", "5k-10k", "ten to twenty", "five to
     ten percent"; F3, F3b, F5 and F9 then apply as before. No pair: a bare year (1900-2099) before anything but a year
     ("in 2025 to $4,000 million"), or a bare number before a currency written in front of the next; a carried scale that
     would reach the high end does not carry ("twenty to two hundred" keeps 20). F11 "scores of" is a vague quantity, and a
     floor that does not hang on that list: a quantity phrase with a scale (thousand, million, billion, trillion) inside the
     quote or right before it (only spaces and "of" between) must have that scale in the claim, else condition-dropped
     "scale" ("Oodles of users" against "Oodles of thousands of users").
     (12) trilix's gate of 3ef3983 (FAIL; RED b8f0a65): F12 "from a to b" is a change only after a change verb (rose,
     fell, grew, increased, went, climbed, dropped, jumped, cut, declined and their forms, within the three words before
     "from"); after any other word it is a range ("It has from five to ten million users", "costs from $5 to $10"). This
     replaces F3b's range-word rule. F13 letters the number reader leaves after the low end (the "m" of "EUR 5m") do not
     break a pair when the high end carries the same letters ("EUR 5m-EUR 10m"; "5am-10pm" is no pair). F14 the year guard
     is narrower: a bare 1900-2099 is a year only after in, since, from, by, until, till, during, through, before or after
     ("in 2025 to $4,000 million" is no pair, "It has 1999 to 5,000 users" is a range). F15 the front-currency guard is
     gone: "between 5 and $10" is a range from $5 to $10. F16 a vague range is one phrase: "a few to several thousand",
     "tens to hundreds of thousands".
     (13) trilix's gate of ce8479b (FAIL; RED 4d66591): F17 a scale letter the number reader does not take on its own
     (m, b, t right after the digits: "EUR 500m") is million, billion, trillion when the number has a currency, or when it
     is one end of a pair whose other end has a currency or a scale (k, M, bn ...); so "EUR 500m-EUR 1bn", "$500m to $1bn"
     and "500k-1m" are ranges at each end's own scale, and "$5m" is $5 million. A bare "5m" with neither (a length,
     perhaps) is left as written. F18 "from a to b" is a change when a change verb is among the six words before "from"
     in the same clause (it stops at , ; : . ! ? and at and, but, while, which, that). F19 "many" and "some" are ends of a
     vague range ("a few to many thousands", "some to many users"), never a quantity alone; a vague range of the context
     that the claim does not hold whole drops the condition "range". Changed behaviour, by F12: "From 2023 to 2025 revenue
     grew 5%" against "Revenue grew 5%" is condition-dropped "range", as "Between 2023 and 2025" already was.
     (14) trilix's gate of 3e1a1b8 (PASS, SHOULD-FIX F20; RED 52a1c9f): a word spelled like a change verb is a noun when
     the word before it is a determiner (the, a, an, this, that, these, those, its, our, their, his, her, my, your, each,
     every) or when a finite verb (has, have, is, are, was, holds, contains, offers, spans, includes ...) stands between
     it and "from": "The rose garden has from 5 to 10 beds", "The cut has from 5 to 10 layers" and "The drop zone holds
     from 5 to 10 people" are ranges, so a claim of one end is condition-dropped. Accepted false flag, on the strict
     side: a change written as a noun ("Revenue saw a rise from 5 to 10 percent", "The increase was from 5 to 10%") is
     read as a range too, so a claim of its end value is condition-dropped, not claim-matches. Limit: the guard finds a
     noun only after a determiner or before a verb on its list, so a noun spelled like a change verb and followed by any
     other verb still reads as a change, and a claim of one end matches ("Cut flowers last from 5 to 10 days", "Rose
     bushes bear from 5 to 10 petals", "Drop shipments take from 5 to 10 days"); a longer list would narrow this, never
     close it.
     Limits, stated on every record: common words are not compared
     ("molecular biology" against "biology" matches, a test says so), a decimal comma ("52,5%") is not read as a decimal
     point, and whether the claim is true was not judged.
     W3 (conditions and arithmetic inside judge.supports) is separate; a computed figure such as "30 points" from 86.8% and
     58.5% is number-absent here, and compute.figure is the method for it. Mechanical and pure: priced as one check
     (1 credit), in the methods tarball, re-run offline by witness-verify. Decision 273 is #81's (Rekor), so this is 274.
     Tests (RED first, a3957d6): `tests_claim/test_claim_matches_quote.py`; the detail assertions moved from lists to
     scalars after the first GREEN run met the signer's schema.
275. **judge.supports 1.18.0: under the second question, a support also needs the quoted sentences' conditions kept and
     the claim's numbers backed, checked by code (library 1.34.0; D13 W3, Michal's "D13 A", Slack
     C0CDYK0D6KW/1797816709.669759; the Xyntherium lessons page, W3).** A model that answers supports can still have read
     past an "up to", an "only if" or a "could", or accepted a figure the page never gives. After agreement, when the runs
     agreed on judged-supports and the second question did not leave it undecided, `condition_check` (code, no model, no
     charge) reads the CONTEXTS: the sentence or sentences that hold each verified quote of every chat run that answered
     supports with facts (its finding's quotes and its facts' quotes; decision 274's sentence rule, `claim_matches_quote._context`).
     Decisions: (1) Opt-in through the second question only (`options.second_question`), which already turns a support with
     a part not shown into judged-partly-supported with `uncovered`; no new option, so the service, the BFF and the MCP pass
     nothing new. Without the second question nothing changes and no `condition_check` is given. (2) Conditions: decision
     274's closed list and keep rule, read over every context, the "range" condition (274 F3, F3b) included; each dropped
     one is named in the list's own words in `condition_check.dropped` (never source text). (3) Numbers, read as 274 reads
     them (a sign is part of the value, a currency part of the unit, and units agree when equal or when one side is a bare
     number and the other one currency; every two of a derivation's units must agree, so EUR 30 and $20 make no $50): each
     number of the statement (outside names, and outside a fact not shown, which is uncovered already) is backed when a
     context has it with an agreeing unit, equal or within half a unit of its last written place (274's rule), or when it is
     DERIVED from two numbers of the contexts: difference (|a - b|; a difference of two percentages may be written without a
     unit, as points), percent change (|b - a| / a x 100, the claim written with %), ratio (b / a, written with x) or sum
     (a + b). A difference and a percent change are sizes, so a signed claim number (-3 points, -20%) is compared by its
     absolute value. A number after an
     approximate bound (about, nearly, roughly, ~ ...) may be within 10% of the derived value; any other within half a unit.
     `condition_check.derived` lists [{number, op}]. A number neither found nor derived is unbacked: it joins
     `condition_check.unbacked` and `uncovered`, as the statement writes it. (4) Any dropped condition or unbacked number
     makes the support judged-partly-supported (NOT_SUPPORTED); nothing ever moves toward judged-supports. (5) The record
     carries `judgment.condition_check` {dropped, unbacked, derived} (judgment is a free object, no new record version); the
     replay (`decide`) gives the same. The prompt bytes are unchanged (the seven files renamed 1.17.0 -> 1.18.0 byte for
     byte). Limits: a context with many numbers (years, prices) can back a claim number by chance arithmetic, so the check
     catches a figure the page cannot give, never proves a figure right; a percent change is read both ways (from a to b
     and from b to a), so 200 and 250 back 25% and 20% alike and the claim's direction (rose, fell) is not checked; only
     two-number operations are tried; names,
     negation and dates are decision 274's method, not this check. (6) Numbers are read as decision 274 (9) reads them
     (W1's second gate, RED 07d792d): a number written in words counts in the statement and in the contexts ("Ten" is 10,
     "three" backs 3, "twice" is 2x); a quantity word or fraction with no value (several, hundreds, a third ...) is
     unbacked unless a quoted context has the same words; in a pair a-b the second number's unit carries to the first, so
     "5%" against "5-10%" drops the range and is not unbacked. (7) And as decision 274 (10) reads them (W1's third gate,
     RED 714263b): a quantity word is the whole phrase with its multipliers, backed only by the same phrase in a quoted
     context ("Hundreds" is not backed by "hundreds of thousands"; "a couple of hundred" is by "a couple hundred"); a
     range's scale after its high end scales it in the contexts and in the statement ("between 5 and 10 million" keeps
     "5-10 million"), and carries to a bare low end, so "5 million" against "5-10 million" drops the range and "5" is
     unbacked. (8) And as decision 274 (11) reads them (W1's fourth gate, RED 3c850f5): a range is read with each end's
     unit and scale ("5 million to 10 million", "$5 to $10"); "scores of" is vague; and a quantity phrase with a scale
     inside a verified quote or right before it must have that scale in the statement, else the condition "scale" is
     dropped (each quote's place in its sentence is kept for this, `_context_quotes`). (9) trilix's gate of #90 at d2d21bb
     (FIX F21; RED 3fd27e3): a derivation's two operands count the same thing. Each number's counted noun is the word after
     it, past a scale word or a scale letter the reader left ("12 engineers" -> engineer, "5m users" -> user; plural folded;
     a function or unit word such as to, and, of, percent, points is none). When both operands have one they must match, a
     number never pairs with itself (or its own carried reading), and for a sum or a difference the statement number's noun
     must match theirs when it has one; a percent change and a ratio describe the change, so their claim noun is not
     compared. A sum never adds the two ends of a range or a from-to change (claim_matches_quote._pairs), while difference,
     percent change and ratio over them stay. So "Revenue rose from $40m to $50m" backs $10m and 25% but not $90m, and "12
     engineers and 5 designers" backs neither 7 engineers, 17 engineers nor 140%, while "12 engineers in Paris and 5
     engineers in Rome" still backs 17 engineers. Changed behaviour, on the strict side (trilix's floor: operands that count
     different things back nothing): "12 engineers and 8 designers" no longer backs "20 people" by a sum. Tests (RED first,
     0046416): `tests_claim/test_judge_w3_conditions.py`. (10) trilix's PASS of #90 at c25b31a (SHOULD-FIX F22; RED
     1f0a67e): amounts of different things with no counted noun still combined ("$40m in sales and $10m in profit" backed
     $50m in sales). An amount's label is the lower-case noun after "in" right after it ("$40m in sales" -> sale), else the
     noun right before "of", "was", "were", "is", "are", "reached" or "at" before it ("revenue of $40m", "profit was $10m",
     "the add-on at $10"); plural folded; a function word or a pronoun is none ("it was $40m"), and so is a year or a
     capitalised word after "in" ("$40m in 2024", "$40m in Europe"). Two operands that both have a label and differ are
     not the same thing, as two counted nouns that differ (9); one label alone refuses nothing. So "$40m in sales and $10m
     in profit" backs neither $50m nor $30m, while "$40m in 2024 and $50m in 2025" still backs 25% and $10m, and "$40m in
     Europe and $10m in Asia" still backs $50m. An auxiliary verb after a number (is, are, was, were, be, been, has, have,
     had) is no counted noun either ("$10m were reported"). Limits, accepted: a label is read only in these two shapes, so
     "$40m from sales" carries none, the word read is the one right before the linking word ("sales this year reached $40m"
     -> year), and a lower-case place after "in" ("in town") reads as a label (strict side).

276. **A public batch settles on its public chain; lab-qbft is asked again behind it (trilix, 21 Dec 2026, after the
     lab-qbft outage).** At ~17:03Z the homelab restarted and one of the three lab-qbft nodes lost its peers; the notary's
     connection sat on it 17:19-19:22Z, so 8 lab-qbft transactions went to a pool no other node sees, and the notary answered
     202 (lab-qbft in_doubt) for each, forever by its design. Every batch notarized in that window stayed pending: 3 on prod
     (71 records, Base MAINNET landed and final) and 5 on dev, although witness-verify checks the public chains only and
     SKIPs lab-qbft ("the operator's own chain, not claimed as checked"), so holding a public batch for it added no proof a
     reader can check. (1) **The rule** (`sealer.settle_public`): a PUBLIC batch whose notary answer is not every chain
     landed, but which names at least one public chain (verify.PUBLIC_CHAINS: base, base-sepolia) and one other, and whose
     every public-chain anchor is landed with a transaction and a block and `final: true`, is settled: the stored result
     gets status `landed`, reason null and `pending_chains` (the other chains not landed with a transaction), and the batch is
     `anchored`. A public anchor not final, without a transaction or missing keeps it pending as before; an OWN batch
     (lab-qbft only, decision 236) is never settled this way. `notary.all_final` does not count the anchors of the chains in
     `pending_chains`. (2) **Behind it, bounded (trilix's #81 lesson: nothing may hold the sealer's tick).** Settled
     batches are asked again in rounds at most every `SETTLED_RETRY_S` (600 s), each batch at most that often (a batch that
     settles counts as just asked), at most `SETTLED_RETRY_BATCHES` (5) per round, the least recently asked first, and each
     ask is ONE request (`notary.seal(..., max_attempts=1)`), never the 60 s repeat loop: one round costs at most 5 short
     requests. A settled batch is no longer asked `SETTLED_RETRY_DAYS` (7) after it closed; its chains out stay named. Only
     an answer with every chain landed replaces its result (`pending_chains` gone), and any other answer leaves it as it
     is: a settled batch never goes back to pending. A lab-qbft transaction that can never be mined (its nonce taken, the
     21 Dec case) is repeated once per 10 minutes at most, for 7 days at most; armarium's notary fix (a recorded
     transaction whose nonce another mined transaction took is settled as not sent) makes the next repeat send it once, so
     it lands and replaces the result; without that fix it stays named in `pending_chains`. (3) **What a reader sees.** The
     seal view and the bundle's seal.json carry the stored result, so a settled seal shows the lab-qbft anchor as the notary
     last gave it (in_doubt, no transaction) and `pending_chains: ["lab-qbft"]`; witness-verify passes it (status landed, a
     landed public anchor with its block_time, every public-chain anchor landed) and adds `NOTE seal-pending: lab-qbft has
     not landed yet; the seal stands on <chains> ...`. When lab-qbft lands later, the seal's time (the public chain's, P5)
     and the verifier's result do not change. This ASSUMES the notary answers a repeat ask of a batch with the same
     public-chain anchor it gave before (not checked here in the notary's code): a full answer replaces the whole stored
     result, so a different Base transaction would move the seal's time (trilix's nit N1 on #86). The seal charge (decision 258) is taken once, at the Base settle, from the
     Base anchor (it skipped pending batches only, and each log row is charged once): nothing is charged when lab-qbft lands,
     and nothing for one that never lands. No method, tarball or vector changes. Tests (RED first):
     `tests_claim/test_settle_public_chain.py` (settles on a final base-sepolia anchor and verifies offline; not final, no
     transaction, nothing landed stay pending; a second tick inside the window asks no settled batch (trilix's F1 on
     #86); asked again only after SETTLED_RETRY_S and replaced by a full landing, then
     never asked again; never goes back; the verifier's NOTE and the same anchored time before and after lab-qbft lands;
     at most SETTLED_RETRY_BATCHES per round, one attempt each, the left-out ones next; not asked after SETTLED_RETRY_DAYS;
     a Base batch charged once and never again; prod base mainnet settles; own and no-public results unchanged; all_final
     skips only the pending chains).
277. **An outside tester's findings (22 Dec 2026): tests.pass 1.1.0, compute.figure 1.2.0, library 1.35.0.** An outside
     tester ran 34 private checks on prod and reported three false SUPPORTED results and one unclear reason. (1) **F1,
     tests.pass and a cut-down JUnit file.** The parser counted only the `<testcase>` elements, so a real report cut down to
     one passing suite was a pass although its own root still declared tests="528" failures="6". Now every `<testsuites>`
     or `<testsuite>` that declares totals is compared with the test cases under it: declared failures + errors above the
     counted ones is tests-failed, with detail `declared_failures`; declared tests that match neither the cases run nor the
     cases run plus skipped (generators differ on whether skipped tests count) give no finding, reason unreadable, detail
     `totals` "inconsistent". A file that declares no totals is read as before. (2) **F2, compute.figure and a chosen
     rounding.** `decimals` or `significant` set the tolerance even when they were coarser than the stated number's own
     digits, so "27.6" with decimals 0 and "25" with 1 significant figure both matched a true 28 (the second record's detail
     even showed computed_scaled 3 against stated_scaled 2). Now the chosen place is honoured only down to the stated
     number's last written digit: a number with a decimal point is read at least at its last written decimal, zeros
     included ("28.0" at tenths, "1.50" at hundredths, "0.0280" at ten-thousandths: the method already read them so with
     no rounding parameter); only an integer's trailing zeros may be read coarser. "13,000" with 2 significant figures is
     still read at thousands, "30" with 1 at tens, but "25" is read at units and "27.6" at tenths, so both differ from 28.
     (The first cut used the last non-zero digit for decimals too, so "28.0" with decimals 0 still matched 28.3; trilix's
     gate on fa6660f, fixed in dcb622e.) A finer chosen place still narrows ("28" with
     decimals 2). Changed detail: "+24.198%" with decimals 2 is read at its 3 written decimals (computed_scaled 24198, still a
     match). The tester's own proposal (round both values to the chosen place) would still pass "27.6" against 28, so this
     rule is the stricter one. (3) **F4, why a log is unreadable.** A readable log that holds no test report (Playwright's
     text output, a deploy log) and bytes that are not UTF-8 both gave reason unreadable with an empty detail. The reason
     stays (no outcome or price changes), and detail `log` now says which: "no-test-report" or "not-utf-8". Reading
     Playwright's text reporter is not added. (4) **F3, the key list a reader pins**, is not a method change and is answered
     separately (the bundle's key list is signed by its own keys, so a reader must pin a key from outside our servers).
     Tests (RED first, 71deafd): `tests_claim/test_external_findings_dec22.py`.
278. **A reader pins the key list from outside our servers (an outside tester's finding F3, 22 Dec 2026).** A bundle's
     key list is signed only by the keys inside it, so a forged bundle with the forger's own key verifies unless the reader
     pins the witness's key from somewhere else, and we published it only on our own servers. (1) The production key lists
     are now published in `trust/` of this public repository, byte for byte as `GET /v1/key-lists/<seq>` serves them, with
     their file and key fingerprints in `trust/README.md` (seq 4 first; each rotation adds its list, old ones stay).
     (2) `witness-verify` adds `NOTE key-list: not pinned: ...` after the key-list check whenever the list came from
     `--keys` or a bundle's `keys.json`, naming `--trust` and `trust/`; with `--trust` there is no such note. A NOTE is no
     FAIL: exit codes and results do not change. (3) Limits: GitHub is a second place, not an independent authority (whoever
     controls both could change both); `--trust` takes one list, so a reader pins the list in force at the record's time.
     No method, tarball or vector changes. Tests (RED first, 665fe0a): `tests_claim/test_key_list_pinning.py`.
279. **A report or a figure must agree with itself (the outside tester's second round, 23 Dec 2026): tests.pass 1.2.0,
     compute.figure 1.3.0, claim.matches-quote 1.1.0, library 1.36.0.** The tester re-tested 277 and 278 and found three more
     false SUPPORTED results. 277 had fixed the self-contradicting report for JUnit only; this decision covers every format.
     (1) **a, Jest JSON** (Vitest writes the same shape). The totals are compared with `testResults`: a listed failed test, a
     declared failure, a suite marked failed with no failed test, a failed or broken suite count is tests-failed. Totals that
     do not match the listed tests, a status no runner writes ("FAILED", "error"), or `success: false` with no failure shown (a coverage or snapshot rule can do that), give
     no finding, reason unreadable, detail `totals` "inconsistent". Tests that did not run count as skipped; a runner that
     counts skipped tests as passed is read by its list. A report cut to its totals (`testResults: []`) is now no finding; the
     vector sample had that shape and now lists its test. (2) **b, pytest summary.** A FAILED or ERROR result line that names a
     test or a .py file, or an earlier summary with failures, while the last summary has none: no finding, "inconsistent".
     Not tests-failed, because captured output can hold the same line; a line of prose ("FAILED to reach the cache") is not a
     result line. (3) **go test -json, found by us.** With no failure in the log, a test or package that starts and never ends,
     or a test whose own output says `--- FAIL:` for it or its subtest, is no finding, "inconsistent". A benchmark is
     left out: without -v go writes no event that ends it. (4) **c, an exact half.** 235 (3)
     took anything within half a unit, inclusive, so that half-up and half-even writers both match; that also let 3.5 be
     written as 3, which neither gives. Now an exact half matches only half-up (away from zero: -3.5 is -4) and half-even.
     A writer who rounds halves toward positive infinity (-3.5 as -3) or down no longer matches. On a match `computed_scaled`
     is the value that matched, so it equals `stated_scaled` (2.5 as 3 showed 2 and 3). claim.matches-quote had the same rule
     ("3%" kept "3.5%") and uses the same function. (5) **F3 again.** `witness-verify` ends with
     `RESULT: PASS (key list not pinned)` when the list came from `--keys` or a bundle, so a script that compares the last line
     with `RESULT: PASS` sees it. The exit code stays 0; a search for the words "RESULT: PASS" still finds it.
     (6) **Marks of failure where the counts do not look, found by our own sweep.** With no failure counted, these give no
     finding, "inconsistent": in JUnit a failure or error element under another parent, name space or letter case, a case
     whose status or result says failed, and declared failures that are not a whole number (or a `failed` attribute above 0);
     in pytest a verbose, progress, xdist or SUBFAILED line, a FAILURES or ERRORS section or a plain -q summary that shows a
     failure, the banner of a run that was stopped (Interrupted, KeyboardInterrupt, pytest.exit), and more tests collected
     than counted (one run in the log); in Go a package that prints FAIL, or a build-fail;
     in Jest `wasInterrupted`. A JSON report that writes a key twice is no report ("no-test-report"). Left alone, because
     honest reports have them: failure messages on a passed Vitest test (a retry), `flakyFailure`, a panic text in Go output.
     JUnit totals: a failure in a case is tests-failed whatever the totals say, and a file that holds more passing cases than
     it declares stands (pytest-rerunfailures writes a case for each try); 277 (1) refused both.
     (7) **Large and damaged input.** Every reader takes time in proportion to the size of the log, also for one very long
     line. JSON nested too deep, NaN or Infinity, and counts that are not whole numbers up to 999,999,999 are answered
     (no finding) instead of raising. claim.matches-quote reads a context of at most 50,000 characters and has a limit on its
     whole work over every place the quote is in; past either: no finding, reason too-large. It compares long numbers digit
     for digit (at 28 digits two different ones were equal), as compute.figure does up to 64 characters a number. Its answers
     are otherwise those of 1.0.0: 100,000 random texts gave no difference but the exact half.
     (8) Limits, known: pytest's own JUnit file with subtests (tests="4", one case) and a pytest-shard log ("collected 7",
     3 run) are refused, because they read the same as a cut-down report. A doctored report that agrees with itself still passes (the method says the log's origin was not
     verified). judge.supports' own number check still takes a half inclusively; there a model has judged the
     sentence first, and changing it needs a judge version of its own. Not changed here.
     Tests (RED first): `tests_claim/test_external_findings_dec23.py`, with honest reports as Jest 30, Vitest, pytest 9 and Go
     print them.
280. **Large evidence is read in a process of its own (`claim_witness/guarded.py`).** The methods are pure Python, and a file
     of the largest size the API takes can need many times its size to parse. For tests.pass, compute.figure,
     claim.matches-quote, quote.in-source and match.text, evidence over 256 KiB is read in a child process with at most
     448 MiB of address space, 30 s of processor time and 60 s in all; the method code, and so the answer, is the same.
     A file that needs more, or whose answer is over 3 MiB besides the text for a model (a list of every place a short claim stands in a text that repeats
     it), is refused with **413 `too-costly`**: nothing is signed, because the limit is the service's and
     not the method's, so a record would not re-run to it. For judge.supports everything done before a model is asked (each
     item's text, the search for the claim's own words, the size and injection checks, the input) happens in the child when its
     evidence, objects and captures together, is over 256 KiB; the service gets back the prepared input. That search now reads a
     text once and keeps none of its words: the same places are found, and a claim that repeats one word costs no more than
     another (it took 24 s for 200 KB); a text that is nothing but the claim is looked through once, not once for each place.
     The 3 MiB hold for judge.supports in the service itself too. There, evidence over 32 KiB is prepared one at a time: a request with evidence between 32 KiB and
     256 KiB waits for the ones before it, another account's too. Evidence up to 32 KiB, all items together, never waits. One large file is read at a time, and one account has at most one in hand:
     **429 `large-file-busy`**, with "retry after 5 s" in the detail and a Retry-After header. It is no answer to the request, so
     the request's Idempotency-Key and its agent's nonce stay free and the same request can be sent again with them. Of a capture only the files a
     method parses count towards the 256 KiB, never its screenshot. Not covered: pages the fetcher captured are read in the
     service when they are observed, and images. The api container's memory limit must hold the service and one child: 1 GiB on dev. The image sets
     `MALLOC_ARENA_MAX=2`, because each request runs in a new thread and glibc's per-thread pools are seldom given back.
     Honest files of 20 MB (JUnit, Jest, CSV, HTML, a text log) are answered in 0.5 to 16 s; judge.supports says too-large for a
     20 MB log or page as before, but a text of that size made of very short or very long words, or with one emoji in it, can be
     413. Tests: `tests_claim/test_guarded.py`, `tests_claim/test_guarded_judge.py`.
281. **A list of records or jobs never holds their contents.** `kept_rows` (it was `kept_list`) returns the short columns of the
     kept records, and `answered_jobs` the ids of the jobs that hold an answer; an envelope, a body or an answer is opened one
     row at a time with `get_kept` or `get_job`, and only where it is needed. This holds for the backfills at the start (graph,
     search, browse), the regular clean-up, the n-dim passes, the takedown re-index and an owner's record search, so the memory
     of each follows the largest single row and not the size of the tables. The start embeds the records that have no embedding
     one text at a time too, and the sealer reads only the anchored batches young enough to be asked about again. At the start, an answer whose edges are already
     written is not opened: `put_edges` writes a record's edges in one statement, so they are all there or none is. The answers
     of the API do not change. Tests: `tests_claim/test_list_rows.py`.
282. **compute.figure 1.4.0: the open part of a private record says nothing about the figure.** `detail` is open in a private
     record: `GET /v1/records/{id}` gives it to anybody who has the id. Until 1.3.0 it held the recomputed and the stated number
     (`computed_scaled`, `stated_scaled`), the caller's own column name when a column or a cell could not be read, and for
     `count` the number of cells, which is the figure (trilix, 31 Dec 2026). `decimals` could show its size (-3: thousands), and
     `division` and `base` that a cell is zero or negative. detail now holds the operation, the number of cells (not for
     `count`), `needs`, `row`, `table`, and `column` as the place, from 1, in the request's `columns`. Every cell that stops the
     computation gives `{row, column}`, whatever is in it. The recomputed number is
     in the statement, "... is 51000 at the stated rounding (recomputed: 48,250).", and so is the reason when a value stops the
     computation, "(not computed: division by zero)". A private record keeps its statement in the body; a public one shows it.
     The screening of a public claim and of a disclosure leaves out that number at the end of the statement (`screen._said`):
     the witness wrote it, and "0.66666667" has a phone number's shape. Every word of the caller is screened as before.
     Findings, outcomes, params and price do not change. The verifier does not change either: it compares `detail` and the
     statement with a re-run of the methods tarball the record names, so a record of 1.3.0 still re-runs from its own tarball.
     No private compute.figure record was kept on production or dev when this was made. Library 1.37.0.
     Tests (RED first): `tests_claim/test_figure_detail_no_values.py`.
283. **`/metrics`, on a port of its own.** Until now nobody was told when the service was down, answered errors or stopped sealing.
     `WITNESS_METRICS_PORT` (default 2112) serves `GET /metrics` in the Prometheus text format, on its own thread, and nothing
     else; the API's port answers 404 for it, because callers reach that one. A bad or taken port, or the API's own, stops the
     start; `off` turns it off and the start line says so. Counted since the start: requests and their seconds by route template,
     verb and status code (`none`: no answer), signed answers by method and outcome, checks that ended without one by status
     (their request may have been answered 202 before), requests and checks that failed on the witness's side, each once and
     from 0 at the start (Prometheus sees no increase in the first value of a series), failed rounds of the three background loops and when each last ended one
     (a loop that hangs fails nothing, only that age tells), what a round keeps to itself (notary answers, log entries, record
     copies and seal charges, ok or failed), and model calls on the witness's own key by how they ended. Measured at the scrape:
     the signer, the database, the age of the oldest payload in no batch, the batches without an anchor and the age of the
     oldest, public batches closed without a notary and log entries given up in the last day, and record copies and
     owners' chains that failed for good. The port has a thread of its own, so an answer says that the process lives, not that the API takes requests: an
     alert on Kubernetes' readiness says that. The database is read through a connection of its own, for 8 seconds at most: when it refuses or hangs,
     `claim_witness_database_up` is 0, what comes from it is left out, and the scrape still answers. Every label is from a fixed list: no account, id, url, key or word of a claim, and
     a path nobody serves counts as `other`. A private check counts under the outcome `private`: with few checks a day a count
     per outcome could tell how one of them ended. `claim_witness/metrics.py`, standard library only; methods and records do
     not change. Tests (RED first): `tests_claim/test_metrics.py`, `test_metrics_pg.py`. Scrape and alert rules: `k8s/claim-metrics-dev.yaml`, `-prod.yaml`.
284. **A request the service fails on gets an answer.** While the database can't be reached it is 503 `database-unavailable`; an
     error nobody expected is 500 `internal`. Before, the connection ended without an answer. The answer names no cause, the log
     does, and the connection is closed after it. A caller who hung up, or an answer that has begun, gets no second one: such a
     request still counts as `none`, or under the status that was sent. Tests: `tests_claim/test_always_answers.py`.
