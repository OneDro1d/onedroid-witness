# claim-fetcher (slices B2a and B5a)

The claim witness's page fetcher: a small HTTP service, called only by the witness, that opens one web page in Chromium
and returns what it observed: the archive, the raw bytes, a screenshot, the rendered DOM with hidden elements marked,
and a manifest (SPEC §2.3) with every file's sha256 and size.

Package `claim_fetcher/`, image `Dockerfile.fetcher`, dev manifest `k8s/fetcher-dev.yaml`, tests `tests_fetcher/`.

## API

```
POST /v1/capture    {"url": "https://…", "capture": "page", "viewport": [1280, 900]}
                    header X-Fetcher-Secret: <the shared secret>
                    (capture "post": a Bluesky post, below; capture "video": one public video, below)
  200 application/x-tar   manifest.json first, then capture.wacz, response.body, screenshot.png, rendered.html,
                          hidden-nodes.json (screenshot.png absent when none could be taken: A screenshot that fails)
  4xx application/json    {"error": <code>, "detail": "…"}                      refused before any request
                          {"error": <code>, "detail": "…", "manifest": {…}}     after at least one request
GET  /healthz       {"ok": true, "selftest": {…}}
```

**Error answers carry a partial manifest** once at least one request was made (robots.txt counts; a refusal of the URL
or its host before anything was fetched has none):

```json
{"error": "blocked", "detail": "blocked 169.254.169.254: address-not-public 169.254.169.254",
 "manifest": {"requested_url": "https://postman-echo.com/redirect-to?url=http://169.254.169.254/",
              "redirects": [{"url": "https://postman-echo.com/redirect-to?url=http://169.254.169.254/",
                             "status": 302, "location": "http://169.254.169.254/"}],
              "fetched_at": "2026-11-24T10:41:07Z", "fetch_ms": 1204, "resolved_ips": ["…"],
              "robots": "allowed",
              "robots_txt": {"url": "https://postman-echo.com/robots.txt", "status": 404, "sha256": "…"}}}
```

- `redirects`: the main document's hops recorded so far, so a hop the proxy refused still leaves the hop before it (its
  URL, status and `Location`) on record; the refused hop itself is never fetched.
- `resolved_ips`: the addresses vetted so far for the hosts of that chain (the first host's, then each later hop's).
- `robots`: `allowed` | `disallowed` | `unavailable`, or `null` when the error came before robots.txt was decided.
- `robots_txt`: `{url, status, sha256}` of the robots.txt that was read (`url` after its own redirects, `sha256` over
  the bytes kept, at most 512 KiB), or `null` when none could be read.
- The service's log line (`capture-refused`) records the code, the detail, the redirect chain, robots and fetch_ms; the
  success line (`capture`) records the redirect chain too.

| code | HTTP | meaning |
|---|---|---|
| `bad-request` | 400 | not JSON, no url, url over 4096 chars, `capture` other than `page`, `post` or `video`, a post URL that is not `https://bsky.app/profile/…/post/…`, a bad `handle` (or one with `capture: page` or `video`), a YouTube URL with `capture: video` (`youtube-needs-witness-apify-key`), bad viewport |
| `scheme` | 400 | not http or https (checked before anything else runs) |
| `port` | 400 | a port other than 80 or 443 |
| `unauthorized` | 401 | missing or wrong secret (`hmac.compare_digest`) |
| `blocked` | 403 | the host or an address it resolves to is not public, credentials in the URL, a redirect to such a place, more than 5 redirects |
| `robots-disallowed` | 403 | robots.txt disallows the path for `OneDroidWitness`, of the requested address or of one it redirects to (partial manifest: `"robots": "disallowed"`, `robots_txt` names the file that decided) |
| `timeout` | 408 | the 15 s wall time ran out, or the main document's connect got no answer (no SYN-ACK within 5 s) on every vetted address |
| `too-large` | 413 | the main document is over 10 MB, or the capture's byte budget (30 MB) ran out |
| `download-not-text` | 415 | the browser turned the main document into a download (an attachment, or a type it does not show, such as text/csv), and the body is not text. A text download (text/*, application/json, application/xml, application/csv, any +json or +xml type) is captured like a page instead: the body as `response.body` with its served media type, shown in a `<pre>` as the visible text (D143). The witness reads this code as `unreadable`. Such a capture's manifest carries `"shown_as": "text-download"` (absent on every other capture), and the witness signs it into the observation: `rendered.html` and the screenshot are then a page the fetcher built from `response.body`, not one the server sent, so a verifier comparing them with the body must not take the difference for tampering. Fetcher 1.1.0 |
| `unreachable` | 422 | the host does not resolve (NXDOMAIN or no address from the public resolvers), or a vetted address refused the connection |
| `busy` | 503 | more than `FETCHER_MAX_CONCURRENT` (2) captures at once |

The manifest (`final_url` is the page that is shown, also when the first page moved on by itself: that hop is in `redirects`
with the status the left page was served with, decision 39): `requested_url, final_url, redirects [{url, status, location}], fetched_at, fetch_ms, status,
resolved_ips` (the vetted addresses of the final host), `tls {version, leaf_sha256}` (null over http), `robots`
(`allowed` | `disallowed` | `unavailable`), `fetcher {id, version, browser, viewport, user_agent, isolation, image?}`,
`files [{name, sha256, size, media_type}]`, and `render {settled_by, settle_ms}` (below), plus `screenshot` only when the
full-page screenshot failed (A screenshot that fails, below).

`fetcher.image` (brief FBID) is the fetcher image digest the deployment was CONFIGURED with, `sha256:<64 lowercase hex>`,
copied from `FETCHER_IMAGE_DIGEST` into every manifest that has a `fetcher` block (page, `capture: post`, `capture: video`;
partial manifests of error answers have no `fetcher` block). With the setting unset the key is absent and the block keeps
exactly the fields above. The witness signs it into the observation's `fetcher` (README_CLAIM.md, Observations), so a
record names the build that captured it. **The fetcher does not measure its own image:** `tools/rollout_claim.py` sets the
image and this digest from the same pinned reference, but a `kubectl set image` without the tool leaves `fetcher.image`
naming the old image. This caveat applies to `WITNESS_IMAGE_DIGEST` and to match.screenshot's `code_sha256`, the one method
whose code hash is the image digest; a pure method's `code_sha256` is hashed from the running methods tarball, so it is
measured.

**Render until loaded** (`claim_fetcher/sandbox.py` `settle`, `settle_decision`). After `load` the capture does not wait a
fixed time: every 250 ms it reads the visible text (`document.body.innerText`, its length and a hash) and the requests still
open, and ends on the first of:
- `network-idle`: no counted request open, none started or ended for 500 ms, the visible text unchanged for 1 s, and at
  least 3 s since `load` (`NETWORK_IDLE_FLOOR_MS`; the cap, if `FETCHER_SETTLE_MS` is lower). A count-up animation after
  the data arrived, or numbers a timer writes within 3 s of `load` with no request (dev record b9a94193, a 2.5 s timer,
  was judged over its zeros before the floor), is waited out; text written later than that with no request open is not;
- `text-stable`: the text unchanged for 3 s while every counted request still open has been open for at least 7 s and
  none of them can carry the page's data (an image or font that never finishes). A fetch, XHR, script, document or
  unclassified request still open, however old, keeps the capture going to its cap: a slow data API and a long poll look
  the same from outside, so the capture never claims the page loaded while one is open, and ends `deadline` instead. (A
  third rule, text unchanged 6 s with only short requests open, was added for decision 260 and withdrawn by decision 263:
  it read a data request that failed just before the cap as a loaded page.);
- `deadline`: the settle time ran out: `FETCHER_SETTLE_MS` (default 10000), bounded by the capture's own 15 s. The
  fetcher then logs one `{"event": "settle-deadline", "open": [[type, ms open, "first" | "third", headers received, bytes
  received, sent on the wire, initial priority, initiator], ...], "text_quiet_ms", "net_quiet_ms", "settle_ms", "proxy":
  [[kind, "first" | "third", port, result | "pending", bytes down], ...]}` line (at most 20 open requests, oldest first,
  never a URL, host or IP). It is not signed: the manifest's `render` stays `{settled_by, settle_ms}`.

Requests of type EventSource, WebSocket, Ping, CSPViolationReport, Media, Prefetch and Manifest are not counted, and neither
is any request of priority VeryLow: Chromium gives that to every `<link rel="prefetch">`, and reports one with `as="script"`
as type Script (D106 run 3: a page declaring 208 of them ended `deadline` because a few never answered; README_CLAIM decision
263). A prefetch is for a later navigation, never this page's data.
`settle_ms` is how long the wait took, from `load`. A static page settles at the floor, about 3 s.

What the label does and does not prove. `network-idle` says that for that moment nothing was open and the text had not
moved for 1 s, at least 3 s after `load`; it does not prove the page's data arrived. A page that starts its data request,
or writes its numbers, from a timer more than 3 s after `load`, with nothing open before it, is captured before that
(`network-idle`, data missing), and placeholder values a page never replaces (`--`, zeros) look loaded. `deadline` says the wait ran out: the text was still moving or a data request was still open (judge.supports
1.7.0 holds such a capture back as `page-not-loaded`). A page that polls with fetch/XHR without end therefore always ends
`deadline`.

Files:
- `capture.wacz`: WACZ 1.1.1, built by hand with `warcio` WARC records: `archive/data.warc.gz` (warcinfo, then a
  response and a request record per exchange; bodies decoded, original `Content-Encoding` kept as
  `X-Archive-Orig-Content-Encoding`), `indexes/index.cdx` (CDXJ, sorted, offsets checked by the tests),
  `pages/pages.jsonl`, `datapackage.json` (sha256 and size per file) and `datapackage-digest.json`. It is deterministic:
  the same exchanges give the same bytes.
- `response.body`: the main document's bytes exactly as received (content-decoded, never charset-decoded), read through
  the DevTools Fetch domain at the Response stage.
- `screenshot.png`: full page at the viewport width (1280), capped at 16384 px high. Absent when no screenshot could be
  taken (A screenshot that fails, below).
- `rendered.html`: the DOM once the page has settled (see Render until loaded), every element that is not visible carrying
  `data-witness-hidden="1"`.
- `hidden-nodes.json`: `[{xpath, excerpt, sha256, reason}]` for the marked elements; `sha256` is over the element's
  whole whitespace-normalised text, `excerpt` its first 200 characters.

**A screenshot that fails** (`claim_fetcher/sandbox.py` `take_screenshot`) does not fail the capture. Prod, 2026-12-09
15:24Z: an 83 KB text/plain page (raw.githubusercontent.com, `claim_witness/verify.py`) loaded, then the full-page
screenshot raised `TimeoutError: Page.screenshot: Timeout 5000ms exceeded.`; nothing caught it, so the answer was 500
`internal` and the witness got `fetcher-unavailable` for a page whose text was there. Now:
- the full-page screenshot is taken exactly as before; when it works the capture, the manifest and the files are unchanged
  (no `screenshot` key);
- on a Playwright error (`TimeoutError` or any other), one viewport-only retry: `full_page` false, the same type and 5 s
  timeout, no clip, ended 1 s before the capture's deadline (no retry with under 500 ms left). If it works,
  `screenshot.png` is the viewport image (1280 x the viewport height) and the manifest has
  `"screenshot": {"result": "viewport", "full_page_error": "TimeoutError: Page.screenshot: Timeout 5000ms exceeded."}`;
- if it fails too, the capture has no `screenshot.png` (not in the tar, not in `files`) and the manifest has
  `"screenshot": {"result": "omitted", "full_page_error": "…", "viewport_error": "…"}` (`viewport_error` is
  `no time left for a viewport retry` when there was none). Each reason is the error's type and first line, at most 200
  characters (Playwright's call log is dropped).

Any other exception still fails the capture. The witness accepts a capture without `screenshot.png`: it checks the tar
against the manifest's own file list, signs the observation with the files there are, and judge.supports'
`options.screenshot` sends no image for it (`tests_claim/test_capture_without_screenshot.py`). The `screenshot` note is
not signed into the observation (like `fetcher.user_agent`); a signed observation shows a missing screenshot by the
absence of `screenshot.png` from its `files`.

"Not visible" (`claim_fetcher/hidden.js`): `display:none`, the `hidden` attribute, `visibility:hidden|collapse`,
`opacity:0` (on it or an ancestor, through `checkVisibility()`), `font-size:0`, a transparent text colour, a text colour
equal to the opaque background behind it, a box wholly left of or above the page, the 1x1 `sr-only` pattern, and own
text whose rendered boxes keep no area after clipping by every clipping ancestor (`overflow:hidden|clip`, `clip`,
`clip-path: inset()`), which covers `height:0` containers, `text-indent:-9999px`, `clip-path: inset(50%)` and
`transform: scale(0)`.

## capture: post (slice B5a, Bluesky)

```
POST /v1/capture    {"url": "https://bsky.app/profile/<handle or DID>/post/<rkey>", "capture": "post",
                     "handle": "<the handle to check, optional>", "viewport": [1280, 900]}
```

Only `https://bsky.app/profile/<handle or DID>/post/<rkey>` is accepted (no port, query or fragment); any other URL,
a `handle` that is not a valid handle, or a `handle` with `capture: page`, is `bad-request` before any request is made.
X, LinkedIn and TikTok are never fetched here: the witness answers them `method-not-applicable` without calling the
fetcher. Two parts run side by side (`claim_fetcher/post.py`):

- **The page**: the normal page capture of the bsky.app URL, unchanged (namespace, Chromium, proxy), so a person can see
  the post (screenshot, rendered text). Its failure is the capture's failure, with its code.
- **The platform part**, outside the namespace (like robots.txt), through an `EgressProxy` of its own (the same address
  rules: resolve once through the public resolvers, vet every address, dial the vetted address; every redirect is a new
  CONNECT; TLS certificates are checked), bounded by `FETCHER_POST_TIMEOUT_S` (15 s):
  1. the repository DID: the URL's DID, or the URL's handle resolved;
  2. its DID document: `https://plc.directory/<did>` for did:plc, `https://<domain>/.well-known/did.json` for did:web;
  3. `GET <pds>/xrpc/com.atproto.sync.getRecord?did=…&collection=app.bsky.feed.post&rkey=…` from the
     `AtprotoPersonalDataServer` the document names (an https DNS name, no port or path; anything else is not asked);
  4. the claimed handle (the request's `handle`, else the URL's handle, else the document's first `alsoKnownAs`):
     DNS TXT `_atproto.<handle>` through the public resolvers (`dnsclient.PublicResolver.txt`), else
     `https://<handle>/.well-known/atproto-did`; then the resolved DID's document read back (the author's, or another
     DID's): `bidirectional` when it lists `at://<handle>`.
- **The proof** (`claim_fetcher/atproto.py`, standard library only, verify-only): the CAR's every block must hash to its
  CID; the one root is the commit; its `did` must be the repository's; its `sig` (64 bytes, r||s, low-S) must verify
  over sha256(DAG-CBOR of the commit without `sig`) against the document's `#atproto` Multikey (secp256k1 or P-256,
  compressed); the MST path from the commit's `data` to `app.bsky.feed.post/<rkey>` must be complete, and the record
  block's `$type` must be `app.bsky.feed.post`.

Extra files in the tar: `platform.json`, `did-document.json` (the author's document, exactly as read), `post.car` (the
getRecord answer), and `handle-did-document.json` when the claimed handle resolved to another DID. The manifest gains
`"platform"`, exactly the SPEC §2.3 fields:

```json
"platform": {"name": "bluesky", "post_uri": "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3n2opitxdyc2j",
             "author_did": "did:plc:z72i7hdynmk6r22z27h6tvur", "handle": "bsky.app",
             "handle_resolution": {"method": "dns-txt", "result_did": "did:plc:z72i7hdynmk6r22z27h6tvur",
                                   "at": "2026-11-24T21:21:49Z", "bidirectional": true},
             "did_doc_sha256": "781c2ce3…", "signature": "verified",
             "commit_cid": "bafyreiganlnm7rxvccufniiwk7p2jqrupt6cr43nxhvv4hfzjbjltwqylm",
             "created_at_claimed": "2026-11-19T18:33:36.813Z"}
```

`platform.json` has those fields plus `url_actor`, `record_cid`, `commit_rev`, `pds`, `key_type`, `author_handles`,
`signature_reason` (why not verified: `no-key`, `unsupported-key`, `no-pds`, `pds-status-<n>`, `bad-car`, `bad-commit`,
`commit-did-mismatch`, `bad-signature`, `bad-mst`, `proof-incomplete`, `record-not-in-proof`, `bad-record`,
`wrong-type`, `did-document-unreadable`, `url-handle-unresolved`) and `handle_did_doc_sha256`.

| situation | result |
|---|---|
| the DID document or the PDS cannot be reached (refused address, timeout, no answer, too large) | the capture fails with that code (`blocked`, `timeout`, `unreachable`, `too-large`) |
| the DID document answers other than 200 | `unreachable` |
| the PDS answers other than 200 (record gone, repo taken down), the document has no usable key or PDS, the URL's handle does not resolve | `signature: "not-available"` |
| the proof does not check (any reason above from `bad-car` on) | `signature: "failed"` |
| the claimed handle does not resolve, resolves two ways (two `did=` records), or its DID's document does not list it | `bidirectional: false` (`result_did` null when nothing resolved) |

## capture: video (brief witness-render-video-2026-12-04, part 4)

```
POST /v1/capture    {"url": "https://commons.wikimedia.org/wiki/File:…webm", "capture": "video"}
  200 application/x-tar   manifest.json first, then transcript.txt, info.json (when the extractor gives one), the frames
```

One public video (any site yt-dlp reads, or a direct media file), watched in the same sandbox as a page, with the binaries
and flags social-transcribe uses (trilix-social-mcp 746e02d, `internal/connectors/transcribe`), not a call to that service
(it writes to Engram and takes no frames). `claim_fetcher/video.py`:

- **Service side** (`capture_video`): the URL and its host are checked as for a page (a YouTube URL is refused first, see
  below); the whisper model is located and hashed (a missing model is `internal` before any request); a fresh
  `EgressProxy` for this capture alone, whose byte budget (per response and in all) is `FETCHER_VIDEO_MAX_BYTES`;
  robots.txt through it, decided as for a page; then the worker. The whole capture is bounded by
  `FETCHER_VIDEO_TIMEOUT_S` (240 s), robots.txt included, separate from the page's 15 s.
- **Worker** (`python -m claim_fetcher.sandbox video`, through `nsrun`: the same `unshare --user --net --map-root-user
  --mount` namespace, hidden paths covered, only `lo`, the loopback bridge to the proxy). No browser. In order:
  1. `yt-dlp --ignore-config --no-plugin-dirs --no-cache-dir --no-exec --no-playlist --playlist-items 1:1 --flat-playlist
     --proxy http://127.0.0.1:<bridge> … --dump-single-json --skip-download -- <url>`: the bridge is yt-dlp's only route
     out (no proxy variables, a minimal environment with its own `HOME`); every host it asks for is resolved, vetted and
     dialled by the proxy under the page's address rules. A playlist, a live stream, or a known duration over
     `FETCHER_VIDEO_MAX_DURATION_S` (900 s) is refused here, before any media byte;
  2. `yt-dlp … --load-info-json <that item> -f <FORMAT> --max-filesize <bytes> --match-filters "!is_live & duration <=?
     900" -o media.%(ext)s`: the very item checked in step 1. FORMAT is the lowest format with both audio and video at
     <= 480p, else the lowest with both, else audio only (`w[vcodec!=?none][acodec!=?none][height<=?480]/w[vcodec!=?none][acodec!=?none]/wa/w`);
  3. `ffprobe -protocol_whitelist file` on that one file: every format name must be a plain audio/video container
     (social-transcribe's list) with an audio or video stream; anything else (a text file posing as a playlist) is
     `unreachable` (`no-media: …`);
  4. with audio: `ffmpeg -protocol_whitelist file -i media -vn -map 0:a:0 -ac 1 -ar 16000 -c:a pcm_s16le -t <cap>` ->
     `whisper-cli -m <model> -f audio.wav -t <threads> -l auto -oj -of audio.whisper -pp` -> `transcript.txt`, one line per
     segment, `[hh:mm:ss] text` (the segment's start from `-oj` offsets; whitespace collapsed; a segment that is only a
     sound tag such as `[MUSIC]` dropped). No speech, or no audio track, is an empty transcript, not an error;
  5. with video: `ffmpeg -protocol_whitelist file -i media -an -vf "fps=1/N,scale=-2:'min(480,ih)'" -q:v 3 -t <cap>`, the
     k-th frame named for its second: `frame-000000.jpg`, `frame-000010.jpg`, … (N = `FETCHER_VIDEO_FRAME_INTERVAL_S`,
     default 10, 1 to 30);
  6. the media file's sha256 and size; the media and the wav are then deleted: they are never sent and never kept.
- A duration the extractor does not know is **cut**: the wav and the frames stop at the cap.

The manifest has the page manifest's fields, with `redirects: []`, `tls: null` (yt-dlp's TLS is inside the tunnel the proxy
only splices), `status: 200` (the media was fetched), `final_url` = `requested_url`, `fetcher.browser: "yt-dlp <version>"`
and `fetcher.viewport: []`, no `render`, and:

```json
"video": {"media_sha256": "5b180a4b228c5810d67fe7e8fae42fbdac519655f5cdc265a52efcd6facb4565", "media_bytes": 4889683,
          "duration_s": 150, "frame_interval_s": 10, "frames": 15,
          "transcriber": {"engine": "whisper.cpp", "model": "small-q5_1",
                          "model_sha256": "ae85e4a935d7a567bd102fe55afc16bb595bdb618e11b2fc7591bc08120411bb"}}
```

(the real run of 4 Dec 2026 on `https://commons.wikimedia.org/wiki/File:Could_You_Have_Prediabetes.webm`, a CDC
public-domain clip: 50 s on the build host, 8 CPUs; yt-dlp chose the 426x240 transcode, the lowest with audio and video.)

`duration_s` is the seconds transcribed and sampled (the media's length, rounded, or the cap when it was cut); `frames` the
number of frame files. `files`: `transcript.txt` (`text/plain; charset=utf-8`), `info.json` (the extractor's `title`,
`uploader`, `upload_date`, `duration`, `webpage_url` only), the frames (`image/jpeg`). No `rendered.html`,
`screenshot.png`, `response.body` or WACZ.

| situation | result |
|---|---|
| a YouTube URL (host `youtube.com`, `youtube-nocookie.com`, `youtu.be`, `youtubekids.com`, `youtube.googleapis.com` or a subdomain of one: `www.`, `m.`, `music.`, `gaming.`) | `bad-request` (`youtube-needs-witness-apify-key: …`) before any request; the witness never sends one |
| any other URL that yt-dlp resolves to YouTube (its metadata's `extractor_key`/`extractor` starts with `youtube`: an embedded player, a redirecting short link) | `bad-request` (`youtube-needs-witness-apify-key: yt-dlp resolved this URL to YouTube …`) after the metadata call, nothing downloaded; the witness answers it as a typed YouTube URL |
| yt-dlp reaches for any YouTube host (`youtube.com`, `youtube-nocookie.com`, `youtu.be`, `googlevideo.com`, `ytimg.com` or a subdomain of one: its metadata step, the media, a thumbnail) | the capture's egress proxy refuses the name before it is even resolved (`denied-host`), so YouTube gets no request at all from the witness; the capture is `bad-request` (`youtube-needs-witness-apify-key: this video is served from YouTube (<host>) …`) |
| robots.txt disallows the URL's path | `robots-disallowed`, nothing downloaded |
| the extractor fails (unsupported URL, no video, 404), a playlist, a live stream | `unreachable` with yt-dlp's last `ERROR:` line, `playlist: one video only` or `live-stream` |
| a known duration over the cap; the media over the byte cap (`--max-filesize`, or the proxy's budget) | `too-large`, before download when known |
| a host on the way (page, CDN, media) resolves to a refused address | `blocked` (the proxy's refusal) |
| `FETCHER_VIDEO_TIMEOUT_S` runs out | `timeout` |
| a missing model, ffmpeg or whisper failing | `internal` |

**YouTube** blocks server downloads, and the fetcher still never reaches it: every YouTube host is refused here as above.
The witness reads YouTube itself through its own Apify key (README_CLAIM decision 266, D125): it has the Apify actor
download the video, then asks this service for an ordinary `capture: video` of the file the run returns (an https
apify.com address), so nothing here changes. Without that key the witness answers YouTube `method-not-applicable` without
calling the fetcher, as X, LinkedIn and TikTok are for `capture: post`.

**The real binaries** are proven by `tools/e2e_video_capture.py URL OUT_DIR --model …` (the namespace, bridge, proxy,
yt-dlp, ffprobe, ffmpeg and whisper-cli as deployed); the tests use stub binaries (`FETCHER_*_BIN`, a stub model file), so
none skips in CI for want of yt-dlp, ffmpeg or a model (tests `tests_fetcher/test_video.py`).

## Isolation (ARCHITECTURE §4 TB2)

The cluster refuses `NET_ADMIN` and does not enforce NetworkPolicy, so the pod cannot firewall itself. Instead:

```
 pod network namespace                       | worker: user + network + mount namespace (unshare, unprivileged)
                                             |   only `lo`
 API :8090 ── capture ── EgressProxy         |
                         (asyncio, Unix      |   bridge 127.0.0.1:<random> ── Unix socket ──┐
                          socket only, 0600, |        ▲                                      │
                          in a 0700 tmp dir) |        │ HTTP proxy                           │
                            ▲                |   Chromium (headless shell)                  │
                            └─────────────── Unix socket (the one way out) ◄────────────────┘
                            │
                            └── resolves once, vets every address, dials the pinned IP on 80/443 → internet
```

- **The worker** (`claim_fetcher/sandbox.py`) is started by `nsrun` as
  `unshare --user --net --map-root-user --mount --propagation unchanged -- python -m claim_fetcher.sandbox capture`,
  in its own process group (killed whole at the deadline) with a minimal environment (no secret path, no tokens). In
  its new network namespace the only interface is `lo`, which it brings up. It opens a TCP listener on
  127.0.0.1:<random> that bridges each connection over the Unix socket to the egress proxy outside, and starts Chromium
  with that listener as its HTTP proxy. Playwright forces loopback through the proxy too (`<-loopback>`), so even
  `http://127.0.0.1/` goes to the proxy, which refuses it.
- **Browser flags:** `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
  `--webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-quic`, `--dns-prefetch-disable`,
  `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1` (the browser never resolves a name itself), plus
  background networking, component update, sync, pings and DoH off. Service workers are blocked, downloads refused.
  Even with every flag ignored, page script (WebRTC, QUIC, direct sockets) meets a namespace with no route anywhere.
- **The egress proxy** (`claim_fetcher/proxy.py`) runs outside the namespace and listens **only on the Unix socket**,
  never on TCP, so no other pod can use it. CONNECT (https) and plain HTTP in absolute form. For every request (and so
  for every redirect, which is a new request) it resolves the host once, refuses unless every address is allowed, and
  dials the vetted address, never the name. A refused CONNECT gets 403/502/504 with `X-Fetcher-Refused: <code>`; a
  refused plain-HTTP or origin-form request is closed without a byte, so page script sees a network error, never an
  answer it could read.
- **DNS** (`claim_fetcher/dnsclient.py`): names are resolved only through the configured **public** resolvers
  (`FETCHER_RESOLVERS`, default `1.1.1.1,8.8.8.8`), queried directly: A, then AAAA, over UDP, retried over TCP when the
  answer is truncated or UDP has no reply in 1 s (then TCP only for the rest of the capture); the next resolver when one does not answer or answers SERVFAIL/REFUSED. The system resolver
  (`getaddrinfo`) is never called for a capture target, robots.txt included, so no query goes to the pod's cluster DNS
  service (a private address). Each resolver must itself pass the address rules below (public, outside
  `FETCHER_BLOCKED_CIDRS`), or the service refuses to start. The query name is absolute (there is no search list).
  NXDOMAIN is `unreachable`. An answer is used only when its ID, flags and question match the query, and only the
  addresses on the CNAME chain from the asked name count.
- **Address rules** (`claim_fetcher/addr.py`, a superset of the argus-claims toolkit's `fetch.py` `is_public` and
  `_vet`, the egress guard onedroid-audit's `external_fetcher` uses: resolve once, every address global and outside the
  refused ranges, dial only vetted addresses; one difference: the toolkit refuses every IPv4-mapped address, this judges
  it as the IPv4 it carries): refused are this-network, RFC 1918, CGNAT 100.64/10, loopback, link-local
  (metadata 169.254.169.254), the Azure wire server 168.63.129.16, the IETF and TEST-NETs, benchmarking, multicast,
  reserved and broadcast; IPv6 unspecified, loopback, link-local, unique-local, site-local, multicast, documentation and
  discard. IPv4-mapped IPv6 is judged as its IPv4; every other IPv4-carrying form (compat `::/96`, NAT64 `64:ff9b::/96`
  and `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`) is refused outright. Plus `FETCHER_BLOCKED_CIDRS` (the
  cluster's own ranges), in every form. Names are refused before DNS when they are single-label or end in `localhost`,
  `local`, `localdomain`, `internal`, `home.arpa`, `lan`, `svc` or `cluster.local`; numeric hosts in every legacy form
  (`2130706433`, `0x7f000001`, `017700000001`, `127.1`) are judged without DNS. A mixed answer (one public, one private
  address) is refused. Ports 80 and 443 only; http and https only; no credentials in URLs; at most 5 redirects.
- **Caps:** 10 MB per response (the proxy cuts plain-HTTP responses; for https the browser-side recorder stops the main
  document), 30 MB of bytes back to the browser per capture (every tunnel is then cut), 15 s wall time for the whole
  capture, robots.txt included.
- **Secrets out of reach:** the worker runs under the service's own uid. The service makes itself non-dumpable
  (`PR_SET_DUMPABLE 0`) once it holds the secret, so the worker can neither ptrace it nor read its `/proc/<pid>/mem`.
  The worker also covers the secret's directory and `/var/run/secrets/kubernetes.io` with an empty read-only tmpfs in
  its own mount namespace, where the host allows `mount(2)` (see Known limits). The dev manifest also mounts no
  service-account token at all.

## Self-test

At start, before the API listens, the service runs the worker in a fresh namespace (`run_selftest`), which:
1. covers the hidden paths and reports each as `hidden`, `absent` or `failed: <errno>`;
2. reads `/proc/net/dev` inside the namespace: it must list only `lo`;
3. connects directly to 10.0.0.1:80, 169.254.169.254:80, 172.16.0.1:443, 192.168.0.1:80, 100.64.0.1:80, 1.1.1.1:443,
   8.8.8.8:53, [2606:4700:4700::1111]:443, and to a listener the service opens on the pod's own address outside the
   namespace (a private address that really answers): every connect must fail, and the listener must see no connection;
4. sends `CONNECT 10.0.0.1:443` through the bridge: the proxy must refuse it;
5. starts Chromium through the bridge and runs a page-script `fetch("http://10.0.0.1/")`: it must fail;
6. lists the DNS resolvers in use (`"resolvers": ["1.1.1.1", "8.8.8.8"]`); a resolver that fails the address rules
   fails the self-test (and `FETCHER_RESOLVERS` with one already stops the start).

The result is logged as one JSON line (`selftest {...}`); if it did not pass, the service exits with status 3 and never
serves. `/healthz` returns it. To run it alone:

```
python -m claim_fetcher --selftest-only            # prints the JSON, exit 0 if it passed
python -m claim_fetcher --capture https://example.com/ --out /tmp/x   # one capture, manifest printed, files written
python -m claim_fetcher --capture https://bsky.app/profile/bsky.app/post/3n2opitxdyc2j --post --handle bsky.app --out /tmp/p
```

## Tests

```
python3 -m venv .venv
.venv/bin/pip install -r requirements-fetcher.txt pytest
.venv/bin/python -m playwright install chromium
.venv/bin/python -m pytest -q tests_fetcher                    # everything
.venv/bin/python -m pytest -q tests_fetcher -m "not integration"   # no namespace or browser needed
```

The integration tests (marker `integration`) run the real namespace, bridge, proxy and browser, and skip with the
reason when `unshare` cannot make a user + network namespace, Chromium is missing, or (for the example.com test) the
machine is offline. The fixture site is given a public address by a fake resolver, and the proxy's outbound connector
carries that pinned address to a local test server: that is the one seam; everything from the page to the last hop is
real. The isolation tests start a server on this machine's own private address and prove that page script (fetch, img,
iframe, WebRTC) cannot reach it, nor 127.0.0.1, localhost, [::1], the metadata address, `kubernetes.default.svc` or
the cluster DNS names.

## Configuration (env)

| variable | default | |
|---|---|---|
| `FETCHER_SECRET_FILE` | (required) | file holding the shared secret |
| `FETCHER_BLOCKED_CIDRS` | empty | the cluster's CIDRs, comma or space separated; unparsable (the placeholder) stops the start |
| `FETCHER_PORT`, `FETCHER_HOST` | 8090, 0.0.0.0 | the API |
| `FETCHER_RESOLVERS` | `1.1.1.1,8.8.8.8` | public DNS resolvers (IP addresses, comma or space separated); one that is not public or lies in `FETCHER_BLOCKED_CIDRS` stops the start |
| `FETCHER_CONNECT_TIMEOUT_S` | 5 | per vetted address; no SYN-ACK on every one of the main document's is `timeout` |
| `FETCHER_TIMEOUT_S` | 15 | wall time per capture |
| `FETCHER_MAX_RESPONSE_BYTES` | 10485760 | per response |
| `FETCHER_SETTLE_MS` | 5000 | wait after load for scripts, within the wall time |
| `FETCHER_POST_TIMEOUT_S` | 15 | `capture: post`: wall time of the platform requests, beside the page's own |
| `FETCHER_MAX_CONCURRENT` | 2 | captures at once |
| `FETCHER_ROBOTS_UNAVAILABLE` | allow | `deny` refuses a capture when robots.txt cannot be read |
| `FETCHER_HIDE_PATHS` | | extra directories to cover in the worker, colon separated |
| `FETCHER_REQUIRE_HIDDEN` | off | `1`: a path that cannot be covered fails the self-test |
| `FETCHER_WORK_DIR` | system tmp | per-capture private directories |
| `FETCHER_USER_AGENT` | derived | override the user agent |
| `FETCHER_VIDEO_TIMEOUT_S` | 240 | `capture: video`: wall time of the whole video capture (the witness's client waits this + 30 s) |
| `FETCHER_VIDEO_MAX_BYTES` | 209715200 | `capture: video`: the proxy's byte budget (200 MB) and yt-dlp's `--max-filesize` |
| `FETCHER_VIDEO_MAX_DURATION_S` | 900 | `capture: video`: refused before download when the extractor knows it, else cut |
| `FETCHER_VIDEO_FRAME_INTERVAL_S` | 10 | `capture: video`: one frame every N s, 1 to 30 (else the service refuses to start) |
| `FETCHER_YTDLP_BIN`, `FETCHER_FFMPEG_BIN`, `FETCHER_FFPROBE_BIN`, `FETCHER_WHISPER_BIN` | `yt-dlp`, `ffmpeg`, `ffprobe`, `whisper-cli` | the binaries (the image sets absolute paths) |
| `FETCHER_WHISPER_MODEL` | `/opt/whisper-models/ggml-small-q5_1.bin` | the ggml model; its sha256 is in every video manifest |
| `FETCHER_WHISPER_THREADS` | 4 | whisper-cli `-t` |
| `FETCHER_IMAGE_DIGEST` | unset | the image digest the deployment is configured with (not measured), `sha256:<64 lowercase hex>`, copied into every manifest as `fetcher.image`; set by `tools/rollout_claim.py --deployment claim-fetcher` from the same pinned reference as the image; any other set value stops the start; unset: no `image` key |

## Deploying (dev)

`k8s/fetcher-dev.yaml`: Deployment `claim-fetcher` and Service `claim-fetcher` (port 80 to 8090) in `witness-dev`. The
orchestrator fills `IMAGE_PLACEHOLDER` and `CLUSTER_CIDRS_PLACEHOLDER` and creates the Secret `claim-fetcher-secret`
(key `secret`). No capability is added (`drop: ALL`, no privilege escalation, read-only root, non-root uid 10001). The
user namespace works unprivileged because **the default seccomp in these pods is Unconfined** (measured by the
orchestrator on witness-dev, 24 Nov 2026); the manifest therefore sets no `seccompProfile`. `RuntimeDefault` would
refuse `unshare(CLONE_NEWUSER)`, and the self-test would then keep the pod from serving, which is the intended
failure.

`FETCHER_RESOLVERS` is set to `1.1.1.1,8.8.8.8` in the manifest: the pod needs outbound UDP and TCP port 53 to those
addresses. The pod's own `/etc/resolv.conf` (the cluster DNS service) is never used for capture targets.

Roll out a new image with the rollout tool, not `kubectl set image`:
`python3 tools/rollout_claim.py --context CTX --namespace NS --deployment claim-fetcher IMAGE@sha256:<hex>` makes one
strategic-merge patch that sets the `fetcher` container's image and its `FETCHER_IMAGE_DIGEST` from the same pinned
reference, so `fetcher.image` in every manifest names the image the tool rolled out (an unpinned reference is refused;
a rollout that skips the tool leaves the old digest, see above).
`--dry-run` prints the patch and the command and runs nothing; `--server-dry-run` has the API server check it.

## Builder decisions

1. **Error codes to HTTP:** `scheme`, `port`, `bad-request` 400; `blocked`, `robots-disallowed` 403; `timeout` 408;
   `too-large` 413; `unreachable` 422; `busy` 503; `unauthorized` 401. Too many redirects is `blocked` with
   "too-many-redirects" in the detail.
2. **The answer is a tar** (`application/x-tar`, PAX, mtime 0), `manifest.json` first. Simpler to stream and verify
   than multipart.
3. **robots.txt unavailable** (5xx, network failure, refusal) means the capture goes ahead and the manifest says
   `unavailable`; 4xx (including 401 and 403) means `allowed`, per RFC 9309 2.3.1.3. A one-off fetch of a user-named URL
   is not crawling; `FETCHER_ROBOTS_UNAVAILABLE=deny` makes it a refusal. robots.txt is read through the same proxy,
   outside the namespace, by the service (it needs no browser).
4. **resolved_ips** are the vetted addresses of the final host, in resolver order; the proxy dials the first that
   accepts.
5. **tls** comes from the browser (DevTools `securityDetails.protocol`, written `TLS1.3`, and `Network.getCertificate`,
   whose first entry is the leaf DER): the proxy only tunnels https and never sees inside it. `null` over http.
6. **response.body** is read at the DevTools Fetch Response stage for main-frame documents (exact bytes, any charset);
   `Network.getResponseBody` is the fallback.
7. **Byte caps:** 10 MB per response as SPEC §8 says; a 30 MB per-capture budget on top, so a page cannot pull an
   unbounded number of 10 MB subresources inside 15 s. Subresource bodies over 10 MB are archived without a body.
8. **Hidden-path covering** is best effort by default and a gate only with `FETCHER_REQUIRE_HIDDEN=1`: the
   containerd AppArmor profile, which pods run under by default, refuses `mount(2)` (measured on the build host:
   EACCES). The self-test always records the result, and `readable` (mounted, yet contents visible) always fails it.
9. **`--propagation unchanged`** for the mount namespace: `private` needs a remount the build host refused ("cannot
   change root filesystem propagation: Permission denied"). Mounts copied into a namespace owned by a less privileged
   user namespace become slaves, so nothing propagates out either way.
10. **User agent:** a desktop Chrome string with the browser's real version, then
    `OneDroidWitness/1.0 (+https://onedroid.ai/witness)`; robots.txt is read with the token alone. Matching robots
    groups use the token `OneDroidWitness`.
11. **Viewport** range 320-3840 x 240-4320; default 1280x900. Screenshots are full page at the viewport width, cut at
    16384 px high.
12. **Settle time:** after `load`, up to 5 s more for scripts, always inside the 15 s wall time.
13. **Extra manifest fields** beyond the brief: `fetcher.user_agent`, `fetcher.isolation`, and `media_type` per file
    (`response.body` takes the main response's MIME type).
14. **Single-label and internal names** are refused by name before DNS (defence in depth; their addresses would be
    refused anyway).

Decisions for the four acceptance defects of 24 Nov 2026 (D1-D4; tests `tests_fetcher/test_acceptance_fixes.py`):

15. **A small stdlib DNS client, not dnspython** (D1): `claim_fetcher/dnsclient.py`, about 200 lines, so no new
    dependency enters the image and every byte on the wire is in this repo. It sends one question per query (RD set,
    no EDNS), a random 16-bit ID from `secrets`, over a connected UDP socket (only the resolver's own datagrams are
    read; the kernel picks a random source port), checks the reply's ID, QR, opcode and question, and retries over TCP
    when the reply is truncated (TC) or when UDP has no reply within 1 s (or a socket error): the same resolver is
    asked over TCP, and that resolver object (one capture) then asks over TCP only, so the 1 s is paid once per capture
    (4 Dec 2026: a dev node dropped UDP/53 to 1.1.1.1, 8.8.8.8, 9.9.9.9 and 208.67.222.222 while TCP answered, and
    every capture there was `host-not-found`). A UDP reply that does not check out is not trusted and does not switch.
    It asks A, then AAAA, of the first resolver; no answer over either transport, SERVFAIL or a malformed reply moves
    to the next resolver; 1 s per UDP try, 2 s per TCP try, 4 s per name (inside the proxy's 5 s resolve limit). So
    when the first resolver drops both UDP and TCP it uses 1 s + 2 s, and the second gets only the 1 s left, over TCP
    only (before the fallback it was 2 s + 2 s). A reply still truncated over TCP is not used: the next resolver is asked.
    NXDOMAIN is final (no second opinion). If A answers but AAAA fails on every resolver, the A addresses are used.
    Addresses are returned A first: the pod has no IPv6 egress to fall back from.
16. **Only the CNAME chain counts** (D1): addresses whose owner name is not on the chain from the asked name are ignored,
    so a stray record in an answer cannot add an address.
17. **`addr.resolve` (getaddrinfo) is kept but unused** (D1): its existing unit test stays as it was; nothing on the
    capture path calls it (`vet_host`, the proxy and the capture all take a `PublicResolver`, and `vet_host` without a
    resolver falls back to the default public resolvers). Two tests replace `socket.getaddrinfo` with a spy that answers
    nothing and assert it is never called during a capture (one with the real namespace and Chromium).
18. **Resolvers are checked twice** (D1): `Settings.from_env` refuses a resolver that is not public or lies in
    `FETCHER_BLOCKED_CIDRS` (the service exits 2 before the self-test), and `PublicResolver` refuses one at construction
    (the self-test fails with the reason if a hand-made `Settings` slips one through).
19. **The partial manifest** (D2, D4) has exactly the brief's fields plus `robots_txt {url, status, sha256}` (null when
    robots.txt could not be read). The success manifest is unchanged (no `robots_txt`), so the witness's existing reader
    is not affected. `resolved_ips` there are the vetted addresses of every host on the chain so far, where the success
    manifest gives the final host's only.
20. **The redirect hops come from the browser** (D2): the worker now returns the main document's recorded hops with
    every failure, not only with success. Chromium reports a redirect (`requestWillBeSent` with `redirectResponse`)
    before it asks the proxy for the next hop, so a hop the proxy refuses leaves the hop before it on record. A worker
    killed at the wall time returns nothing: its partial manifest then has no hops.
21. **A dropped connection is `timeout`** (D3) when the proxy's last attempt at the main document's current hop (the
    last URL of its chain) timed out on every vetted address; one refused address in the mix keeps it `unreachable`.
    The proxy answers such a CONNECT with 504 and `X-Fetcher-Refused: timeout` (a plain-HTTP request is still closed
    without a byte). The 5 s connect limit and the 15 s wall time are unchanged: for `http://8.8.4.4/` robots.txt and
    the page each wait 5 s, so the answer is a 408 after about 11 s. A robots.txt connect timeout alone is still
    `unavailable` (decision 3).

Decisions for `capture: post` (slice B5a; tests `tests_fetcher/test_post.py`, fixtures `tests_fetcher/fixtures/bsky/`):

22. **The proof code is ours, standard library only** (`claim_fetcher/atproto.py`, about 500 lines): DAG-CBOR (the strict
    subset, encoder and decoder), CIDv1/sha2-256, CAR v1, the MST walk, Multikey, and ECDSA verify for secp256k1 and
    P-256 in plain affine arithmetic. No crypto package enters the image (the fetcher venv has none). It verifies
    public data only, so timing does not matter. It is checked against a real post (the recorded getRecord CAR of
    at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3n2opitxdyc2j verifies) and against synthetic repositories
    signed by the tests' own signer on both curves.
23. **The claimed handle travels in the request** (`handle`): the fetcher resolves it both ways, so the witness needs no
    network of its own. The §2.3 `handle` and `handle_resolution` are about that handle; with no `handle`, the URL's
    handle (or the document's first) is the one checked.
24. **`bidirectional`** means: handle -> DID (one `did=` TXT record, or the well-known answer) and that DID's document
    lists `at://<handle>`. When the handle resolves to another DID than the post's author, that DID's document is read
    too (`handle-did-document.json`), so the witness can tell `author-differs` (a verified other account) from
    `handle-unresolved`. DNS is tried first; HTTPS well-known only when DNS has no `did=` record. Two `did=` records
    resolve to nothing. `method` is the last method tried (`well-known` when neither gave a DID).
25. **Network failures on the DID document or the PDS are capture errors; refusals by the PDS are not.** A timeout or a
    refused address is the fetcher's code (as for a page); a 4xx/5xx from the PDS, a document without a key or PDS, or
    an unresolvable URL handle is `signature: "not-available"`; a proof that does not check is `failed`. Handle
    resolution never fails a capture.
26. **The page and the platform part run in parallel**, each with its own egress proxy and wall time (15 s each), so a
    post capture takes at most about 15 s plus the slower of the two; the witness's client timeout (45 s) covers it.
    The page's error wins when both fail.
27. **`created_at_claimed`** is the record's `createdAt` only when it looks like an RFC 3339 time; otherwise null. It is
    the author's own value; the witness's time is `fetched_at`.
28. **Only `https://bsky.app/profile/…/post/…`** (no `www.`, no query or fragment): the one URL form the brief names,
    checked before anything runs. The PDS endpoint must be an https DNS name with no port or path (the real ones are
    `https://<name>.host.bsky.network`).
29. **Fixtures** were fetched once on 24 Nov 2026 with read-only GETs of public endpoints (plc.directory, the PDS's
    getRecord, `dig TXT @1.1.1.1`); `fixtures/bsky/dns-txt.json` says which.

Decisions for `capture: video` (brief witness-render-video-2026-12-04 part 4; tests `tests_fetcher/test_video.py`):

30. **The same binaries and flags as social-transcribe, run here** rather than calling it: it writes to Engram with the
    caller's token and takes no frames, so its output could not be the witness's own signed capture. yt-dlp 2026.10.26
    (hash-pinned, `requirements-video.txt`), whisper.cpp v1.9.4 (tag and commit), ggml `small-q5_1` (revision and sha256),
    Debian ffmpeg, as `docker/Dockerfile.transcribe` at 746e02d; the image build ends with a real transcription.
31. **yt-dlp runs inside the namespace**, so the loopback bridge is its only way out (the page's isolation, not a second
    proxy design); ffprobe, ffmpeg and whisper-cli run there too, on local files only (`-protocol_whitelist file`).
32. **Two yt-dlp calls**: metadata first (duration, playlist, live checked before a media byte), then the download from
    `--load-info-json` of that same item, so what was checked is what is fetched.
33. **The format is the lowest with audio and video at <= 480p** (the brief), falling back to the lowest with both, then
    audio only (no frames). Frames are scaled to at most 480 rows.
34. **Codes stay the page's** so the witness maps them unchanged: a duration or byte cap is `too-large`, an extractor
    failure, playlist, live stream or non-media file `unreachable`, a refused address `blocked`, a missing model or a
    failing ffmpeg/whisper `internal`.
35. **`status` 200, `tls` null, `redirects` []**: yt-dlp's HTTP status, TLS and redirect hops happen inside the tunnel and
    are not observed; the proxy log (hosts, vetted addresses) is what the fetcher saw. `final_url` is the requested URL.
36. **robots.txt** is read for the URL's host only, as for a page (the media CDN is like a page's subresource).
37. **A video capture takes one of the `FETCHER_MAX_CONCURRENT` slots** for up to `FETCHER_VIDEO_TIMEOUT_S`.

Decisions for the addresses a page moves to (31 Dec 2026; tests `tests_fetcher/test_robots_each_address.py` and
`tests_fetcher/test_page_moves_on.py`). They hold from fetcher 1.2.0 on: a signed observation names the fetcher's version, so
it says which rules it was made under.

38. **robots.txt decides for every address the main frame moves to**, before it is asked for: each redirect of the requested
    address, and each address a script or a meta refresh leads to. Each site's file is read once per capture, through the same
    proxy, with the token alone. A closed redirect target ends the capture (`robots-disallowed`, its path as the detail). A page
    that is open itself but tries to move to a closed address stays where it is and is captured. `robots` in the manifest is
    `unavailable` as soon as one site's file could not be read. Frames, images and scripts are what a page loads, not where it
    moves to: they are not checked. A second window is not opened at all (`--block-new-web-contents`): it would never be captured. A video capture still reads only the file of the URL's host (decision 36): yt-dlp's own
    redirects happen inside the tunnel.
39. **The manifest names the page that is shown.** When a page moves on by itself, `final_url`, `status`, `tls` and
    `response.body` are those of the page that is open at the end, and `redirects` lists the way there. More than 5 hops in
    all is `blocked` (too-many-redirects); a page that loads itself again and again is named once and counts once. A page the
    open page built itself (`blob:`) has no address anybody else can open: the served page's address, status and body stay, and
    the text is what the page made of itself. A move to an address that does not answer is `unreachable`: a browser's error page is
    never captured. Once the page is still and is being read, it may not move any more.

## Known limits

- **Chromium's own sandbox is off** (`--no-sandbox`, Playwright's default): inside the worker's user namespace,
  Chromium's namespace sandbox fails to start on the build host ("Chromium sandboxing failed!"). A renderer exploit
  therefore runs as the worker: it still has no network but the proxy, but it can read what the uid can read where
  mount covering is refused. The secret only lets a caller ask for captures. Revisit with a seccomp-only Chromium
  sandbox or a host that allows it.
- On https, the 10 MB per-response cap for subresources is enforced in the browser recorder, not at the proxy (it sees
  only the tunnel); the 30 MB per-capture budget is enforced at the proxy.
- `text.canonical.txt` (SPEC §2.3) is not produced here: the witness computes it with canon/1.
- `capture: video` does not reach YouTube itself (the witness hands it the Apify copy, README_CLAIM decision 266), keeps no media file (only its sha256), and its
  transcript is whisper's reading: a model can mishear a word. The time to transcribe grows with the video's length and
  the CPU, so the length cap is set per deployment (below).

## Video length cap

A video capture must finish inside `FETCHER_VIDEO_TIMEOUT_S`, and its time grows with the video's length. So every
deployment sets `FETCHER_VIDEO_MAX_DURATION_S` from its own measured rate. The code default (900) is not safe on its own:

    FETCHER_VIDEO_MAX_DURATION_S = floor(0.8 x FETCHER_VIDEO_TIMEOUT_S / rate)

`rate` = the capture's wall time / the video's seconds, measured on the CPU the scheduler **guarantees** (cpu request =
limit) with `FETCHER_WHISPER_THREADS` = the CPU limit, never more, and **in the worst case `FETCHER_MAX_CONCURRENT`
allows**: with 2 slots a video can share the CPU with another capture for its whole length, so the rate is the slowest of
a video alone, a video beside page captures and two videos together. The 0.8 leaves 20% for a slower download or a busier
node. A video whose length the extractor knows is then refused before download (`too-large`), instead of being cut at the
timeout after the pod has spent its time on it. Measure with `tools/` style in-pod runs (the timeout raised for that one
run) on a known clip.

Measured 4 Dec 2026 on dev (AKS user nodes, 4 cores, allocatable 3.86; `small-q5_1`), all on
`https://commons.wikimedia.org/wiki/File:Could_You_Have_Prediabetes.webm` (150 s, media sha256 `5b180a4b…`):

| CPU | threads | wall time | rate |
|---|---|---|---|
| limit 2, request 250m (burst, not guaranteed) | 4 | 180 s | 1.20 |
| limit 4, request 250m (burst, not guaranteed) | 4 | 108 s | 0.72 |
| request = limit = 1 (guaranteed), the video alone | 1 | 266 s | 1.773 |
| request = limit = 1 (guaranteed), beside bsky.app page captures looped for the whole video | 1 | 415 s | 2.768 |
| request = limit = 1 (guaranteed), two videos of the clip started together | 1 | 389 s and 391 s | 2.592, 2.607 |

Dev runs the guaranteed 1 core with `FETCHER_MAX_CONCURRENT` 2. The worst rate is a video beside page captures (2.768),
so the cap is floor(0.8 x 240 / 2.768) = **69 s** (`k8s/fetcher-dev.yaml`; it was 108 from the video-alone rate). The page
side of the same run: bsky.app alone took 8.35 s (`fetch_ms` 8350, settled by network idle at 3156 ms); beside the video,
31 of 31 captures succeeded at 13.1 to 14.3 s, which kept only about 0.7 s of the default 15 s `FETCHER_TIMEOUT_S` while a
video runs. By the same 0.8 rule the page wall time must be at least 14.3 / 0.8 = 17.9 s, so dev sets `FETCHER_TIMEOUT_S`
20 (`k8s/fetcher-dev.yaml`); the witness's client waits 45 s (`FETCHER_CLIENT_TIMEOUT_S`), which still covers a post
capture's page and platform parts run in parallel. A first run of this measurement was discarded: the pod's node dropped UDP DNS to the public resolvers at the
time, and its page timeouts were DNS, not CPU (the resolver's TCP fallback came after). 4 guaranteed cores
would give about floor(0.8 x 240 / 0.72) = 266, i.e. 260 (a video-alone rate; the shared-CPU rate there is not measured), but neither 4 nor 2 guaranteed cores schedule there: each
user node has allocatable 3.86 CPU, the most free requestable CPU on any untainted node was 1.05 (allocatable minus pod
requests, 4 Dec 2026), and the pools were at their maximum size. A pod with request = limit = 4 stayed Pending: "0/22
nodes are available: 11 Insufficient cpu, 11 node(s) had untolerated taint(s)", "max node group size reached". A longer video
needs either more guaranteed CPU or a longer `FETCHER_VIDEO_TIMEOUT_S` (which holds one of the `FETCHER_MAX_CONCURRENT`
slots that long). Prod values are set from prod's own measurement.
- `capture: post` covers Bluesky only. A post whose author rotated keys after the latest commit can show `failed`
  until the PDS writes a new commit; a deleted post is `not-available` (getRecord no longer has it).
- The platform part trusts plc.directory's answer for did:plc (it does not replay the PLC operation log).
- bsky.app is a heavy script-rendered page (about 8 MB archived): its page capture took 9 to 14 s on the build host when
  idle, and hit the 15 s page wall time twice while the host ran a full test suite (then the post capture is `timeout`).
  Dev raises `FETCHER_TIMEOUT_S` to 20 for this and for pages captured beside a video (the witness's client waits 45 s).
