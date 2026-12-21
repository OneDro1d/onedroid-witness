# A private Evidence instance

A private instance is your own witness, in your own Kubernetes namespace: it checks claims, signs records with **its own
key**, and keeps them in **its own database**. Nothing leaves the namespace except the fetcher's outbound GETs to the
pages a claim cites, and (only if you add one) calls to a judge model provider.

What you get, and what you do not:

| | Private instance | onedroid.ai Evidence |
|---|---|---|
| Records signed by | your instance's key (`witness:<namespace>:1`) | OneDroid's witness key |
| Anchored on a public chain | no (`WITNESS_SEALER=0`: records are signed, not anchored) | yes |
| Who can call it | whoever holds a key from your keys file | OneDroid accounts |
| Credits, billing, sign-in | none | yes |
| Listed in the public catalogue | no | yes |

A record from a private instance proves "this instance's key signed this". It does not carry OneDroid's name or key, and
a reader verifies it against **your** instance's key list, not OneDroid's.

## What runs

`tools/private_render.py` prints every object as one kubectl JSON List. Everything is namespaced: no Namespace object, no
CRD, no ClusterRole, **no Ingress**. You reach the instance by `kubectl port-forward` until you decide to expose it.

| Object | What it is | Requests / limits |
|---|---|---|
| StatefulSet + Service `claim-pg` | Postgres 16 with pgvector, PVC 10Gi | 100m / 1 CPU, 256Mi / 1Gi |
| CronJob `pg-backup` + PVC `pg-backups` | `pg_dumpall \| gzip` at 02:40 UTC daily, keeps 14 days | 50m / 500m, 64Mi / 512Mi |
| Deployment + Service `claim-witness` | `api` (port 8080, Service port 80) and `signer` (holds the signing key, talks over a socket) | api 100m / 1, 128Mi / 512Mi; signer 50m / 500m, 64Mi / 256Mi |
| Deployment + Service `claim-fetcher` | fetches the pages a claim cites; refuses your cluster's own addresses | 250m / 2, 512Mi / 2Gi |
| Deployment + Service `claims-mcp` | the MCP endpoint Indie and agents call (direct mode: straight to the witness, no BFF) | 50m / 1, 128Mi / 512Mi |

Every container, Postgres included, runs non-root with a read-only root filesystem, no privilege escalation and all
capabilities dropped (Postgres as the image's own `postgres` user, uid 999, writing only its volume, `/var/run/postgresql`
and `/tmp`). Every pod but the fetcher has the `RuntimeDefault` seccomp profile; the fetcher has none on purpose, because
the browser it runs isolates itself with `unshare`, which that profile refuses. The long-running pods request 0.55 CPU and
1.1Gi in total, with limits of 5.5 CPU and 4.25Gi; the backup job adds 50m / 0.5 CPU and 64Mi / 512Mi while it runs. Disk:
the 10Gi database volume plus the backup volume.

Required: the three images (pinned by digest), the Secrets from `tools/private_keys.py`, and your cluster's pod, service and
node CIDRs. Optional: a judge (Secret `claim-witness-openrouter` key `key`, ConfigMap `claim-witness-judge-models` key
`models.json`); without one, checks that need a model answer say so and mechanical checks still run. The render sets
`WITNESS_JUDGE_CHECK_MODEL` in the claim-witness container's env for you: `--judge-check-model ID` (a plain OpenRouter
model id, checked by the same rule the witness starts with; default: the model the hosted witness uses, read from
`k8s/claim-dev.yaml`). The check model reads exceptions to a supported claim. (judge.supports 1.15.0 and 1.16.0 also sent
every contradiction no model quoted to this model, and withheld it without one; from 1.17.0 that contradicted check is off
unless `WITNESS_JUDGE_CONTRADICTED_CHECK=on` is set, which the render does not do.) Set with no judge
mounted, it changes nothing: judge.supports still answers 503 judge-not-configured. The render also sets
`WITNESS_JUDGE_AGREE_MODEL`: `--judge-agree-model ID` (a plain OpenRouter model id other than the check model's, checked by
the same rule; default: the model the hosted witness uses, read from `k8s/claim-dev.yaml`, `openai/gpt-5.6-terra`). From
judge.supports 1.16.0 an exception passage the check model keeps narrows a claim (`judged-partly-supported`) only when this
agree model keeps it too. **Without an agree model, exceptions never narrow**: the judge's finding stands (fail open), the
record's `judgment.exception_check.agreement` says `{"state": "agree-not-configured"}`, and the witness logs at start-up
`claim-witness: judge.supports: WARNING: WITNESS_JUDGE_CHECK_MODEL is set (...) but WITNESS_JUDGE_AGREE_MODEL is not: ...`.
No embedder by default, so catalogue search is keyword only.

## Before you start

- `kubectl` with a context on the cluster, rights to create namespaced objects in one namespace, and a default
  StorageClass.
- `python3` (3.10+, standard library only) and a clone of this repo.
- The three images in a registry the cluster can pull from, **each pinned by `@sha256:`** (the render refuses a tag
  alone):
  - `claim-witness`, built from this repo's `Dockerfile.claim`.
  - `claim-fetcher`, built from this repo's `Dockerfile.fetcher` (the fetcher's code is `claim_fetcher/`; README_FETCHER.md
    describes it).
  - `onedroid-claims-mcp`, built from the claims MCP repo's `Dockerfile` (main, which has direct mode). That repo is
    private: OneDroid gives each team read access on request, and publishes no built image, so you build it yourself.
    Its own `docs/PRIVATE_INSTANCE.md` says how (build, digest, settings, the check after install).
  - Postgres: `pgvector/pgvector:pg16`, pinned by default to the digest in `tools/private_render.py` (`PG_IMAGE`). Pass
    `--pg-image REGISTRY/NAME:TAG@sha256:...` to use your own mirror; a tag alone is refused here too. The restore pod
    (`deploy/private/pg-restore-pod.json`) names the same digest.
- Your cluster's CIDRs, all three: pods, services and nodes.
  - Pods: look at a pod's address, `kubectl get pods -A -o wide`. With an overlay network (Azure CNI Overlay, most kubenet and
    Calico setups) pods live in their own range that `kubectl get nodes -o wide` does not show, e.g. `10.244.0.0/16`.
  - Nodes: `kubectl get nodes -o wide`. Services: the `kubernetes` Service's ClusterIP falls in that range
    (`kubectl get svc kubernetes -n default`). On AKS, `az aks show -g <rg> -n <cluster> --query networkProfile` lists them.
  - One wide range may cover several (on the proof cluster nodes and services are both in `10.4.0.0/16`), but the pod range
    is separate: that cluster needs `10.244.0.0/16,10.4.0.0/16`.
  - Why: the fetcher already refuses every private and reserved address by itself (`10.0.0.0/8`, `172.16.0.0/12`,
    `192.168.0.0/16`, `100.64.0.0/10`, link-local, loopback and others), so a cluster inside those ranges is refused either
    way. `--cluster-cidrs` matters when a cluster range is outside them; it is required so a cluster that uses public
    ranges is never left open.

## 1. Namespace and keys

```
kubectl --context <ctx> create namespace <ns>
python3 tools/private_keys.py --context <ctx> --namespace <ns> --keys-out ./<ns>-keys.json --accounts acct_team
```

`private_keys.py` makes, fresh: `claim-witness-signing-key` (Ed25519 seed), `claim-witness-attempt-key`,
`claim-witness-master-key`, `claim-witness-signer-wrap`, `claim-witness-dev-keys` (the API keys), `claim-pg-credentials`,
`claim-fetcher-secret`. It never prints a value. It uses `kubectl create`, never `apply`, so an existing Secret is never
replaced (a signing key is never rotated by accident): re-running it in a namespace that has them fails. `--dry-run` names
what it would make.

It writes the API keys **once** to `--keys-out` (mode 0600; it refuses a file that exists):
`{"namespace": "<ns>", "keys": [{"key": "...", "account": "acct_team"}]}`. Keep that file like a password.

⚠️ **The keys file is the whole of the access control.** A key has no expiry and no scopes: whoever holds it can make checks
and read every record on this instance. There is no sign-in and no per-user rights.

## 2. Render and apply

```
python3 tools/private_render.py --namespace <ns> \
  --witness-image <registry>/claim-witness:<tag>@sha256:<digest> \
  --fetcher-image <registry>/claim-fetcher:<tag>@sha256:<digest> \
  --mcp-image <registry>/onedroid-claims-mcp:<tag>@sha256:<digest> \
  --cluster-cidrs <pod-cidr>,<service-cidr>,<node-cidr> > <ns>.json
kubectl --context <ctx> -n <ns> create --dry-run=server -f <ns>.json
kubectl --context <ctx> -n <ns> create -f <ns>.json
kubectl --context <ctx> -n <ns> rollout status deploy/claim-witness deploy/claim-fetcher deploy/claims-mcp
```

Options: `--witness-id witness:<name>` (default `witness:<ns>`) names the instance inside every record; `--public-url`
(default `http://localhost:8081`, the port-forward below) is where records link to. Set it to your real URL if you expose
the MCP later; the render does not make an Ingress for you.

## 3. Reach it and check it works

```
kubectl --context <ctx> -n <ns> port-forward svc/claims-mcp 8081:80
kubectl --context <ctx> -n <ns> port-forward svc/claim-witness 8082:80
```

1. `curl -s http://localhost:8082/.well-known/witness.json` answers your `witness_id` and a `key_list` whose current key is
   `witness:<ns>:1`. This is what a reader verifies your records against.
2. Make one check: an MCP `tools/call` of `claim_check` on `http://localhost:8081/mcp` with `Authorization: Bearer <key from
   the keys file>`, e.g. method `page.live`, params `{"url": "https://example.com/"}`, evidence
   `[{"slot": "page", "kind": "url", "url": "https://example.com/"}]`, options `{"wait": 120}`. It answers `record_id`,
   `envelope` (signed by `witness:<ns>:1`), `seal`, `disclosure` and `price`. Nothing is billed here: there are no credits
   on a private instance. ⚠️ The `price` block still shows the public price list's figures (a `quote.in-source` shows
   1 credit; a `page.live` shows its fresh observations at the list's observation price, as onedroid.ai has no free
   allowance since decision 265), and the answer says `"anchoring": "public"` although nothing is anchored (issue #25).
3. Verify the record yourself, with no call to the instance: save the answer's `envelope`, `seal` and `disclosure` as JSON
   files, and the `key_list` field of step 1's `witness.json` as `keylist.json`:
   `curl -s http://localhost:8082/.well-known/witness.json | python3 -c 'import json,sys; json.dump(json.load(sys.stdin)["key_list"], sys.stdout)' > keylist.json`.
   Then

   ```
   python3 -I claim_witness/verify.py --envelope envelope.json --keys keylist.json --seal seal.json --disclosure disclosure.json
   ```

   It prints `PASS key-list`, `PASS signature`, `PASS record-id`, the commitments, `SKIP seal: pending` (this instance does
   not anchor) and `RESULT: PASS`. A record with one changed byte gives `FAIL signature`; the same record against another
   witness's key list gives `FAIL signature: key ... is not in the key list` and `FAIL key-list`. Do not use the witness's
   `record.valid` method for this: it answers "undecided, seal pending" for every record of an unanchored instance.

   To hand a record on as one proof file instead, keep it first: `POST http://localhost:8082/v1/records/<id>/keep` with
   `{"envelope": <the answer's envelope>, "disclosure": <its disclosure>}` and the same Bearer key (a record that is not
   kept answers 404 "no kept record with this id"). Then `GET /v1/records/<id>/bundle` is a tar of the envelope, the seal,
   the key list and the methods tarball; unpack it and run
   `python3 -I claim_witness/verify.py --bundle <dir> --disclosure disclosure.json` (a bundle never carries the disclosure).
4. Indie (0.6.3 or later) can send its turn-end claims here. Two details matter:
   - **The address names `/mcp`.** Indie posts to the address exactly as given: `http://localhost:8081/mcp`, not
     `http://localhost:8081`. `http://` is accepted for this machine only (the port-forward); anything else needs `https://`.
   - **Store the key, from a file.** `onedroid claims remote key` reads the key on standard input and stores it in Indie's
     store (mode 0600, never printed). From Indie 0.6.3 it accepts this instance's keys (not `odk_`), and never sends such
     a key to evidence.onedroid.ai: give the instance's address with `--url` before it is used. Older Indie refused these
     keys; with it, set `ONEDROID_WITNESS_KEY` in the environment Claude Code starts from instead (still honoured, never
     written to disk, `key: set (environment)`).

   ```
   onedroid claims remote key < <a file holding one key from the keys file>
   onedroid claims remote show --url http://localhost:8081/mcp --yes
   onedroid claims remote    # address: http://localhost:8081/mcp, key: set (file), consent: given ...
   onedroid egress           # names the claim witness at http://localhost:8081/mcp
   ```

   The claims ask (an agent asked for a claims block when a turn changed something) is off by default; turn it on for the
   project's store with `onedroid claims ask on`, or for one session with `onedroid claims ask on --session`.

   At the end of a turn with a claims block, Indie shows the instance's answer beside its own mark, e.g.
   `witness: SUPPORTED (quote-found, quote.in-source)`. What reaches this instance without a model:
   - a claim with a `quote` and a command it cites (checked as `quote.in-source`), and a test-run claim with a log
     `tests.pass` reads, get a signed answer;
   - any other claim is a judged check: with no judge configured (the default here) the answer is
     `not checked: claim witness refused (HTTP 503, judge-not-configured)` and nothing is signed. Add the judge (Secret
     `claim-witness-openrouter`, see "What runs") only if the evidence may go to an outside model provider.

   ⚠️ Indie's consent text and its turn-end line name credits and onedroid.ai's price list whatever the address
   ("Claim witness: 1 SUPPORTED; 1 credit"); a private instance bills nothing.
   ⚠️ On a machine where several people or sessions share one Claude Code configuration, do not run
   `onedroid init --claude` to try this: it rewrites the shared settings file's recording hooks for everyone. Use the
   hooks already installed and point one project at its own Indie store instead.

   Proven 3 Dec 2026 on prov-poland-aks in namespaces `evidence-raptor` and `evidence-chairside` (both deleted): Indie 0.6.2,
   one turn per instance, answer `SUPPORTED (quote-found, quote.in-source)`; a plain file-line claim got the 503 above.
   Again on 8 Dec 2026 in a fresh `evidence-raptor` (deleted): witness `claim-witness:dev-35cde31`, fetcher
   `claim-fetcher:dev-61e29d7`, claims MCP `onedroid-claims-mcp:dev-5b932c5` (all pinned by digest), Indie 0.6.5 with the
   stored key (`key: set (file)`), the claims ask on with `onedroid claims ask on`: turn-end `witness: SUPPORTED
   (quote-found, quote.in-source)`; a kept `quote.in-source` record's bundle gave `RESULT: PASS`, and one changed byte
   `FAIL signature`.

## Operating it

**Add or revoke an API key.** Edit the `dev-keys.json` entry in Secret `claim-witness-dev-keys` (`{"<key>": "<account>"}`;
a key is 16+ characters, an account is 1-128 of letters, digits and `_ . : @ -`; never start a key with `odk_`), then
`kubectl -n <ns> rollout restart deploy/claim-witness`. Removing a key and restarting is the only revoke.

**Rotate the signing key.** Inside the `signer` container, put the new seed in a file (never on the command line) and run
`python3 -m claim_witness signer keylist rotate --outgoing-key-file /etc/claim-witness/signing/key --outgoing-key-id
witness:<ns>:1 --incoming-key-file <file> --incoming-key-id witness:<ns>:2 [--revoke "reason"]`. Then replace the
`claim-witness-signing-key` Secret with the new seed, set `WITNESS_KEY_ID` on the signer to the new id, and restart. Old
records stay valid under the key list (unless you revoked the old key). README_CLAIM.md "Rotating the key" has the details.
Do not rotate `claim-witness-master-key`: it would orphan the stored data keys.

**Backups.** `pg-backup` writes `/backups/claim-pg-<UTC time>.sql.gz` on PVC `pg-backups` daily and deletes files older than
14 days. Both PVCs live in the same cluster: copy a dump out (`kubectl cp` from a pod that mounts `pg-backups`) if you need a
copy that survives the cluster. Keep the signing key and the wrap key outside the cluster too (e.g. your key vault): a
restored database without its signing key cannot sign new records.

To take a backup now: `kubectl -n <ns> create job pg-backup-now --from=cronjob/pg-backup`.

**Restore** into a fresh database volume, never over a live database (`pg_dumpall` output recreates the role and the
database, and loads every table). `deploy/private/pg-restore-pod.json` loads the newest dump on `pg-backups`:

```
kubectl -n <ns> scale deploy/claim-witness deploy/claims-mcp --replicas=0
kubectl -n <ns> delete statefulset claim-pg
kubectl -n <ns> delete pvc pgdata-claim-pg-0
python3 tools/private_render.py <the same arguments as in step 2> --only StatefulSet > claim-pg.json
kubectl -n <ns> create -f claim-pg.json
kubectl -n <ns> rollout status statefulset/claim-pg
kubectl -n <ns> create -f deploy/private/pg-restore-pod.json
kubectl -n <ns> wait --for=jsonpath='{.status.phase}'=Succeeded pod/pg-restore --timeout=300s
kubectl -n <ns> logs pod/pg-restore
kubectl -n <ns> delete pod pg-restore
kubectl -n <ns> scale deploy/claim-witness deploy/claims-mcp --replicas=1
```

The log names the dump it loaded; "already exists" errors for the role and the database are expected (the fresh Postgres
made them). Scaling down replaced the pods, so restart both port-forwards from step 3 before you check. Afterwards `GET /v1/records/<id>/seal` answers for the records made before the backup, `/.well-known/witness.json`
is unchanged, and new checks sign with the same key. Records made after the backup are lost.

**Delete or keep.** To delete everything: `kubectl delete namespace <ns>` removes every object, both PVCs and the keys; the
records and the signing key are gone for good (a reader can still verify a record they kept, against a key list they kept).
Delete your keys file too. To keep it: leave the namespace; it costs the requests above and the two volumes.

## Limits today

- Unanchored: records are signed, not anchored on a chain. A OneDroid notary for private instances is not offered yet.
- One replica of each Deployment; the signer and the api share one pod.
- No public endpoint, TLS or sign-in comes with it. If you expose it, put it behind your own ingress with TLS, and remember
  the keys file is the only access control.
- Texts written for onedroid.ai still show here: a check's answer says `"anchoring": "public"` and its seal stays `pending`
  (nothing anchors), and `claim_methods` shows a credit price list (both tracked as witness issue #25). None of it is
  billed or sent anywhere. The claims MCP's tool descriptions are fixed from its main `fb591f3` on: on a private instance
  they name this instance's witness, never the BFF, and say it bills no credits. An MCP image built before that still
  shows the hosted texts.

## Proven on

3 Dec 2026, namespace `evidence-private-test` on a dev AKS cluster, following this guide: witness `claim-witness:dev-8b2013f`,
fetcher `claim-fetcher:dev-6bc4ac2`, claims MCP `onedroid-claims-mcp:dev-cb2f3f1` (all pinned by digest); `page.live`
checks SUPPORTED and signed by `witness:evidence-private-test:1`, 0 credits; the record passed `claim_witness/verify.py`
against the instance's key list and failed with one changed byte and against another witness's list; a backup, a restore
into a fresh volume, and a new check after it. Then followed again by someone who did not write it, in a second fresh
namespace (`evidence-private-trilix`, same images): every step gave the same results. Their four notes (the pod range, the
StatefulSet command for a restore, where the key list comes from, restarting the port-forwards) are folded in above.

Then, with Postgres hardened and pinned (their review), a third fresh namespace (`evidence-private-test2`): witness
`claim-witness:dev-6dfc9ec`, claims MCP `onedroid-claims-mcp:dev-fb591f3`, Postgres `pgvector/pgvector:pg16@sha256:484e8380...`.
Postgres started as uid 999 with a read-only root, all capabilities dropped and the `RuntimeDefault` seccomp profile, 0
restarts; a `page.live` check was SUPPORTED and kept; a backup and a restore with `pg-restore-pod.json` kept that record
(listed by `claim_records` afterwards) and the key list byte for byte, and a new check after it was SUPPORTED with the same key.
