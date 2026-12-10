#!/usr/bin/env python3
"""private_render.py: print a PRIVATE Evidence instance as ONE kubectl JSON List (docs/PRIVATE_INSTANCE.md).

    python3 tools/private_render.py --namespace NS --witness-image REG/claim-witness:TAG@sha256:... \\
        --fetcher-image REG/claim-fetcher:TAG@sha256:... --mcp-image REG/onedroid-claims-mcp:TAG@sha256:... \\
        --cluster-cidrs "POD_CIDR,SERVICE_CIDR,NODE_CIDR" [--witness-id witness:NAME] [--public-url URL] > instance.json
    kubectl --context CTX apply -f instance.json

What it makes, all in NS (no Namespace object, nothing cluster-scoped, no Ingress: reach it by port-forward or your own
ingress):
  claim-pg       StatefulSet + headless Service: Postgres 16 with pgvector, one replica, a 10 Gi volume
  pg-backup      CronJob, 02:40 UTC daily: pg_dumpall | gzip into the pg-backups volume (5 Gi), files older than 14 days removed
  claim-witness  Deployment + Service (port 80): the API container and the signer sidecar (the signing key is mounted into the
                 signer alone). Records are signed, not anchored on a chain (WITNESS_SEALER=0: no notary). Callers authenticate
                 with the keys in the Secret claim-witness-dev-keys and nothing else. judge.supports needs the optional Secret
                 claim-witness-openrouter (key `key`) and ConfigMap claim-witness-judge-models (key `models.json`); without
                 them it answers 503 judge-not-configured and every other method works. The API container also gets
                 WITNESS_JUDGE_CHECK_MODEL (--judge-check-model ID, a plain OpenRouter id checked by judge.py's own rule;
                 default: the model k8s/claim-dev.yaml names), the exception check's model. (judge.supports 1.15.0/1.16.0
                 also had it re-read every unquoted contradiction; from 1.17.0 that contradicted check is off unless
                 WITNESS_JUDGE_CONTRADICTED_CHECK=on, which this render does not set.)
                 And WITNESS_JUDGE_AGREE_MODEL (--judge-agree-model ID, checked by the same rule, another id than the
                 check model's; default: the model k8s/claim-dev.yaml names): from judge.supports 1.16.0 an exception the
                 check model keeps narrows a claim only when this model keeps it too. Without an agree model, exceptions
                 never narrow.
  claim-fetcher  Deployment + Service: the page fetcher; FETCHER_BLOCKED_CIDRS keeps captures off the cluster's own addresses
  claims-mcp     Deployment + Service (port 80): the claims MCP server in direct mode against this witness
Every image must be pinned by digest. The Secrets are made by tools/private_keys.py."""
import argparse
import ipaddress
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# the hosted witness's manifest: the one place the check and agree models' ids are written down
DEV_MANIFEST = ROOT / "k8s" / "claim-dev.yaml"
CHECK_MODEL_ENTRY = re.compile(r'^\s*-\s*\{name:\s*WITNESS_JUDGE_CHECK_MODEL,\s*value:\s*"([^"]+)"\}\s*$', re.M)
AGREE_MODEL_ENTRY = re.compile(r'^\s*-\s*\{name:\s*WITNESS_JUDGE_AGREE_MODEL,\s*value:\s*"([^"]+)"\}\s*$', re.M)
DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
PINNED = re.compile(r"^[^@\s]+@(sha256:[0-9a-f]{64})$")
WITNESS_ID = re.compile(r"^witness:[A-Za-z0-9._-]{1,100}$")
# the default --pg-image: pgvector/pgvector:pg16 as of 3 Dec 2026 (crane digest), pinned so a re-render never changes Postgres
PG_IMAGE = "pgvector/pgvector:pg16@sha256:484e838076e04939d27d3e176e91c86eea96236126023be8d3059761122e579f"
PART_OF = {"app.kubernetes.io/part-of": "evidence-private"}
LOCKED = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
NON_ROOT = {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001}
SECCOMP = {"seccompProfile": {"type": "RuntimeDefault"}}
# the image's postgres user (uid/gid 999): it owns PGDATA on the volume through fsGroup, so no step runs as root
PG_USER = {"runAsNonRoot": True, "runAsUser": 999, "runAsGroup": 999, "fsGroup": 999}


def _res(cpu_req, mem_req, cpu_lim, mem_lim):
    return {"requests": {"cpu": cpu_req, "memory": mem_req}, "limits": {"cpu": cpu_lim, "memory": mem_lim}}


def _e(name, value):
    return {"name": name, "value": value}


def _secret_env(name, secret, key):
    return {"name": name, "valueFrom": {"secretKeyRef": {"name": secret, "key": key}}}


def _secret_vol(name, secret, items=None, optional=False):
    s = {"secretName": secret, "defaultMode": 0o440}
    if items:
        s["items"] = [{"key": k, "path": k} for k in items]
    if optional:
        s["optional"] = True
    return {"name": name, "secret": s}


def _meta(name, ns, app=None):
    return {"name": name, "namespace": ns, "labels": dict(PART_OF, app=app or name)}


def _service(name, ns, port, target):
    return {"apiVersion": "v1", "kind": "Service", "metadata": _meta(name, ns),
            "spec": {"selector": {"app": name}, "ports": [{"name": "http" if name != "claim-pg" else "postgres", "port": port,
                                                            "targetPort": target}]}}


def _deployment(name, ns, pod):
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": _meta(name, ns),
            "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": dict(PART_OF, app=name)}, "spec": pod}}}


def postgres(ns, image=PG_IMAGE):
    # read-only root: Postgres writes only PGDATA (the volume), its socket and lock file (/var/run/postgresql) and /tmp
    pg = {"name": "postgres", "image": image, "ports": [{"containerPort": 5432, "name": "postgres"}],
          "env": [_secret_env("POSTGRES_USER", "claim-pg-credentials", "username"),
                  _secret_env("POSTGRES_PASSWORD", "claim-pg-credentials", "password"),
                  _secret_env("POSTGRES_DB", "claim-pg-credentials", "database"),
                  _e("PGDATA", "/var/lib/postgresql/data/pgdata")],
          "volumeMounts": [{"name": "pgdata", "mountPath": "/var/lib/postgresql/data"},
                           {"name": "run", "mountPath": "/var/run/postgresql"}, {"name": "tmp", "mountPath": "/tmp"}],
          "readinessProbe": {"exec": {"command": ["sh", "-c", 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"']},
                             "initialDelaySeconds": 5, "periodSeconds": 10},
          "securityContext": LOCKED, "resources": _res("100m", "256Mi", "1", "1Gi")}
    pod = {"automountServiceAccountToken": False, "securityContext": dict(PG_USER, **SECCOMP), "containers": [pg],
           "volumes": [{"name": "run", "emptyDir": {"sizeLimit": "16Mi"}}, {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}]}
    sts = {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": _meta("claim-pg", ns),
           "spec": {"serviceName": "claim-pg", "replicas": 1, "selector": {"matchLabels": {"app": "claim-pg"}},
                    "template": {"metadata": {"labels": dict(PART_OF, app="claim-pg")}, "spec": pod},
                    "volumeClaimTemplates": [{"metadata": {"name": "pgdata"},
                                              "spec": {"accessModes": ["ReadWriteOnce"],
                                                       "resources": {"requests": {"storage": "10Gi"}}}}]}}
    svc = _service("claim-pg", ns, 5432, 5432)
    svc["spec"]["clusterIP"] = "None"
    return [svc, sts]


BACKUP_SCRIPT = (
    'set -euo pipefail\n'
    'f="/backups/claim-pg-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"\n'
    'pg_dumpall -h claim-pg -U "$PGUSER" | gzip > "$f.part"\n'
    'mv "$f.part" "$f"\n'
    'find /backups -name "claim-pg-*.sql.gz" -mtime +14 -delete\n'
    'ls -l /backups\n')


def backup(ns, image=PG_IMAGE):
    pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": _meta("pg-backups", ns),
           "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "5Gi"}}}}
    c = {"name": "pg-dump", "image": image, "command": ["bash", "-c", BACKUP_SCRIPT],
         "env": [_secret_env("PGUSER", "claim-pg-credentials", "username"),
                 _secret_env("PGPASSWORD", "claim-pg-credentials", "password")],
         "volumeMounts": [{"name": "backups", "mountPath": "/backups"}, {"name": "tmp", "mountPath": "/tmp"}],
         "securityContext": LOCKED, "resources": _res("50m", "64Mi", "500m", "512Mi")}
    pod = {"restartPolicy": "OnFailure", "automountServiceAccountToken": False,
           "securityContext": dict(PG_USER, **SECCOMP),
           "containers": [c],
           "volumes": [{"name": "backups", "persistentVolumeClaim": {"claimName": "pg-backups"}},
                       {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]}
    cj = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": _meta("pg-backup", ns),
          "spec": {"schedule": "40 2 * * *", "concurrencyPolicy": "Forbid", "successfulJobsHistoryLimit": 3,
                   "failedJobsHistoryLimit": 3,
                   "jobTemplate": {"spec": {"backoffLimit": 2, "template": {"metadata": {"labels": dict(PART_OF, app="pg-backup")},
                                                                            "spec": pod}}}}}
    return [pvc, cj]


def witness(ns, image, digest, witness_id, link_base, check_model, agree_model):
    api_env = [
        _e("WITNESS_ID", witness_id),
        _e("WITNESS_SIGNER_SOCKET", "/run/claim-witness/signer.sock"),
        _secret_env("WITNESS_DATABASE_URL", "claim-pg-credentials", "url"),
        _e("WITNESS_ATTEMPT_KEY_FILE", "/etc/claim-witness/attempt/key"),
        _e("WITNESS_MASTER_KEY_FILE", "/etc/claim-witness/master/key"),
        _e("WITNESS_DEV_KEYS_FILE", "/etc/claim-witness/dev-keys/dev-keys.json"),
        _e("WITNESS_PORT", "8080"),
        _e("WITNESS_JUDGE_BASE_URL", "https://openrouter.ai/api/v1"),
        _e("WITNESS_JUDGE_API_KEY_FILE", "/etc/claim-witness/judge-key/key"),
        _e("WITNESS_JUDGE_MODELS_FILE", "/etc/claim-witness/judge-models/models.json"),
        _e("WITNESS_JUDGE_CHECK_MODEL", check_model),
        _e("WITNESS_JUDGE_AGREE_MODEL", agree_model),
        _e("WITNESS_JUDGE_DEADLINE_S", "120"),
        _e("FETCHER_URL", f"http://claim-fetcher.{ns}.svc.cluster.local"),
        _e("FETCHER_SECRET_FILE", "/etc/claim-witness/fetcher/secret"),
        _e("WITNESS_IMAGE_DIGEST", digest),
        _e("WITNESS_RESOLVERS", "1.1.1.1,8.8.8.8"),
        _e("WITNESS_CONFIRM_DELAY_S", "60"),
        _e("WITNESS_SEALER", "0"),
        _e("WITNESS_LINK_BASE", link_base),
    ]
    api = {"name": "api", "image": image, "args": ["api"], "ports": [{"containerPort": 8080, "name": "http"}], "env": api_env,
           "volumeMounts": [{"name": "socket", "mountPath": "/run/claim-witness"},
                            {"name": "attempt-key", "mountPath": "/etc/claim-witness/attempt", "readOnly": True},
                            {"name": "master-key", "mountPath": "/etc/claim-witness/master", "readOnly": True},
                            {"name": "dev-keys", "mountPath": "/etc/claim-witness/dev-keys", "readOnly": True},
                            {"name": "judge-key", "mountPath": "/etc/claim-witness/judge-key", "readOnly": True},
                            {"name": "judge-models", "mountPath": "/etc/claim-witness/judge-models", "readOnly": True},
                            {"name": "fetcher-secret", "mountPath": "/etc/claim-witness/fetcher", "readOnly": True}],
           "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "initialDelaySeconds": 3, "periodSeconds": 10},
           "livenessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 30},
           "securityContext": LOCKED, "resources": _res("100m", "128Mi", "1", "512Mi")}
    signer = {"name": "signer", "image": image, "args": ["signer", "serve"],
              "env": [_e("WITNESS_ID", witness_id), _e("WITNESS_KEY_ID", f"{witness_id}:1"),
                      _e("WITNESS_SIGNER_SOCKET", "/run/claim-witness/signer.sock"),
                      _e("WITNESS_SIGNING_KEY_FILE", "/etc/claim-witness/signing/key"),
                      _e("WITNESS_SIGNER_WRAP_KEY_FILE", "/etc/claim-witness/signer-wrap/key"),
                      _secret_env("WITNESS_DATABASE_URL", "claim-pg-credentials", "url"),
                      _e("WITNESS_SIGNER_BOOTSTRAP", "1")],
              "volumeMounts": [{"name": "socket", "mountPath": "/run/claim-witness"},
                               {"name": "signing-key", "mountPath": "/etc/claim-witness/signing", "readOnly": True},
                               {"name": "signer-wrap", "mountPath": "/etc/claim-witness/signer-wrap", "readOnly": True}],
              "securityContext": LOCKED, "resources": _res("50m", "64Mi", "500m", "256Mi")}
    pod = {"automountServiceAccountToken": False, "securityContext": dict(NON_ROOT, **SECCOMP), "containers": [api, signer],
           "volumes": [{"name": "socket", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                       _secret_vol("signing-key", "claim-witness-signing-key"),
                       _secret_vol("signer-wrap", "claim-witness-signer-wrap", ["key"], optional=True),
                       _secret_vol("attempt-key", "claim-witness-attempt-key"),
                       _secret_vol("master-key", "claim-witness-master-key"),
                       _secret_vol("dev-keys", "claim-witness-dev-keys"),
                       _secret_vol("judge-key", "claim-witness-openrouter", ["key"], optional=True),
                       {"name": "judge-models", "configMap": {"name": "claim-witness-judge-models", "optional": True,
                                                              "items": [{"key": "models.json", "path": "models.json"}]}},
                       _secret_vol("fetcher-secret", "claim-fetcher-secret", ["secret"])]}
    return [_deployment("claim-witness", ns, pod), _service("claim-witness", ns, 80, 8080)]


def fetcher(ns, image, cidrs):
    c = {"name": "fetcher", "image": image, "ports": [{"name": "api", "containerPort": 8090}],
         "env": [_e("FETCHER_PORT", "8090"), _e("FETCHER_SECRET_FILE", "/etc/claim-fetcher/secret/secret"),
                 _e("FETCHER_BLOCKED_CIDRS", cidrs), _e("FETCHER_RESOLVERS", "1.1.1.1,8.8.8.8"),
                 _e("FETCHER_MAX_CONCURRENT", "2"), _e("FETCHER_TIMEOUT_S", "15"),
                 _e("FETCHER_MAX_RESPONSE_BYTES", "10485760")],
         "securityContext": LOCKED,
         "volumeMounts": [{"name": "secret", "mountPath": "/etc/claim-fetcher/secret", "readOnly": True},
                          {"name": "tmp", "mountPath": "/tmp"}, {"name": "shm", "mountPath": "/dev/shm"}],
         "startupProbe": {"httpGet": {"path": "/healthz", "port": "api"}, "periodSeconds": 5, "failureThreshold": 24},
         "readinessProbe": {"httpGet": {"path": "/healthz", "port": "api"}, "periodSeconds": 10},
         "livenessProbe": {"httpGet": {"path": "/healthz", "port": "api"}, "periodSeconds": 30},
         "resources": _res("250m", "512Mi", "2", "2Gi")}
    # Chromium isolates itself in an unprivileged user + network namespace, which needs a seccomp profile that allows
    # unshare(CLONE_NEWUSER): seccompProfile is deliberately not set (README_FETCHER.md); a RuntimeDefault cluster refuses it
    pod = {"automountServiceAccountToken": False, "enableServiceLinks": False,
           "securityContext": NON_ROOT, "containers": [c],
           "volumes": [_secret_vol("secret", "claim-fetcher-secret", ["secret"]),
                       {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}},
                       {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}}]}
    return [_deployment("claim-fetcher", ns, pod), _service("claim-fetcher", ns, 80, "api")]


def mcp(ns, image, public_url):
    c = {"name": "mcp", "image": image, "ports": [{"containerPort": 8080, "name": "http"}],
         "env": [_e("CLAIMS_WITNESS_DIRECT_URL", f"http://claim-witness.{ns}.svc.cluster.local"),
                 _e("CLAIMS_PUBLIC_URL", public_url), _e("CLAIMS_SUBMIT_TOOLS", "on"), _e("TMPDIR", "/tmp")],
         "readinessProbe": {"httpGet": {"path": "/healthz", "port": "http"}, "periodSeconds": 10},
         "livenessProbe": {"httpGet": {"path": "/healthz", "port": "http"}, "initialDelaySeconds": 10, "periodSeconds": 30},
         "securityContext": LOCKED, "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
         "resources": _res("50m", "128Mi", "1", "512Mi")}
    pod = {"automountServiceAccountToken": False, "securityContext": dict(NON_ROOT, seccompProfile={"type": "RuntimeDefault"}),
           "containers": [c], "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}]}
    return [_deployment("claims-mcp", ns, pod), _service("claims-mcp", ns, 80, 8080)]


def default_check_model(manifest=None):
    """The check model the hosted witness uses, read from k8s/claim-dev.yaml (never typed here, so the two cannot drift).
    `manifest` None resolves DEV_MANIFEST when called (not when defined), so a test can point the render at another file."""
    manifest = DEV_MANIFEST if manifest is None else manifest
    try:
        m = CHECK_MODEL_ENTRY.search(pathlib.Path(manifest).read_text(encoding="utf-8"))
    except OSError as e:
        raise SystemExit(f"--judge-check-model: cannot read the default from {manifest}: {e}; pass --judge-check-model") from None
    if not m:
        raise SystemExit(f"--judge-check-model: no WITNESS_JUDGE_CHECK_MODEL in {manifest}; pass --judge-check-model")
    return m.group(1)


def _check_model(model_id):
    """judge.py's own rule (check_model_from_env: a plain OpenRouter id; routers, aliases, variants and free tiers refused),
    not a second copy of it. A value judge.py would not start with is refused here, before it reaches a pod."""
    if not isinstance(model_id, str) or not model_id.strip():
        raise SystemExit("--judge-check-model: give a plain OpenRouter model id (for example vendor/model)")
    sys.path.insert(0, str(ROOT))
    try:
        from claim_witness import judge
        judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": model_id})
    except SystemExit as e:
        raise SystemExit(str(e).replace("WITNESS_JUDGE_CHECK_MODEL", "--judge-check-model", 1)) from None
    finally:
        sys.path.remove(str(ROOT))
    return model_id.strip()


def default_agree_model(manifest=None):
    """The agree model the hosted witness uses (judge.supports 1.16.0, D135), read from k8s/claim-dev.yaml as
    default_check_model reads the check model's."""
    manifest = DEV_MANIFEST if manifest is None else manifest
    try:
        m = AGREE_MODEL_ENTRY.search(pathlib.Path(manifest).read_text(encoding="utf-8"))
    except OSError as e:
        raise SystemExit(f"--judge-agree-model: cannot read the default from {manifest}: {e}; "
                         "pass --judge-agree-model") from None
    if not m:
        raise SystemExit(f"--judge-agree-model: no WITNESS_JUDGE_AGREE_MODEL in {manifest}; pass --judge-agree-model")
    return m.group(1)


def _agree_model(model_id, check_model):
    """judge.py's own rule (agree_model_from_env: a plain OpenRouter id, another id than the check model's), so a value the
    witness would not start with is refused here, before it reaches a pod."""
    if not isinstance(model_id, str) or not model_id.strip():
        raise SystemExit("--judge-agree-model: give a plain OpenRouter model id (for example vendor/model)")
    sys.path.insert(0, str(ROOT))
    try:
        from claim_witness import judge
        judge.agree_model_from_env({"WITNESS_JUDGE_AGREE_MODEL": model_id},
                                   judge.check_model_from_env({"WITNESS_JUDGE_CHECK_MODEL": check_model}))
    except SystemExit as e:
        raise SystemExit(str(e).replace("WITNESS_JUDGE_AGREE_MODEL", "--judge-agree-model", 1)
                         .replace("WITNESS_JUDGE_CHECK_MODEL", "--judge-check-model", 1)) from None
    finally:
        sys.path.remove(str(ROOT))
    return model_id.strip()


def _pinned(flag, ref):
    m = PINNED.match(ref or "")
    if not m:
        raise SystemExit(f"{flag}: {ref!r} is not pinned by digest (REGISTRY/NAME:TAG@sha256:<64 hex>)")
    return m.group(1)


def render(namespace, witness_image, fetcher_image, mcp_image, cluster_cidrs, witness_id=None,
           public_url="http://localhost:8081", pg_image=PG_IMAGE, judge_check_model=None, judge_agree_model=None):
    if not isinstance(namespace, str) or not DNS_LABEL.match(namespace):
        raise SystemExit(f"--namespace: {namespace!r} is not a DNS label (a-z, 0-9 and -, at most 63)")
    digest = _pinned("--witness-image", witness_image)
    _pinned("--fetcher-image", fetcher_image)
    _pinned("--mcp-image", mcp_image)
    _pinned("--pg-image", pg_image)
    parts = [p for p in re.split(r"[,\s]+", cluster_cidrs or "") if p]
    if not parts:
        raise SystemExit("--cluster-cidrs: give the cluster's pod, service and node CIDRs (the fetcher never captures them)")
    for p in parts:
        try:
            ipaddress.ip_network(p, strict=False)
        except ValueError:
            raise SystemExit(f"--cluster-cidrs: {p!r} is not a CIDR") from None
    witness_id = witness_id or f"witness:{namespace}"
    if not WITNESS_ID.match(witness_id):
        raise SystemExit(f"--witness-id: {witness_id!r} is not witness:<name>")
    if not re.match(r"^https?://[^\s/]+$", public_url or ""):
        raise SystemExit(f"--public-url: {public_url!r} is not a path-less http(s) URL")
    check_model = _check_model(default_check_model() if judge_check_model is None else judge_check_model)
    agree_model = _agree_model(default_agree_model() if judge_agree_model is None else judge_agree_model, check_model)
    items = (postgres(namespace, pg_image) + backup(namespace, pg_image)
             + witness(namespace, witness_image, digest, witness_id, public_url, check_model, agree_model)
             + fetcher(namespace, fetcher_image, ",".join(parts)) + mcp(namespace, mcp_image, public_url))
    return {"apiVersion": "v1", "kind": "List", "items": items}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--witness-image", required=True)
    ap.add_argument("--fetcher-image", required=True)
    ap.add_argument("--mcp-image", required=True)
    ap.add_argument("--cluster-cidrs", required=True, help="the cluster's pod, service and node CIDRs, comma-separated")
    ap.add_argument("--witness-id", help="witness:<name> (default witness:<namespace>)")
    ap.add_argument("--public-url", default="http://localhost:8081",
                    help="the URL callers reach the claims MCP at; records link here (default: a port-forward)")
    ap.add_argument("--pg-image", default=PG_IMAGE, help=f"Postgres with pgvector, pinned by digest (default {PG_IMAGE})")
    ap.add_argument("--judge-check-model", metavar="ID",
                    help="WITNESS_JUDGE_CHECK_MODEL: a plain OpenRouter model id, validated as judge.py validates it "
                         "(default: the model the hosted witness uses, read from k8s/claim-dev.yaml)")
    ap.add_argument("--judge-agree-model", metavar="ID",
                    help="WITNESS_JUDGE_AGREE_MODEL: a plain OpenRouter model id other than the check model's, validated as "
                         "judge.py validates it (default: the model the hosted witness uses, read from k8s/claim-dev.yaml); "
                         "without an agree model, exceptions never narrow")
    ap.add_argument("--only", metavar="KIND", help="print only the objects of this kind, e.g. StatefulSet for a restore")
    a = ap.parse_args(argv)
    out = render(a.namespace, a.witness_image, a.fetcher_image, a.mcp_image, a.cluster_cidrs, a.witness_id, a.public_url,
                 a.pg_image, a.judge_check_model, a.judge_agree_model)
    if a.only:
        items = [o for o in out["items"] if o["kind"] == a.only]
        if not items:
            ap.error(f"--only {a.only}: the list holds no object of that kind")
        out = dict(out, items=items)
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
