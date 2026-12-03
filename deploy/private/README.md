# deploy/private

A private Evidence instance in one namespace: the guide is [docs/PRIVATE_INSTANCE.md](../../docs/PRIVATE_INSTANCE.md).

- `tools/private_keys.py` makes the Secrets (fresh, never replaces one, never prints a value).
- `tools/private_render.py` prints every other object as one kubectl JSON List (namespaced only, no Ingress).
- `pg-restore-pod.json` here loads the newest dump from the `pg-backups` volume into a fresh `claim-pg` (guide, "Restore").
