# Rekor v2 fixtures (real data)

Two files copied unchanged from sigstore-python (https://github.com/sigstore/sigstore-python, Apache License 2.0,
copyright the Sigstore authors), branch `main`, fetched 21 Dec 2026:

| here | upstream path | git blob | sha256 |
|---|---|---|---|
| `staging-rekor-v2.txt.sigstore.json` | `test/assets/staging-rekor-v2.txt.sigstore.json` | `80c3255340b6c5788b0f3886df6889caad45e2d5` | `da456609abfaaf8f088bc52c8d365127e4651f70f09e31a260a84fb73c8f7a67` |
| `sigstage-trusted_root.json` | `sigstore/_store/https%3A%2F%2Ftuf-repo-cdn.sigstage.dev/trusted_root.json` | `e3b3a0b1a1631cb71ba1adf9d89f0ef287802d21` | `44deb991d4bbf2150751ccee235d9810bce4434383c26d8898c1bcadbace6ed8` |

The bundle holds one real entry of Sigstore's staging Rekor v2 log `log2025-alpha1.rekor.sigstage.dev`: a `hashedrekord`
0.0.2 at log index 645, its inclusion proof (tree size 646, 4 hashes) and the log's signed checkpoint. The trusted root
holds that log's Ed25519 public key. `tests_claim/test_tlog.py` verifies the entry offline with them and shows that a
changed checkpoint fails. Nothing here was written to any log by this repository.
