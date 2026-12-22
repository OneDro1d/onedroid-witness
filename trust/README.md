# Pinning the witness's key list

A record bundle carries the witness's key list (`keys.json`). That list is signed only by the keys inside it, so on its own
it proves nothing about who made the record: a forged bundle with the forger's own key list verifies too. To check that a
record really comes from `witness:onedroid`, pin a key list you got from somewhere other than our servers, and pass it with
`--trust`:

```sh
python3 -m claim_witness.verify --bundle DIR --trust trust/witness-onedroid-key-list-seq4.json
```

`witness-verify` says `NOTE key-list: not pinned` whenever it used a list given with `--keys` or found in the bundle.

## The published lists

Each file here is, byte for byte, what the production witness serves at
`https://evidence.onedroid.ai/api/witness/key-lists/<seq>`. A new file is added at each key rotation; old ones stay, since
older records are checked against the keys valid at their time.

### witness-onedroid-key-list-seq4.json

- file sha256: `895c5ba7100a547d74181d6e6f74d56074c68c37aa0bf259a3a1a7ed899ce267`
- key list fingerprint (statement subject): `73df5a4fd1d80ced4495e5250c0c28d82942299a4d039a01a0127177e97ea263`
- `key_list_sha256` in the live `/api/witness/keys` answer (sha256 of the decoded payload):
  `3be5f558a0473d0dfda180c9e6e22f54ba7c32b0d2fadcf741ff821dd6a24cd1`
- signed by `witness:onedroid:20261130-1` and `witness:onedroid:20261204-1`

| key id | ed25519 public key (base64) | sha256 of the 32 raw bytes | valid from | valid to |
|---|---|---|---|---|
| witness:onedroid:2026a | `FGQJR9+XCXZWa5StLjHj3XDEBsUHAdX4wHVQepaisMM=` | `b99e911e63eb445073b228c31900a26c632a42a43de33f748375d071326f70f1` | 2026-11-27T22:53:47Z | 2026-11-28T17:03:56Z |
| witness:onedroid:20261128-1 | `irJCX3FD8/F/dMmcOyO74F1lbhW0pmh1ZMPqlqSIXRM=` | `b61a7dc7d000f609324000beaff7bd52ff9e5e0802c8d5c3505b409413ccb877` | 2026-11-28T17:03:56Z | 2026-11-30T15:35:28Z |
| witness:onedroid:20261130-1 | `nBaOnMPHqvE3c4EotAO/1+DVN5rqpjbOjd3ZYrodSuc=` | `c713cf2fce21bf56d95ac73e83c6fb03d645701cc26b6a4c5c5cd7d40358e034` | 2026-11-30T15:35:28Z | 2026-12-04T14:54:57Z |
| witness:onedroid:20261204-1 | `cHFH1q+LqsBxBJGqptAFvncmuEdAcgl8K6XIw5sWAaQ=` | `d3c369cefe91525fccc10d6a1e00bda610e79cfb17752a227a84f2a5cd1ebcf8` | 2026-12-04T14:54:57Z | (current) |

Sealers named by the list (the accounts that may send its anchors): base-sepolia `0x9c26a33d30275541afef12e5787eae76bca37aff`
(until 2026-11-30T15:33:03Z), base-sepolia `0xaef7258ad97fb9e8f360a9c88c03dd58c145d022`, base `0x15fd11a78cede4fca8efe0381c3eb2b4b42bd1a0`.

## What pinning here gives, and what it does not

This repository is a second place, run by a different service (GitHub) than the witness, and its history is public. A
reader who fetches the list from here and from our servers and finds them equal knows both say the same. It does not
protect against someone who controls both this repository and the witness. A later list (seq 5 and on, after a rotation) is
published here when it is made; `witness-verify --trust` takes one list, so a reader pins the list in force at the record's
time.
