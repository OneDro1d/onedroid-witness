# Security policy

## Reporting a vulnerability

Email **security@onedroid.ai**. Please do not open a public issue for anything that could be exploited, such as a check
that answers SUPPORTED when it should not, a way to forge or alter a record, or a way to read a private record.

Useful in a report: the record ids involved, the evidence hashes and inputs, and what you expected instead. We read every
report, reply as soon as we have checked it, and say when a fix is live. We ask that details stay private until then; a
public note after the fix is welcome.

## What a record does and does not prove

Read `README_CLAIM.md` (the method and its limits) and `trust/README.md` (how to pin the witness's key list). In short: a
record proves what the witness's code answered for the inputs it was given, signed by the witness's key and anchored on a
public chain. It does not prove where the inputs came from, and it proves who made it only to a reader who pins the
witness's key list from outside the bundle (`witness-verify --trust`).
