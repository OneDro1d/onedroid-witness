# judge.supports regression set (public)

**What this is:** public cases the judge's builder tunes against. Each row is a judge.supports call whose right answer a
person has settled: a wrong verdict the judge once gave (with the record it came from), its twin, and guard rows that a
careless fix would break.

**A pass on it is not a quality measure.** The builder sees these cases and can tune until they pass, so a green run says only
that these cases pass. Never quote it as accuracy. Quality is measured by the D106 re-run and trilix's sealed holdout, which
the builder does not see.

## Files
- `cases.jsonl`: one case per line.
  - `id`, `why` (one line), `source_record` (the record the case came from, or null for a written guard);
  - `statement`, `evidence` (`text` inline, `media_type`, `name`, `origin`);
  - `expected` (SUPPORTED / NOT_SUPPORTED / CANNOT_WITNESS);
  - optional spans, `[start, end)` character offsets into `evidence.text`:
    - `must_quote`: a model run must quote this;
    - `must_not_exception`: the exception check must not fire on it;
    - `must_exception`: the exception check must fire on it.
- `tools/judge_regression.py`: runs every case on a witness (`--base`, `--key-file`) and prints
  `case, expected, got, MATCH or MISMATCH, why, credits`. It exits 1 on any mismatch. It calls models and spends credits,
  so it is not a CI job.
- `tests_claim/test_judge_regression_set.py`: offline checks of the set itself (well-formed rows, spans inside the text,
  the 917e5ad8 spans still reading what they read), and of the tool's comparison.

## Adding a case
Add a row only for a verdict a person has checked, with the record it came from. Pair every row that guards against one
kind of error (an exception check firing on context that narrows nothing) with a row for the opposite error (an exception
the evidence really states, which must still fire). Evidence must be public; inline only what may be published (the CDC
transcript is a US government work).
