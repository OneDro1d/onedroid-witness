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
  - `kind`, the line D106 and D108 drew:
    - `not-falsifying-context`: the evidence adds context or a limit, but the claim stays true (SUPPORTED; the exception
      check must not fire on it), e.g. "launched the campaign" beside "with our partners";
    - `falsifying-exception`: the evidence states an exception that makes the claim false (NOT_SUPPORTED; it must fire),
      e.g. "every plan" beside "except Starter"; `rule` is the span of the rule it breaks;
    - `control`: a plain case with neither, e.g. the CDC twin;
  - `statement`, `evidence` (`text` inline, `media_type`, `name`, `origin`);
  - `expected` (SUPPORTED / NOT_SUPPORTED / CANNOT_WITNESS);
  - optional spans, `[start, end)` character offsets into `evidence.text`, which must equal the witness's visible text
    for it (canon/1 drops blank lines and a trailing newline; a record's offsets are into the visible text), and the
    statement must not repeat a sentence of the evidence (the self-reference rule would mask it from the judge); the
    offline tests check both:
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
the evidence really states, which must still fire). A guard must be a `falsifying-exception`: an added limit that leaves
the claim true ("available to all users" beside "in beta") is `not-falsifying-context`, and a guard built on it would push
a right fix back (the first version of this set had one, guard-beta-dropped, removed in review). Keep at least one guard
whose exception sits in a different paragraph from its rule.

**Strict and outcome-only guards.** The exception check runs only after an agreed judged-supports (judge_supports.py,
`exception_check_applies`, since 1.3.0). A `must_exception` row is strict by default: it MATCHes only when the check itself
fires on the span, so a fix that switches the check off fails it. A row marked `"outcome_only": true` also MATCHes when the
judge's own runs already contradict the claim (judged-contradicted), and its line says `[outcome_only]`: it guards the
outcome, not the check. Never relax this globally.

**One strict row: c828-run-fee.** The two written guards are outcome_only. On 4 Dec 2026, eight more written candidates
(explicit exceptions buried in another section; implicit ones: a server round trip, an accrual rate, a region status, a
checkout line) all came back judged-contradicted on google/gemma-4-31b-it, nace-ai/drex-max never judged-supports on the
explicit four, and all four decision models (drex-max, mammoth-1, pplx-decider-v1.2, reflex) judged guard-own-key-zero
contradicted: the runs catch these themselves, so the check never runs. Only a real published claim exercised the check:
C-828 (prod record 27f5bdc8, judged SUPPORTED by judge.supports 1.1.0, before the check existed). On the price list it
was judged against, drex-max's runs judge it supports and the check verifies "plus the run fee 2", so the record comes
out judged-partly-supported. Its evidence is the whole price-list response kept inline (`application/json`, sha256
`ca5cbe05...`, fetched 4 Dec), never the live URL, which changes. A rubric change to the exception check must not merge
until this strict row MATCHes (trilix's rule).

**The check names the first exception it finds, not every one.** On C-828 it verified only the run fee. It did not quote
the own-key passage ("... the judgment costs 0 credits") or the failed-run passage ("... costs the run fee only"), though
both also break "at least 10". So a row's `must_exception` is the passage the check is required to find. The row does
not require the check to stay silent on the other passages, and it does not require the check to find every exception.

**The wiring is tested mechanically** in `tests_claim/test_judge_regression_wiring.py` (fake models): runs that answer
judged-supports, a check that quotes each falsifying-exception row's must_exception passage -> judged-partly-supported with
exactly that span, and the strict comparison MATCHes; a check that finds nothing on a not-falsifying-context row -> stays
SUPPORTED. With the check switched off (`exception_check_applies` returning False) it fails. It proves the wiring a rubric
change must not break, not the prompt.

The cases send their evidence as uploaded text objects. Record 917e5ad8 judged a signed `capture: video` observation of
the same text (byte-identical to observation 2b869f60's text.canonical.txt); the uploaded copy reproduced the same wrong
verdict on 1.8.0, so it serves this purpose, but it is not the same evidence kind. Evidence must be public; inline only what may be published (the CDC
transcript is a US government work).
