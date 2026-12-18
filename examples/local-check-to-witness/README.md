# A local check, witnessed from outside

A local check tells you. A witness record tells everyone else.

This example runs a project's tests on your machine, then sends the claim "these tests pass at commit `<sha>`" together with
the test output to the OneDroid claim witness. The witness reads the output by rule, signs its answer and, if you ask,
publishes it as a record anyone can open, for example `https://onedroid.ai/evidence/r/<record id>`.

The pattern works for any local checker that writes a test log: run the check where you work, and send its output to a
witness that the machine running the check cannot sign for.

Two small scripts, Python 3.9 or later, standard library only:

| File | What it does |
|---|---|
| `run_tests.py` | The local check. Runs the `test_*.py` files in a folder with `unittest` and writes a JUnit XML log that names the git commit the tests ran on. |
| `witness_check.py` | The outside witness. Sends the log to the claim witness as a `tests.pass` claim, waits for the answer, keeps the record and prints its address. |
| `sample/` | A tiny module with three tests, so the example runs as it is. Point `run_tests.py` at your own folder instead. |
| `test_example.py` | Offline tests for the two scripts (no network, no key). |

## Why a witness, when the check already ran

A local tool that signs its own result signs it on the machine where the agent or developer works. Whoever controls that
machine can also reach the signing key, so the signature cannot show that the result was not changed.

The claim witness runs elsewhere, so it adds three things a local tool cannot:

- **A signature from a key you never hold.** The witness signs its answer with its own key. Anyone can check that the
  record was not changed after signing.
- **A fixed time and a public anchor.** Records are sealed in batches, and each batch is anchored on a chain. A public
  record's batch is anchored on Base mainnet; a private record's on Base Sepolia or on OneDroid's own chain. A record
  cannot be dated back later.
- **A rule, not an opinion.** `tests.pass` reads the log mechanically (JUnit XML, pytest `-rA`, `go test -json` or Jest
  `--json`). It answers SUPPORTED only when the log reports at least one test and no failure or error. With `--commit`, the
  log must also name that commit, or the answer is not SUPPORTED. When tests fail, the witness's answer names them.

## What a record does not prove

The witness reads the log you send. **It does not run your tests, and it cannot tell where the log came from.** The
method's own published limit says so: "The log's origin was not verified."

What the record does fix is this: *this exact log* (its sha256 is in the record) said *this*, at *this time*, for *this
commit*. If anyone later shows a different log or edits the claim, it no longer matches the record. To make the log
itself trustworthy, produce it somewhere the agent cannot edit, such as a CI job, and send it from there.

## Run it

1. **Get the code.**

   ```sh
   git clone https://github.com/OneDro1d/onedroid-witness
   cd onedroid-witness/examples/local-check-to-witness
   ```

2. **Run the local check.** It writes `test-log.xml` and prints the commit it names.

   ```sh
   python3 run_tests.py sample --out test-log.xml
   ```

   It refuses to run when the work tree has uncommitted changes anywhere, not only in the tested folder, because the
   commit would not be the code that ran. Python's `__pycache__` folders and the log file itself do not count. Commit
   first, or pass `--allow-dirty`; the log then names no commit, and you cannot use `--commit` in step 4. Files that
   git ignores are not checked: if your tests import an ignored file, a change in it goes unnoticed.

   Every failure reaches the log: a failed `subTest`, an unexpected success, and a run that fails before any test (an
   import error) are all written as failing cases. A failed run is never logged as a pass.

3. **Make an API key.** Sign in at https://evidence.onedroid.ai and make a key on
   https://evidence.onedroid.ai/account/api-keys. It is shown once and starts with `odk_`. Put it in the environment
   variable `ONEDROID_WITNESS_KEY`, or in a file you pass with `--key-file`. Never commit it.

   Cost: a `tests.pass` check costs 1 credit. A public record also pays its share of the Base mainnet anchor that
   seals it, at least 1 credit, charged when its batch is anchored. A private record pays nothing for sealing. The
   live price list is https://evidence.onedroid.ai/api/witness/price.

4. **Send it to the witness.**

   ```sh
   export ONEDROID_WITNESS_KEY=odk_...      # your key
   python3 witness_check.py test-log.xml --commit "$(git rev-parse HEAD)" --public --label "sample tests pass"
   ```

   It prints the record id, the outcome and finding (`SUPPORTED` / `tests-passed` when every test passed) and, with
   `--public`, the public address of the record. Open it logged out to see what everyone else sees.

   Without `--public`, the record stays private to your account and is not published. `--public` means you consent to
   publish the log and the claim. The script sends the witness's consent text for you: "I confirm the claim and evidence
   use only public information, or information I am legally allowed to publish." Send only a log you may publish: test
   names, failure messages and tracebacks become public, and a traceback carries the local file paths of your machine
   (for example your home folder's name). Read the log before you send it with `--public`.

   Exit code: 0 when the witness answered SUPPORTED (and, with `--public`, the record was kept), 1 for any other answer
   (for example `tests-failed`), and 2 when no check could be made or a public record could not be kept.

## Use it with your own checker

`witness_check.py` accepts any log the `tests.pass` method reads:

```sh
pytest --junitxml=test-log.xml                     # Python
go test -json ./... > test-log.json                # Go
npx jest --json --outputFile=test-log.json         # JavaScript
python3 witness_check.py test-log.xml --public --label "my-project tests pass"
```

To tie the result to a commit, the log must name it. Use a JUnit `<property name="commit" value="<sha>"/>`, or a line
such as `commit: <sha>` in the output. Then pass the same sha with `--commit`.

## Test the example itself

From the repository's top folder (no network, no key):

```sh
PYTHONPATH=. python3 -m unittest discover -s examples/local-check-to-witness -p test_example.py -t examples/local-check-to-witness
```

The tests read the log `run_tests.py` writes with the witness's own `tests.pass` code (`claim_witness/methods/tests_pass.py`
in this repository). They also run `witness_check.py` against a local stub server.

## More

- What the witness does, its methods and prices: https://onedroid.ai/evidence/docs/claim-witness.md
- The methods and their limits, as the witness serves them: https://evidence.onedroid.ai/api/witness/methods
