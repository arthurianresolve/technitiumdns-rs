# Capture, replay and verification

## Select evidence by task

- **Planning only.** Check question IDs, case ownership, integration reruns, decision scope, local links and pinned source references. Update all affected gate rows. Do not start a .NET build or Cargo suite merely to edit a Markdown file.
- **Candidate-only change.** Use the frozen reviewed baseline and rerun the affected cases and slice suite. Keep expected data outside the candidate's write path. Record candidate commit, dirty state, toolchain, lockfile digest, target, features and input digests.
- **Initial capture or changed baseline.** Use the pinned C# source in a separate development environment. When an upstream, fixture, setup or comparator changes, compare old and new reference runs on common inputs before Rust replay. Version replacements, explain retired cases and reopen affected conclusions. Never regenerate expected values from candidate output.

## Plan the verification work

Trace changed code, features and fixtures to the affected assertions, build parents, capture scripts and checks in `tools/reference/verify_evidence.py`. Check the slice's shared requirements as well as each adjudication row. An em dash can leave shared qualifications open. Group cases that can reuse an identical build, topology and observer. Keep the required independent executions and per-case verdicts.

When the main verifier stops early, use the individual checkers to identify other affected evidence before a costly rerun. Distinguish an intentional rejection of stale inputs from a product failure. Rebuild changed parents before dependent captures, run the focused checks, then repeat the applicable integrated verifier. Preserve the failing run and its first mismatch. A replacement digest needs a fresh measurement or a documented requalification showing that the relevant inputs and observations still match.

## Execute a corpus

1. Reconcile the requested IDs with the specification. Identify symbolic inputs, missing peer responses, unsupported scenarios and expected results that still need an independent oracle.
2. Materialise the fixtures, initial state and clock or seed. Freeze the expected values independently of Rust output. Validate fixture semantics and mutation controls before attributing a discrepancy to the product.
3. Run the intended candidate entry point and the applicable reference or standards oracle. Account for each ID and required assertion, including missing, duplicate, skipped and failed cases. Report how many cases were specified, runnable, executed, verified and reviewed. Keep an unexecuted specification visible as planned work.
4. For an implementation or verification request, close feasible gaps and state what blocks the rest. Follow the [review and acceptance checks](qualification.md#review-and-acceptance) for any decision that requires independent review.

## Isolate capture builds

Before a large run, check space on the build and capture filesystems, concurrent work and the required network or process isolation. Size parallelism to available resources. Preserve other sessions' build directories and raw captures.

For paired stock and observer runs, use the project's qualified build recipe where applicable (`tools/reference/native_stock_build.py`). Isolate target directories or use the recipe's clean rebuild of project packages. Before running trials, verify source and feature identities, actual compilation and executable digests. Reject a substituted or identical observer binary when distinct builds are required. Check that the ordinary daemon emits no private observer markers and compare its client results with the observed build.

## Review freshness and decisions

- Validate an archived report against its recorded source, build, fixtures, observer and comparison rules. Preserve the report and its original scope. For a claim about the current candidate, compare those inputs with the current source, build and test setup, including vendored runtime code when it affects the case. Identify the changed input, the assertions it affects and the replay required. A newer branch tip alone does not prove that the tested runtime changed.
- Record the status of each assertion, intentional deviation and slice acceptance independently. A passing scoped replay supports the assertions it exercised. A pending candidate deviation leaves an earlier acceptance record valid within its recorded scope unless the change invalidates that evidence. Reopen affected gates and track the applicable integrated reruns.
- Use `technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv` for deviation status and the slice's adjudication table for engineering disposition, remaining evidence and reviewer decision. When changing the S05 table schema, update `tools/reference/compat_deviations.py` and its tests together. The checker verifies structure and ID agreement. Approval requires the linked candidate comparison and independent review.

## Build the reference only when needed

For S00 read Q001–Q007 and the project build instructions. Resolve the DnsServer and TechnitiumLibrary pins from the same file ledger. Verify the source blobs needed for the behaviour. Build the matching .NET 10 projects in sibling directories. Confirm all five referenced DLLs and distinguish built outputs from loaded assemblies. Record the SDK, runtime, paths, hashes, culture, checked arithmetic, licence inventory and SBOM. Change one expected assembly digest in a disposable manifest and require rejection before capture.

Capture twice in fresh processes. For server scenarios use independent isolated instances with synthetic state, clock or seed, peers and an observation window. Check positive observer controls before inferring zero activity. Preserve meaningful order and independently inspect client replies, upstream work and durable state. Bound variable fields explicitly and test an out-of-bound example. Investigate instability before review.

## TTL pilot

Use the real `ZoneFile.ParseTtl` and `ZoneFile.GetTtlString`. Preserve whitespace, case, trailing units and overflow. The pinned inputs include 14 parses and 10 formats. S00 captures them, S01 tests the offline reader, S02 executes the Rust implementation. For example, `S02-TTL-003` and `S02-TTL-005` both belong to Q003.

Resolve `SKILL_DIR` as in the main instructions. Set `SEEDS` to the selected plan's `technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl`. Use the [checker](../scripts/check_ttl.py) only with files from the intended manifests.

```sh
python3 "$SKILL_DIR/scripts/check_ttl.py" "$SEEDS"
```

The seed-only invocation validates input identity. Supply distinct files for a comparison. Each JSONL row contains `id` and exactly one of `seconds` (unsigned 32-bit parse result), `text` (format string) or `error` (approved category). Add `--error-category` once per approved category and omit it when none apply. Do not convert crashes, diagnostics, timeouts or runner failures into error categories.

```sh
python3 "$SKILL_DIR/scripts/check_ttl.py" "$SEEDS" "$RUN_A" "$RUN_B" \
  --error-category "$CATEGORY" --controls
python3 "$SKILL_DIR/scripts/check_ttl.py" "$SEEDS" "$EXPECTED" "$CANDIDATE" \
  --error-category "$CATEGORY" --reference-sha256 "$REVIEWED_SHA256"
```

Use the independently reviewed digest of the exact expected bytes for replay. A separately computed digest of the candidate cannot fulfil that role. The four in-memory controls mutate a successful parse by one second, remove an ID, duplicate an ID and replace an error with a value. If either a successful parse or an observed error is absent, leave the corresponding controls open. Check the reason for each failure. Matching files alone cannot certify independent execution or provenance.

## Rust verification

Run the repository's targeted tests first and the required checks for the selected features. From the workspace root use the pinned toolchain for ordinary verification.

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked
cargo +1.99.1 test --workspace --locked
cargo +1.99.1 clippy --workspace --all-targets --locked
```

Only claim checks actually run. Record unavailable tools, missing dependencies and skipped configurations. Keep any instrumented compiler and output directory separate from the MSRV build. Reproduce the first different assertion on the affected revision and on the correction. Retain the original observation. An intentional difference needs a case, field, original and intended values, reason, reviewer decision, regression and recheck condition. A subsequent change, including a return to the reference behaviour, reopens review.

## Decision coverage

Use the [structural coverage procedure](qualification.md#structural-coverage) for critical Rust decisions and release-build reconciliation.
