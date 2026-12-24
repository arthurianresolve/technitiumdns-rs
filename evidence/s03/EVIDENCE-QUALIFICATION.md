# Evidence qualification and historical checker regressions

`S03-EVIDENCE-QUALIFICATION-001` repairs the reference checkers after the
transport-counter, pool-lifecycle and encrypted-admission changes. The starting
candidate was `4456e101b496d7dde7875ecebe6e0139d7af7e95`. These are development
tool and test changes; production Rust, vendors, manifests, lockfile, toolchain
and the capture-bound `runtime_source.py` helper are unchanged.

## Problems corrected

The earlier complete reference-test discovery reported 224 failures and
53 errors. Many historical positive and mutation tests used current-runtime
qualification. They stopped at a freshness rejection before checking the
record or mutated invariant they claimed to exercise. Historical source-proof
tests also read changed source files, tables and spans from the live checkout.

Twenty-eight checker entry points now accept an explicit keyword-only
`require_current=False` for validating archived observations. The default
remains `True`, including command-line and main-evidence-verifier entry points.
Nested build, route and observer validation propagates the same mode.
Historical validation still checks the complete submitted snapshot against
its recorded commit, source/workload hashes, executable identity, observations,
comparison rules and existing digest pins. It does not qualify the current
runtime or approve a deviation.

The new submitted-snapshot adapter requires a real snapshot with an integer
schema and an explicitly boolean mode. Removing a submitted snapshot cannot
use the legacy capture helper's nullable historical-record allowance. The
original capture helper and its source-bound snapshots remain unchanged.

Historical S03 source-proof tests use one clean, detached worktree pinned to
`28f672adbb2509879a6e9a3d871919f08fb17f18`. That commit contains the frozen
reports, tools and source tables, and its complete runtime matches the
`b83dc4c1` cohort. Tests execute the current checker functions against that
explicit archived root. They do not redirect the main evidence gate. The
fixture is created offline under `.reference` and removed on normal exit;
a dirty fixture is retained for diagnosis. Existing CI uses full-history
checkout, as these source-bound checks already require historical Git objects.

This exposed a separate verifier defect: `verify_current_transport.derive(root)`
failed to forward `root` to the extended shared-candidate source check. That
check read EDE inputs from the live checkout, mixing two source cohorts. It now
uses the explicitly selected root. The archived ledger reconstruction and
candidate-source mutation tests exercise the corrected path.

## Qualification controls and limits

The changed-runtime control invokes all 28 default checker entry points and
requires rejection. Other controls reject altered archived snapshots, missing
or boolean snapshot schemas, non-boolean modes, and use of the archived S03
map to qualify the live checkout. Mutation tests now reach their intended
wire, cache, source, mapping, observer and resource assertions.

Run the complete reference checker suite with:

```sh
PYTHONPATH=tools/reference python3 -m unittest discover -s tools/reference
```

## Executed validation

The complete suite passed **1,117 tests**, zero failures and zero errors, in
241.697 seconds. Its native exit was zero. This includes the preserved
historical mutation checks, all 28 changed-runtime rejection subcases and the
separate archived-root controls. No test was skipped to obtain that result.

The failing archived-root reproduction is retained in
`.reference/archived-s03-tests.log` (19 failures and two errors at the missing
EDE root propagation). After correction, the 68 source-crosswalk, archived
slice and fixture regression tests passed. The full passing log is retained
in `.reference/reference-final-archive-validation.log`.

Remote `dev` then advanced to `253eb3df7d0f6a585db665cbb17b9582d04d1970`.
Its changes add forwarding-index tooling, tests and evidence; the production
runtime and the previously tested checker inputs did not change. That update
was reconciled before publication and its added test module was run separately.
The [run manifest](evidence-qualification-validation.json) records the exact
source digests, counts, commands and retained log identities for both scopes.

The default `python3 tools/reference/verify_evidence.py` remains a separate
qualification gate. It still rejects the older integrated-forwarder runtime
bound to `68700e9a`. The archive modes do not repair that evidence gap. Repeating
the required source-bound campaigns remains necessary before claiming current
integrated acceptance.

No new decision-pair, infeasibility, denominator, percentage or independent
review credit follows from these checker repairs. Q045, current operational
condition pairs, complete critical classification and independent review remain
open. See the [S03 follow-up](OPERATIONAL-FOLLOWUP-2026-12-24.md) for the
separate implementation and evidence obligations.
