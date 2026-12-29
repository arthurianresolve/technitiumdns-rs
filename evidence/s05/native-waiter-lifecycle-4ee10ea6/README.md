# Native caller lifecycle requalification at `4ee10ea6`

The full registered replay at `4ee10ea600cb114411a73c53ee02fec86c6516ac`
rejected the previous `7664bbfc` parent because its runtime inputs predated the
DoH body-repair changes. The failing replay is retained separately; the old
report remains hash-pinned as an archive. Neither its source identity nor the
current-source guard was changed to accept the old build.

Fresh stock and observer library executables were built from this exact commit
with locked, offline Rust 1.99.1 and the existing unoptimized/default-feature
recipe. The observer contains only the two pre-existing test-only overlays;
stock source is unchanged. The retained build artifacts and binary digests
are recorded in [the normalized report](report.json). The observer binary is
distinct from stock, and all required controls/probe names occur exactly once.

All **26 fresh isolated processes** pass against the unchanged [inputs](inputs.json),
including **2,128 direct observations** of caller attachment/cancellation,
worker and waiter limits, independent deadlines, receiver counts, flight
retention, cache reservation and silent warm reuse. The private audit re-read
every raw log, both actual binaries, compiler artifacts, source overlays and
completed tests, then reproduced the normalized observations exactly.

Eighteen rejection/regression tests pass. The current verifier retains and checks every historical matrix with its own
source, deadline and scope. The previous `7664bbfc` pair is now an archive.
This qualification covers the default Linux library test configuration with
synthetic loopback peers. It supplies no daemon socket, matched performance,
release structural coverage, independent-review or S05/S06 acceptance credit.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B -m unittest discover -s tools/reference -p test_native_waiter_lifecycle.py
```

Only normalized synthetic inputs and observations are committed. Private logs,
executables and the two-file observer checkout remain outside Git. Existing
workspace test executables were archived and each decompressed member rehashed
before their unused task-owned cached copies were reclaimed for build space;
no live capture, source, unrelated target or reference state was removed.


A concurrent update supplied another fresh matrix at `6e772bdb`. Both complete
matrices are retained and verified with current runtime checks, for 52 distinct
processes. The primary `4ee10ea6` report retains its exact source and build;
the other matrix is not treated as an archive with relaxed current-source
requirements. Twenty-one tests pass after reconciliation, including changed
additional digests, distinct producers/processes and refusal of stale runtime
credit. The default verifier keeps its primary count of 26 and explicitly
reports the additional current matrix separately.
