# Native cache lookup and removal follow-up

Commit `6ce1c73e` builds on dev `442bfc40d4a0baa1aca6bde86c685970720616b6`.
It covers `S05-CACHE-MAINTENANCE-001`, `S05-CACHE-ADMISSION-001` and
`S05-CACHE-PERSISTENCE-001`. These implementation and functional checks do
not close S05, Q027, Q043, Q046 or Q042.

## Implementation

[The native cache](../../crates/tdns-resolver/src/pool.rs) indexes FIFO entries
by insertion sequence. Replacement, expiry and scope invalidation remove the
matching index entry without scanning the entire FIFO. Admission keeps
the existing shared sixteen-entry expiry search, monotonic-deadline fast path
and FIFO fallback. Eviction takes ownership of the indexed key. Estimated
cache charge includes the sequence and tree metadata; the tested x86-64
configuration charges 48 additional bytes per resident answer.

With persistence enabled, an eligible fresh native hit reuses its parsed
answer. A backing-cache miss still reaches the ordinary prefetch and failure
paths when those can affect the result. A restored answer is decoded once
and admitted to the normal bounded cache. Promotion carries its original
age and full remaining lifetime, marks its signature-request provenance as
plain, and leaves stale serving disabled for that restored copy. TCP clients
without DO can reuse it; DO, CD and ECS requests keep their eligibility rules.
The persisted format and separate persistent-cache budget are unchanged.

[Full-width lifetime lookup](../../crates/tdns-cache/src/lib.rs) preserves the
existing `CacheHit` and capped TTL interface while exposing the uncapped
caller-clock lifetime for promotion.

## Functional evidence

The [pool regressions](../../crates/tdns-resolver/src/pool/tests.rs) check
replacement order and bounded index size, parsed-answer reuse, single
promotion over UDP and TCP, retained age, fresh-only restored lifetime,
signature-request provenance, prefetch on a backing miss, expired failure
cleanup and active bogus failures. Both new parsed-answer identity tests
failed before the persistence-path change and pass with it.

The existing tests retain sixteen-entry boundary and multiple-victim byte
pressure cases, ECS invalidation and scope accounting, stale refresh,
signature-capability isolation, cancellation and ownership checks. The
[persistence integration tests](../../crates/tdns-resolver/tests/native_persistent_cache.rs)
also cover restored A/AAAA NODATA over UDP, repeated client IDs and no extra
peer work, alongside the prior positive, NXDOMAIN, TCP, policy mismatch and
DO-bypass cases. Expected packet fields remain synthetic test inputs.

Locked offline Rust 1.99.1 runs used a task-owned target directory, two build
jobs, disabled incremental compilation and disabled dev/test debug info:

```text
python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --lib
  178 passed, 1 ignored
python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test native_persistent_cache --test persistent_cache
  5 native and 5 explicit-peer tests passed
python3 -B tools/run_workspace_tests.py -- -p tdns-cache
  32 passed
cargo +1.99.1 clippy --locked --offline -p tdns-cache -p tdns-resolver --all-targets -- -D warnings
  passed
cargo +1.99.1 check --workspace --locked --offline
  passed after relocating task-owned build archives from the full tmpfs
cargo +1.99.1 fmt --all -- --check
  passed
```

The task-local `.reference/cache-optimizations/` directory retains command
logs, the failing regressions, candidate source hashes and paired diagnostic
profiles. Those profiles exercise replacement, cold admission and persistent
warm reads with one frozen harness. They are shared-host measurements of
the pool paths, with no deployment qualification credit or agreed service
acceptance threshold.

## Paired diagnostic measurements

The final `profile-v2` run used five alternating samples per revision after
one warm-up each. Both executables used Rust 1.99.1, the same workload and
locked dependencies, resolver-package optimization level 3, dependency
optimization level 0 and no debug information. Each sample checked replies,
cache entry counts and charge accounting. Other host activity was not
controlled. Times below are medians, with the full observed range in
parentheses, in milliseconds.

| Pool workload | Baseline | Candidate |
| --- | ---: | ---: |
| Replace 8,192 resident answers once each | 38,538.891 (38,526.772–38,632.664) | 16.752 (16.420–18.737) |
| Admit 8,192 cold answers into a full 512-entry cache | 19.320 (18.965–19.966) | 21.644 (21.498–22.388) |
| Resolve and render 4,096 persistent warm replies | 168.330 (166.890–171.712) | 79.014 (78.886–81.837) |

The index removes the full-FIFO scan from replacement. The cold-admission
microbenchmark was 12.0% slower, with 48 additional charged bytes per resident
answer. Persistent warm reads used 53.1% less elapsed time in this workload.
These are pool-path measurements; they exclude listener and network costs
and do not establish DNS throughput, service tail latency or a general
non-regression claim. The earlier complete `profile-v1` run is also retained;
its extra eviction-key clone was removed before the final run.

## Resource and waiter checks

The [Q046 replay](../material-improvements/Q046-NATIVE-SOCKETS.md) compared two
isolated configured-route captures at `6ce1c73e` against the retained original.
Both matched the scheduled UDP and DoT lifecycles, warm replies and deadline
outcomes.

The [first](native-waiter-lifecycle-7a893706/report.json) and
[second](native-waiter-lifecycle-06311073/report.json) runs of `S05-WAITER-CAP`
each exercised 26 processes and recorded 2,128 observations. Against the
[prior run](native-waiter-lifecycle-b142287c/report.json), the only changed
observation fields were process IDs and the additional 48 bytes charged per
resident answer. Attachment, cancellation, deadline and cleanup counts matched.
These library tests do not establish daemon socket cancellation behavior.

For `S05-FAILURE-001`, the [expiry and recovery replay](resolver-expired-stale-cache-09acbbd.json)
at `09acbbdc` matched all five original replies in two stock and two instrumented
daemons. Both observers saw the indexed key and its 1,268-byte charge disappear
on expiry and return on recovery. The observer checks FIFO membership
independently of the answer map so it can detect an orphaned key.

All 32 [caller deadline](waiter-deadlines-63a2c9c9/report.json) and 56
[retry deadline](waiter-retry-deadlines-eca66a1b/report.json) replies matched
the original reply hashes and TTLs. The upstream DNSSEC OK bit differed in
10 and 18 observations, respectively. Independent review remains open.

The [admission](admission-cache-27880ce3/report.json) and
[cache state](cache-state-eca66a1b/report.json) checks covered eight physical
UDP executions and 52 cache runs. The [maintenance checks](cache-maintenance-eca66a1b/report.json)
also exercised the daemon and library separately.

## Qualification still required

The runtime inputs changed. Other campaign baselines still require
source-bound integrated replays. Target-host performance qualification,
original-server comparisons for the remaining MI-039 subset and independent
review remain open.

The [decision scope](../../technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv)
lists the new sequence, scan, lifetime and promotion decisions as unsupported
until compiled occurrences and reviewed pairs are available. Functional
passes supply no MC/DC acceptance.
