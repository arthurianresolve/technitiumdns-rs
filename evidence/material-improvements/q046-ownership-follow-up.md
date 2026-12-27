# Q046 ownership follow-up

Case: `S01-RESOURCE-001`. This follow-up closes the candidate ownership-check
gap called out by the Q046 question. It does not change the pinned-original
comparison or approve the pending `S01-RESOURCE-NATIVE-REPEAT` deviation.

## Explicit-peer disconnect and rejoin

The daemon regression in
[`transport_counters.rs`](../../crates/tdnsd/tests/transport_counters.rs)
holds an explicit-peer UDP exchange while two TCP clients join it. It samples
one active operation, one shared flight and two waiters. After both client
connections close, the waiters return to zero while the worker and flight stay
owned. A UDP client then rejoins the retained flight. The held peer response
completes that client from the same exchange, the flight drains, and a warm
lookup reuses the cached answer without another peer query. The test samples
the report throughout and retains the existing clean and unfinished-work
shutdown cases.

This is candidate-only ownership evidence for an explicit UDP route. It does
not establish protocol parity with the original explicit DoT capture or assert
matching physical socket counts.

## Ownership-site coverage

| Ownership check | Regression |
|---|---|
| Native shared flight through all-caller disconnect, rejoin, deadline expiry, release and shutdown | [`q046_resource_comparison.rs`](../../crates/tdnsd/tests/q046_resource_comparison.rs) |
| Explicit-peer shared work, caller disconnect/rejoin, cache reuse, serving reports and shutdown | [`transport_counters.rs`](../../crates/tdnsd/tests/transport_counters.rs) |
| Native answer/cache/failure state and explicit answer cache, failure cache, single-flight and multi-flight locks independently report unavailable without blocking; recovery restores quiescence | [`pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs), [`forwarder_resources.rs`](../../crates/tdns-resolver/src/forwarder_resources.rs) |
| Endpoint capacity with aggregate headroom; separate endpoint and aggregate saturation; cancelled waiters; aliases and cloned permits counted once | [`connection_pool/tests.rs`](../../crates/tdns-transport/src/connection_pool/tests.rs) |
| Busy or poisoned client admission and connection registries | [`admission/tests.rs`](../../crates/tdns-transport/src/admission/tests.rs), [`connection_pool/tests.rs`](../../crates/tdns-transport/src/connection_pool/tests.rs) |
| Explicit peer clones share sampled work; monitors do not retain encrypted pools; sampling preserves warm reuse | [`forwarder_resources.rs`](../../crates/tdns-resolver/src/forwarder_resources.rs), [`connection_pool.rs`](../../crates/tdnsd/tests/connection_pool.rs) |
| Idle managed DoT/DoH/DoQ ownership and QUIC draining ownership at shutdown | [`connection_pool.rs`](../../crates/tdnsd/tests/connection_pool.rs) |

The report keeps client admission separate, labels missing or busy samples as
unavailable, and identifies RSS as sampled with an unconfigured budget. The
managed counters cover project-owned reservations and claims; default Hickory
pools, other upstream sockets and process-wide physical socket totals remain
unmeasured.

## Verification

Commands used with Rust 1.99.1, `--locked`, incremental compilation disabled,
and the Cargo target on `/mnt/rust-mcdc-ci`:

```sh
export CARGO_TARGET_DIR=/mnt/rust-mcdc-ci/plan-check-target/q046-explicit-ownership
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_BUILD_JOBS=2
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --locked -p tdns-resolver --lib s01_resource_001 -- --test-threads=1
cargo +1.99.1 test --locked -p tdns-transport --lib s01_resource_001 -- --test-threads=1
cargo +1.99.1 test --locked -p tdnsd --test transport_counters s01_resource_001 -- --test-threads=1
cargo +1.99.1 test --locked -p tdnsd --test connection_pool s01_resource_001 -- --test-threads=1
cargo +1.99.1 test --locked -p tdnsd --test q046_resource_comparison q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule -- --exact
cargo +1.99.1 clippy --locked -p tdns-resolver -p tdns-transport -p tdnsd --all-targets -- -D warnings
python3 tools/reference/compare_q046_resource_reporting.py evidence/material-improvements/candidate-resource-report-a.json evidence/material-improvements/candidate-resource-report-b.json --original evidence/material-improvements/original-resource-reporting/observations.json --original-comparison evidence/material-improvements/original-resource-reporting/comparison.json --output-dir /mnt/rust-mcdc-ci/plan-check-target/q046-comparison --controls
```

Results: 12 resolver tests, 7 transport tests, 4 daemon counter tests, 1 daemon
connection-pool test and 1 paired native lifecycle test passed. The new
explicit-peer disconnect/rejoin case also passed in a standalone focused run.
Formatting and strict all-target Clippy passed for the three affected crates.
The paired Q046 comparator revalidated 11 field mappings, both existing
candidate captures and rejection of all 4 negative controls. Those captures
retain their recorded producer revision; they are not current-source captures.
The Rust checks ran against the candidate worktree based on `594ab6c8`, with
the source changes in this follow-up present.

Candidate ownership coverage is now present for the listed S01 sites.
Independent review of the original comparison and deviation, unmeasured owners,
decision coverage and the S01 slice acceptance record remain outstanding.
