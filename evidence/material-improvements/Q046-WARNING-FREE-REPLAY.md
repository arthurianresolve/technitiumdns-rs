# Q046 warning-free iterative replay

MI-073 / S01-RESOURCE-001, 29 December 2026. Candidate `47a34919` replaces
the iterative peer's boolean equality assertion with `assert!` and updates
the module documentation to describe the optional iterative schedule. The
assertion still rejects an iterative request with RD set. Daemon behavior
and independent expected DNS responses are unchanged.

The earlier broad clippy attempt found `clippy::bool_assert_comparison` at
`crates/tdnsd/tests/support/q046_peer.rs:170`. After correction, locked offline
Rust 1.99.1 clippy passed for the whole workspace and all targets with
`-D warnings`. The corrected source checked before the commit is identical
to the source committed at `47a34919`. The workspace build also passed with
the profile below; the two changed files are integration-test inputs.

## Build storage and profile

The normal build first failed with `No space left on device`. A private
user/mount namespace then mounted an OverlayFS target directory with the
existing shared target as its read-only lower directory and a temporary
upper directory owned by this worktree. The process set `CARGO_TARGET_DIR`
to that mounted directory. No shared source or build output was removed.

The build and clippy commands used default features, Rust 1.99.1,
`x86_64-unknown-linux-gnu`, `CARGO_INCREMENTAL=0`,
`CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_BUILD_JOBS=2`:

```sh
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
```

Initial sparse-checkout attempts lacked committed fixture files. Those
files were restored from Git, and the final build and clippy commands
passed. This profile disables debug information and is recorded separately
from the unsuccessful normal-profile build.

## Current candidate checks

The standard Q046 capture script ran twice against the clean `47a34919`
source through the private overlay. Each process created a separate user
and network namespace with only its synthetic peers. The
[comparison](candidate-resource-comparison.json) retains all 13 field
mappings and rejects 34 candidate plus 14 original controls. Iterative query
counts and the 2,900 ms candidate deadline keep their existing separate
scope; the original used a 10,000 ms deadline.

The same source snapshot also passed the focused MI regressions:

| Recommendation | Observation |
|---|---|
| MI-067 | [Six daemon reload tests](../s05/forwarding-reload-current-47a34919.json) passed. |
| MI-070 | [Six physical-peer and eight health tests](../s05/adaptive-health-regressions-47a34919.json) passed. |
| MI-071 | [The distinct-EDNS daemon test](../s05/resolver-multi-target-option-sharing-candidate-current-47a34919.json) passed. |

The reports bind the new source, actual commands, test logs and available
executable hashes. The MI-070 checker retains strict current-source validation
and selects the new report; historical reports remain archived.

## Remaining verification

The full workspace test runner was attempted with two Rust test threads in
a private namespace and a source-equivalent view of the shared checkout.
It exhausted temporary storage while compiling `tdns-resolver` integration
tests, before executing the full suite. That failure earns no test credit.
Only the private overlay outputs were discarded to recover storage. Focused
tests and fresh captures were then repeated successfully.

Full workspace tests with sufficient storage, independent review, upstream
owner attribution, iterative timeout parity, decision coverage and slice
acceptance remain open. No campaign baseline or acceptance decision is
advanced by these candidate-only checks.
