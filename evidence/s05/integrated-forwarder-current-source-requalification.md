# Integrated forwarder source requalification

The original 162-daemon integrated forwarder bundle remains pinned to
`0ef9624d`. A separate [current-source process matrix](integrated-forwarder-current-397c3926/README.md)
repeats all 162 daemon executions at `397c3926`, whose runtime tree matches
the source-scoped test requalification. The measured runtime delta since the
original bundle has two paths: `crates/tdnsd/src/main.rs` for Q046 shutdown
ownership sampling and `crates/tdns-resolver/src/pool.rs` for bounded
failure-cache byte accounting and its counters. The JSON record binds both
base and candidate Git blobs and the exact per-file diff digests.

At `4e8cfc50`, hosted locked Rust 1.99.1 release tests passed all 134
forwarding configuration cases, the Q046 shutdown forwarding regression, and
the resolver pool suite (59 passed, 1 ignored, 0 failed). The
[regression receipt](forwarder-regressions-4e8cfc50/report.json) records the
commands, case-name digests, test binaries and output digests. The hosted
artifact retains the complete test logs.

The prior integrated Q046 profile has five scenarios and three candidate
pairs. Its mapped decision occurrence is
`NativeSocketSnapshot::quiescent`; `native_sockets.rs`, `main.rs` and
`Cargo.lock` are unchanged between profile source `43b2986d` and test
requalification source `4e8cfc50`. The only path under `crates/` that changed
in that comparison is `crates/tdnsd/tests/connection_pool.rs`; there is no
runtime delta. This source-scoped binding preserves the candidate pairs
without claiming accepted MC/DC; LLVM emitted no MC/DC records and independent
review remains pending.

The fresh matrix contains two authority runs (47 controls per run, 94 total,
and 109 ordered results per run), six signed ECS schedules (512 replies and 256 cache
snapshots), and two ordinary denial runs plus two independent cache observers
(16 publication snapshots). The source-bound verifier checks the 162 unique
process identities, all build roles, every report digest, the frozen outcomes,
and the cache publication controls.

The 32 RRSIG differences remain visible and pending compatibility review.
Independent review, structural coverage, disposition of those differences,
and S05 acceptance remain separate.
