# Integrated forwarder source requalification

The historical 162-daemon integrated forwarder bundle remains pinned to
`0ef9624d`; it is not relabeled as a current-source capture. The production
runtime delta since then has two paths: `crates/tdnsd/src/main.rs` for Q046
shutdown ownership sampling and `crates/tdns-resolver/src/pool.rs` for bounded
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
`Cargo.lock` are unchanged between that capture and `4e8cfc50`. The only
runtime delta in that comparison is `pool.rs`. This source-scoped binding
preserves the candidate pairs without claiming accepted MC/DC; LLVM emitted no
MC/DC records and independent review remains pending.

A fresh current-source denial pair is bound to `fde05d41` and passes the frozen
fixture and control checks. It contains no direct cache-state observations.
The full process matrix has not been recaptured, so the 94 authority controls,
512 signed ECS replies and 256 snapshots remain attributed to `0ef9624d`.
Original comparison review, full-matrix recapture, independent review and S05
acceptance remain separate.
