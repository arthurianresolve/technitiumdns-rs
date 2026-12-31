# Integrated forwarder source requalification

The selected 162-daemon integrated forwarder bundle remains pinned to
`0ef9624d`. It is not relabeled as a capture from the current source.

Since that capture, the only production Rust change is in
`crates/tdnsd/src/main.rs`: resource monitors now settle after signal-driven
shutdown begins and after listener joins. The requalification verifier checks
the exact base and current Git blobs and the committed diff digest. No DNS
request or forwarding response path changed.

At `252b8925`, the locked Rust 1.99.1 release forwarding target passed all 134
cases. Their names match the integrated bundle's case inventory. The current
Q046 forwarding regression passed and checks the published and shutdown
resource reports. The integrated all-crate condition profile also replays
against current runtime source and observes three candidate pairs. LLVM
emitted no MC/DC records; independent review remains pending.

The original denial refresh at `dff63aee` is retained as historical evidence.
A fresh two-daemon denial pair is now bound to `22c13e01`, whose runtime
inputs match the requalified source at `252b8925`.

The exact source bindings, command results, binary digests and limits are in
[`integrated-forwarder-current-source-requalification.json`](integrated-forwarder-current-source-requalification.json).
The full process matrix has not been recaptured, so the 94 authority controls,
512 signed ECS replies and 256 snapshots remain attributed to `0ef9624d`. The
[current-scope aggregate](../../tools/reference/verify_s05_current_scope_aggregate.py) checks 240
distinct daemon identities across the current cache/UDP, signed ECS, signed
authority and denial reports. The current denial pair does not include the
historical cache observer; its 16 cache publications remain attributed to
`0ef9624d`. Original comparison review and S05 acceptance remain open.
