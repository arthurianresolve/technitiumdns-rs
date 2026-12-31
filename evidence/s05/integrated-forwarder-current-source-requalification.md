# Integrated forwarder source requalification

The selected 162-daemon integrated forwarder bundle remains pinned to
`0ef9624d`. It is not relabeled as a capture from the current source.

Since that capture, the only production Rust change is in
`crates/tdnsd/src/main.rs`: resource monitors now settle after signal-driven
shutdown begins and after listener joins. The requalification verifier checks
the committed diff digest and requires every changed hunk to start after the
shutdown signal is handled. No DNS request or forwarding response path changed.

At `252b8925`, the locked Rust 1.99.1 release forwarding target passed all 134
cases. Their names match the integrated bundle's case inventory. The current
Q046 forwarding regression passed and checks the published and shutdown
resource reports. The integrated all-crate condition profile also replays
against current runtime source and observes three candidate pairs. LLVM
emitted no MC/DC records; independent review remains pending.

The exact source bindings, command results, binary digests and limits are in
[`integrated-forwarder-current-source-requalification.json`](integrated-forwarder-current-source-requalification.json).
The full process matrix has not been recaptured, so the historical 94 authority
controls, 512 signed ECS replies, 256 snapshots and 16 denial publications
remain attributed to `0ef9624d`. Original comparison review and S05 acceptance
remain open.
