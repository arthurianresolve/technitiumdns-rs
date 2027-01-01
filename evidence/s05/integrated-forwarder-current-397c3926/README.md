# S05 integrated forwarder process matrix at `397c3926`

This capture repeats the 162-process primary matrix against the current runtime source. It contains two signed authority runs (47 controls per run, 94 processes total, and 109 ordered results per run), six signed ECS schedules over DoT and DoH (64 daemons, 512 replies and 256 observer snapshots), and two zero-TTL denial stock runs with two independent cache-observer runs (16 cache publications).

The authority and ECS runs use fresh loopback-only namespaces and bind to the same current source commit. The denial observers use a disposable source worktree with only the recorded cache probe added to `pool.rs`; their client and peer observations match the corresponding clean stock runs. Raw packets, runtime logs, executables and credentials remain in ignored `.reference/` storage. This directory contains normalized synthetic reports, hashes and build provenance only.

All recorded outcomes match the frozen S05 result schedules and the existing verifier checks. The capture supports source requalification for the listed process matrix. It does not resolve the 32 pending RRSIG differences, grant MC/DC credit, complete independent review or accept S05.
