# Current-source signed integrated authority pair at `e9f2c737`

Two fresh isolated executions replayed the signed validation, stale-answer,
and co-hosted-authority schedules against the current Rust runtime. The
[build manifest](build.json) binds the feature-root daemon, validation peer,
compiler artifact streams, locks, source and fixture inputs, and both
independent reports. Each run used a fresh user and network namespace with
loopback as its only interface.

Both runs passed 47 local-authority controls and produced 109 ordered result
lines. The reports used the same independently rebuilt daemon and peer images,
and their process IDs are disjoint. The
[standalone verifier](../../../tools/reference/verify_s05_integrated_authority_current.py)
checks both reports against the captured and current peer source trees, the
pinned fixture inventory and the frozen 109-line result baseline. Archive mode
validates the capture without assigning current-source credit.

The recorded 32 signature differences per run remain open for compatibility
review. This pair closes only the signed integrated-authority scope. The
combined cache and denial gate also passes, while 28 other follow-ups require
current-source requalification. Independent review, MC/DC and S05 acceptance
remain separate.
