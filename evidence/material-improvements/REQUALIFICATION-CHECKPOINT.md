# Requalification checkpoint

The Q046 regression (`68dc24e0`) changed the full Rust source tree and required
fresh runtime-bound evidence. Current synthetic report archives and qualifier
pins retain prior archives separately; historical producer identities were not
relabelled. The current optimized S03 cohort was built at `e36353e1`.

The quiescence-copy attribution campaign was produced at `791de32c` and passed
48 fresh ordinary/instrumented processes. Its executable-specific record IDs,
negative controls and coverage limits are documented in
[the reconciliation record](../s03/current-refresh-68dc24e0/QUIESCENCE-COPIES.md).
The producer and verifier include doc comments explaining the distinct copies,
source bindings, shutdown/report counts and lack of accepted MC/DC credit.

The preceding registered run passed 18 of 20 campaigns; the forwarding-index
refresh subsequently passed with 14 original controls followed by ten candidate
runs. Integrated-forwarder requalification remains unfinished: its stock and
validation-peer builds and 57 release integration tests passed, but the complete
five-image observation campaign has not been captured and qualified. The first
signed-ECS preparation was rejected before observations because producer tools
were uncommitted. It is not evidence of a candidate mismatch or a completed run.

Forty older S05 followup entries still require genuine current-source recapture.
The broad evidence gate and registry baselines must continue to expose that
unfinished work. This checkpoint does not close S05/S06 acceptance, independent
review, pending deviations, or complete decision coverage. RFC 8198 aggressive
synthesis remains disabled.

The workspace test environment correction and its successful locked MSRV test,
build and Clippy evidence are recorded in [TEST-ENVIRONMENT.md](TEST-ENVIRONMENT.md).
