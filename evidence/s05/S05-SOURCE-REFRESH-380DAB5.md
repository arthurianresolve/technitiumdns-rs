# S05 source-bound replay at `380dab5`

The local candidate `380dab56066197fecb248bf0220d46370a676234` is based on
`0c4e3552bea50a214ab565e0fa42605240a949a9`. The padding patch changed
the source hashed by the native ECS and stale-referral replays. The synthetic
peer source also changed at the base commit. The offline verifier first
stopped at the stale native ECS source digest.

The native zero-cap capture and stock and instrumented stale-referral
captures retained their prior typed observations. Both recovery schedules
replaced the old entry and cleared retry. The capture scripts built the
daemon with locked dependencies on Rust 1.99.1 and used isolated loopback
namespaces. [ECS zero-cap](RESOLVER-ECS-ZERO-BOUNDARIES.md) ·
[Stale-referral replay](RESOLVER-STALE-REFERRAL.md#current-source-bound-rerun-at-380dab5)

The capture commands were `bash tools/reference/capture_native_ecs_cap_zero.sh`
and `bash tools/reference/capture_stale_referral_cache.sh`.

The two local PQ replays used the validation-profile peer and the
`tdns-resolver/fixture-roots` daemon test build. Each ran in a fresh loopback
network namespace. The 42-workload algorithm and 55-scenario policy outcomes
match the previous [CI records](PQ-DNSSEC-CI-RERUN-738FBD1.md) field for
field, including cold peer counts. The daemon, test and peer SHA-256 digests
are `46fc95521629f0930bfa216f61cf6364ec44e1467868233627cd6c19dd2b3569`, `ffea668173f5ae9243147fc6a1a3c7b6073723df3cb62c6d43cba3aced8c0afd`, and
`aecc090f81db0e5f6513d1664b7f05ad47805d5fad79da2890d15d456189a713`. The [algorithm
record](pq-dnssec-algorithms-380dab5.json) SHA-256 is
`8225660cd9ec698485bac2a5b67bba4e786ebcde1ee0588bfef2a227024490f5`. The [policy
record](pq-dnssec-policy-380dab5.json) SHA-256 is
`df0a7ab43755021cd4d47e273a23b24157f8b312d73b2391a571983ba07a1803`.

`python3 -Bu tools/reference/verify_evidence.py` passed, including 338
comparator tests. The locked Rust 1.99.1 checks passed 21 wire tests, 54
forwarding tests and the native ECS daemon test. The changed crates also
passed Clippy with warnings denied.

Independent review and broader S05/S06 acceptance remain open. The
[padding case](EDNS-PADDING.md) records the remaining original-server
observation under Q033.
