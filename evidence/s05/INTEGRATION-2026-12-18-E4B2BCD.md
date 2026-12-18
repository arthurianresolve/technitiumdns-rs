# S05/S06 candidate verification at `e4b2bcd`

18 December 2026. Local and remote `dev` both resolved to
`e4b2bcd7a1c56f5506fa41e3213b37a2fe2f870a` after fetching `origin/dev`
and `origin/plan`; the working tree was clean. The plan remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. This candidate adds the
TTL-zero stale-refresh reference, its independent comparator and an
explicit-peer Rust regression after the [previous integrated rerun](INTEGRATION-2026-12-18-186D823.md).
No production Rust source changed after that rerun.

| Check on exact candidate | Observed result |
| --- | --- |
| [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50195372837) | Passed the locked Rust 1.99.1 workspace build, Clippy, tests, evidence and API checkers, isolated DNS, authority, zone, forwarding, admission and egress replays, package smoke test, and optional DNSCrypt checks. |
| [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50195372829) | Passed default, encrypted and validation profiles; isolated encrypted, source-binding, signed-daemon and signed-negative replays. |
| [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50195373082) | Passed scoped decision and freshness checks. |
| Local Rust 1.99.1 checks | Locked offline workspace suites passed 465 default and 470 DNSCrypt-enabled tests, zero failures, 11 ignored in each. Resolver package tests, strict workspace Clippy and formatting passed. The evidence verifier passed 206 comparator tests; the API checker matched 287 pairs across 14 pinned files. |

The [pinned TTL-zero capture](resolver-stale-zero-ttl-reference.json) was
produced by independent development-only .NET processes. Three process pairs
yielded the same normalized SHA-256
`6a68ceed2afab8d2bf360e5ac6e80a0d689fd8c507690dca3bd34c0ef37e8c68`;
the comparator rejected nine negative controls. The original returned a
fresh A with client TTL 30 and held the TTL-zero answer internally as stale.
The Rust explicit-peer path returned that A with TTL zero and retained no
cache entry. Both paths fetched the next read from the peer. See the
[cache admission review](CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh)
and `S05-STALE-ZERO-TTL` in the
[deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).

This verifies the current candidate's tested paths. It does not adjudicate
the TTL-zero or expired-signature answer differences under Q027, complete the
Q043 matched matrix or approve any compatibility deviation. The separate
daemon's internal ECS cache occupancy, dedicated-host performance acceptance
and reviewed integrated S05/S06 acceptance records remain outstanding. S07
remains planned.
