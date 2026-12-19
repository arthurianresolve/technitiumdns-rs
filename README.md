# technitiumdns-rs

Rust-native reimplementation of Technitium DNS Server.

## Implementation status · 19 December 2026

[Plan 0.11](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) tracks [dev at `a07aa80`](https://github.com/arthurianresolve/technitiumdns-rs/tree/a07aa801024cf8fb3c1442ef257bc4051dfddeb4). Run daemon and replay commands from that snapshot using Rust 1.99.1, edition 2024. The planning branch contains the specifications and registers.

| Slices | Status | Evidence and next step |
| --- | --- | --- |
| S00–S04 | Accepted within scope | The [paired reference](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes 24 TTL outcomes. The workspace, codecs, transports and policy have separate reviews through the [S04 addendum](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s04/REVIEW-02.md). |
| S05 | Reopened | [Resolver paths](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s05/RESOLVER-BACKEND-DECISION.md) cover native resolution and explicit peers. Resolve the CI differences below, review Q027 stale recovery and complete Q043 ECS selection. |
| S06 | Reopened | [Native authority](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s06/EXIT.md) has scoped results for Q011 and Q034–Q037. Repeat local dispatch, forwarding, referrals and publication with the integrated resolver. |
| S07 | Planned | [UPDATE](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s07/UPDATE-PERMISSION.md) and [AXFR/IXFR](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s07/ZONE-TRANSFER.md) have original-server captures. Start Rust implementation after S05/S06 acceptance. |
| S08–S15 | Planned | Q040 belongs to S10. Review the [extra cold queries for signed denial](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s05/NEGATIVE-PROOF-REVIEW.md) separately from client reply matching. |

## Verification status

At the [reviewed implementation `d389ec6`](https://github.com/arthurianresolve/technitiumdns-rs/commit/d389ec665213c4a129939b21be29c51a67636cfa), [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885670) failed on the loopback EDNS check and [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885665) failed in the signed daemon matrix. Follow the [replay steps](technitiumdns-rs/Technitium-Rust-Architecture.md#resolver-checks-at-d389ec6) before relying on the [earlier integration results](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s05/INTEGRATION-2026-12-18-6CF6A41.md).

The [DNSCrypt evidence job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885632) passed. The [optional DNSCrypt extension](technitiumdns-rs/Technitium-Rust-DNSCrypt.md) still requires release decision coverage and dedicated-host performance acceptance.

The [behaviour register](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) has 23 resolved and 20 open questions. The [deviation register](technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv) preserves paths relative to the [development snapshot](https://github.com/arthurianresolve/technitiumdns-rs/tree/a07aa801024cf8fb3c1442ef257bc4051dfddeb4). All 57 entries await [independent approval](https://github.com/arthurianresolve/technitiumdns-rs/blob/a07aa801024cf8fb3c1442ef257bc4051dfddeb4/evidence/s05/COMPATIBILITY-ADJUDICATION.md).

## Verification resources

- [Resolver and policy checks](technitiumdns-rs/Technitium-Rust-DNS-Checks.md) cover Q021–Q028 and Q043. [Authority and transport checks](technitiumdns-rs/Technitium-Rust-Authority-Checks.md) cover Q034–Q042.
- [Operational resilience](technitiumdns-rs/Technitium-Rust-Operational-Resilience.md) covers Q029–Q033. Use the [decision coverage plan](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md) and [source-linked areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) to track release evidence.

For S09, use the [287 management API cases](technitiumdns-rs/Technitium-Rust-API-Contracts.tsv) and [eight regression scenarios](technitiumdns-rs/Technitium-Rust-API-Checks.md). Run `python3 tools/check_api_plan.py` from the repository root to check the API matrix and scenario links. [Compare local upstream sources](technitiumdns-rs/Technitium-Rust-API-Checks.md#offline-drift-check) before accepting a new baseline. Runtime compatibility remains unverified.
