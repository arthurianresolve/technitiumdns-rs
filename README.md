# technitiumdns-rs

Rust-native reimplementation project for Technitium DNS Server.

## Implementation status · 16 December 2026

This branch holds the [plan and acceptance gates](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates). The reviewed [development snapshot](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/README.md) targets Rust 2024 and MSRV 1.99.1. Run daemon and replay commands from that snapshot.

| Slices | Status | Evidence and next step |
| --- | --- | --- |
| S00–S04 | Accepted within scope | The [paired reference](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes 24 TTL outcomes. The workspace, codecs, transports and policy have separate reviews through the [S04 addendum](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/evidence/s04/REVIEW-02.md). |
| S05 | Accepted within scope | [Resolver exit review](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/evidence/s05/EXIT.md) covers bounded work, signed stale recovery, forwarding and the reviewed differences. |
| S06 | Open | Start Q011 with native authority. Repeat admission and conditional forwarding with local zones. |
| S07–S15 | Planned | Keep release qualification separate from functional acceptance. |

At the tested implementation [db98a32](https://github.com/arthurianresolve/technitiumdns-rs/commit/db98a32679d0b208f41ef07e49511c954e284c37), [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49906113073) and [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49906113106) passed. The [Rust dependency advisory check](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49905046752) passed on [e3d0b6b](https://github.com/arthurianresolve/technitiumdns-rs/commit/e3d0b6b29117485f780c3a07bbf32fd8768ee474), the parent with identical lockfiles. The [behaviour register](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) records 19 resolved and 23 open questions. Each resolution applies to its stated gate.

## Authority and transport checks · revision 0.10

Start S06 with Q011, then run [Q034–Q037](technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q034-zone-publication) against native zones and the existing wire and transport adapters. The [18 new cases](technitiumdns-rs/Technitium-Rust-Authority-Checks.md) also cover authenticated transfers, maintenance timers, independent DNSSEC checks, key recovery and release benchmarks. All are open.

Knot DNS 3.6.3 supplies test ideas. Keep DELEG interpretation experimental and `kdig` optional. [Q042](technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) requires a socket baseline and a measured decision before any Linux AF_XDP trial.

## Verification resources

Use the [decision coverage plan](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md) and [source-linked test areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) to design tests. Release MC/DC remains unmeasured.

The plan includes [ten operational resilience cases](technitiumdns-rs/Technitium-Rust-Operational-Resilience.md) for Q029–Q033. Use them to test listener rollback, cluster recovery, outbound address changes, DHCP reservations and conditional forwarding.

The [16 DNS policy and resolver cases](technitiumdns-rs/Technitium-Rust-DNS-Checks.md) for Q021–Q028 cover packet sizing, list updates, policy explanations, configuration changes, overload, shared requests, stale cache recovery and blocked-answer attribution. The operator preview is optional.

For S09, use the [287 management API cases](technitiumdns-rs/Technitium-Rust-API-Contracts.tsv) and [eight regression scenarios](technitiumdns-rs/Technitium-Rust-API-Checks.md). Run `python3 tools/check_api_plan.py` from the repository root to check the API matrix and scenario links. [Compare local upstream sources](technitiumdns-rs/Technitium-Rust-API-Checks.md#offline-drift-check) before accepting a new baseline. Runtime compatibility remains unverified.
