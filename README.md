# technitiumdns-rs

Rust-native reimplementation project for Technitium DNS Server.

## Implementation status · 16 December 2026

This branch holds the [plan and acceptance gates](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates). The reviewed [development snapshot](https://github.com/arthurianresolve/technitiumdns-rs/blob/ead450c3116f1c6f4ecc46662fa22f8fddfaf92d/README.md) targets Rust 2024 and MSRV 1.99.1. Run daemon and replay commands from that snapshot.

| Slices | Status | Evidence and next step |
| --- | --- | --- |
| S00–S04 | Accepted within scope | The [paired reference](https://github.com/arthurianresolve/technitiumdns-rs/blob/ead450c3116f1c6f4ecc46662fa22f8fddfaf92d/evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes 24 TTL outcomes. The workspace, codecs, transports and policy have separate reviews through the [S04 addendum](https://github.com/arthurianresolve/technitiumdns-rs/blob/ead450c3116f1c6f4ecc46662fa22f8fddfaf92d/evidence/s04/REVIEW-02.md). |
| S05 | Open | The [daemon](https://github.com/arthurianresolve/technitiumdns-rs/blob/ead450c3116f1c6f4ecc46662fa22f8fddfaf92d/evidence/s05/RESOLVER-SERVICE.md) supports opt-in recursion and forwarding. Complete the [resolver comparisons](technitiumdns-rs/Technitium-Rust-Architecture.md#s05-remaining-verification) before acceptance. |
| S06–S15 | Planned | Repeat local authority and forwarding checks in S06. Keep release qualification separate from functional acceptance. |

At [ead450c](https://github.com/arthurianresolve/technitiumdns-rs/commit/ead450c3116f1c6f4ecc46662fa22f8fddfaf92d), [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49845194333), [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49845194342) and [Rust dependency advisory check](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49845194154) passed. The [behaviour register](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) records 15 resolved and 18 open questions. Each resolution applies to its stated gate.

## Verification resources

Use the [decision coverage plan](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md) and [source-linked test areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) to design tests. Release MC/DC remains unmeasured.

The plan includes [ten operational resilience cases](technitiumdns-rs/Technitium-Rust-Operational-Resilience.md) for Q029–Q033. Use them to test listener rollback, cluster recovery, outbound address changes, DHCP reservations and conditional forwarding.

The [16 DNS policy and resolver cases](technitiumdns-rs/Technitium-Rust-DNS-Checks.md) for Q021–Q028 cover packet sizing, list updates, policy explanations, configuration changes, overload, shared requests, stale cache recovery and blocked-answer attribution. The operator preview is optional.

For S09, use the [287 management API cases](technitiumdns-rs/Technitium-Rust-API-Contracts.tsv) and [eight regression scenarios](technitiumdns-rs/Technitium-Rust-API-Checks.md). Run `python3 tools/check_api_plan.py` from the repository root to check the API matrix and scenario links. [Compare local upstream sources](technitiumdns-rs/Technitium-Rust-API-Checks.md#offline-drift-check) before accepting a new baseline. Runtime compatibility remains unverified.
