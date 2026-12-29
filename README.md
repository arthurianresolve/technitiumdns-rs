# technitiumdns-rs

Rust-native reimplementation of Technitium DNS Server.

## Plan 0.41 · 29 December 2026

This branch holds the [migration guide](technitiumdns-rs/README.md), [slice gates](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) and verification registers. It tracks [`dev` at `962488e0`](https://github.com/arthurianresolve/technitiumdns-rs/tree/962488e022eb32fddeefd7e05c2ee1eef2fcf919). Use that checkout for daemon builds, replay commands and repository-relative paths in the deviation register. The workspace uses Rust 2024 and MSRV 1.99.1.

| Slice | Status | Evidence and next decision |
| --- | --- | --- |
| S00, S02 | Accepted within scope | The [reference review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s00/review-2026-12-15/ACCEPTANCE.md) and [codec review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s02/ACCEPTANCE.md) define the accepted scope. |
| S01 | Reopened | Review [Q046 resource reporting](technitiumdns-rs/Technitium-Material-Improvements.md#resource-reports), including unmeasured owners, iterative retries and shutdown. |
| S03 | Reopened | Q045 still needs measured decision coverage and slice review after the [two-interface UDP comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/Q045-REVIEW-HANDOFF.md). |
| S04 | Reopened | Review [Q047 feed edits during refresh](technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh) and the rules retained after failure. |
| S05, S06 | Open | Repeat [integrated resolver and authority checks](technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff). Review stale answers, forwarding, ECS and validation alongside [Q048 views and Q049 publication](technitiumdns-rs/Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions). |
| S07–S15 | Planned | Start [updates and transfers](technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery) after S05 and S06 acceptance. Q040 signed-denial review belongs to S10. |

## Verification status

At `962488e0`, [28 of 29 campaigns](technitiumdns-rs/Technitium-Material-Improvements.md#campaign-freshness) had changed inputs. The [full replay at `915bc8ff`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) passed Q042 shared-host diagnostics. Of the remaining campaigns, 26 rejected earlier source versions, one needs 42 S05 checks repeated and one lacks deployment inputs.

Q046 runs separately. The [paired captures at `6aea7979`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/q046-ownership-follow-up.md#current-candidate-replay-at-6aea7979) matched all 13 mapped fields. The comparator rejected 27 candidate and 14 original controls. Process-wide descriptor samples fall outside those fields. Independent review remains open.

The [behaviour register](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) has 22 resolved and 27 open questions. The [deviation register](technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv) tracks 111 differences and their individual dispositions. The [61 decision areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) guide [structural coverage review](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md).

## Check this branch

Run the offline [S09 API checks](technitiumdns-rs/Technitium-Rust-API-Checks.md#offline-drift-check) and inspect the first open gate from the repository root.

```sh
python3 -B tools/check_api_plan.py
python3 -B .agents/skills/technitium-rust-migration/scripts/inspect_plan.py --root .
```

The [comparative matrix](technitiumdns-rs/Technitium-Comparative-Matrix.md) links 72 tasks to the [improvement ledger](technitiumdns-rs/Technitium-Material-Improvements.md#exhaustive-comparative-matrix-recommendation-ledger). MI-073 tracks resource reporting separately.
