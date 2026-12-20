# S04-LISTS-001 feed status candidate

This candidate is based on `e393496ced0d5cd749cdb33ae02f4ad12c05b756` and implements at `a9ec5af6aad972fff578878040f4e2bd457cc5bd`. It adds an operator diagnostic for each configured feed. It reports `last_fetch_attempt` separately from `last_successful_publication`, the active content digest, and `publication_pending_sync`. The first value is process-local and absent after restart until a fetch finishes. The publication time and digest come from the retained cache file and are visible after restart. A failed, rejected, empty, or unchanged fetch does not claim a new publication. After a directory sync failure, the active digest remains visible, but publication time is withheld and pending sync is explicit until recovery confirms durability.

The original Q022 reference establishes rule, cache, HTTP and restart outcomes for `S04-LISTS-001` in [REVIEW-02.md](REVIEW-02.md#q022-retention). The [Q022 check-time review](REVIEW-02.md#q022-check-time) and [external timing capture](CHECK-TIME.md) explicitly lack a direct internal per-feed check clock. The pinned Core and Advanced Blocking source exposes aggregate check fields, but not a per-feed check field. Consequently this diagnostic is a candidate-only operational improvement; per-feed clock parity remains **unverified**. No Rust timestamp is used as the expected original result.

The implementation is in `crates/tdns-policy/src/refresh.rs`, `crates/tdns-engine/src/feeds.rs` and `crates/tdnsd/src/blocking.rs`. The existing synthetic two-feed HTTP regression in `crates/tdns-engine/tests/feed_refresh.rs` now checks the status after success, HTTP failure, unusable content, 304, and a fresh-process restart. The directory sync failure unit test in `crates/tdns-policy/src/refresh.rs` checks the unconfirmed publication state and its recovery. The tests retain the existing rule assertions. The diagnostic has not been paired with a live original per-feed clock, and no S04 acceptance conclusion is extended by this candidate.

Reproduce from this branch with:

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --locked -p tdns-engine --test feed_refresh
cargo +1.99.1 test --locked -p tdns-policy failed_directory_sync_keeps_the_renamed_feed_visible_and_retries_durability
cargo +1.99.1 check --locked -p tdnsd
```

Review status: pending independent review and any later S09 feed-edit integration replay. Recheck this record if the source audit changes the source interpretation or a direct original per-feed clock becomes available.

At candidate preparation, the commands above passed: formatting check; three `tdns-engine` feed-refresh tests with the fresh-process probe invoked by the main test (and ignored as a standalone test); the focused `tdns-policy` directory-sync test; and the locked `tdnsd` check, all using Rust 1.99.1. These checks cover the candidate behavior and build, not original per-feed timestamp parity.

The S05 native zero-denial replay has now run twice in fresh isolated namespaces on the clean `a9ec5af` candidate. It compared ten client queries and eight peer reply hashes, rejected all nine mutation controls, and reported the established client TTL, ECS-source and outbound DO differences. The export and raw packet bundle remain under ignored `.reference/native-ecs-zero-denial-runs/export.feedstatus`; the export passed `--verify-export`. The daemon SHA-256 was `f77de04447d4b0b2b0091701a7c79d2f7914926f210cb4e85e8922eae62708a6`.

The whole-repository evidence verifier still stops at the historical `63f278f` current-source pin with `native zero-denial source digest differs: crates/tdns-engine/src/feeds.rs`. Repointing that verifier and publishing this pair touches shared S05 evidence; the source-audit thread is active, so those files remain untouched in this candidate. The independent review and coordinated S05 evidence update are still required before merge. This S04 candidate inherits no S05 acceptance.
