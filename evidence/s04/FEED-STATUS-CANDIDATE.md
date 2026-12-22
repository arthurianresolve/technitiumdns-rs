# S04-LISTS-001 feed status candidate

This candidate is based on `227693e6eb3e798c82a912b3da2bb4a19457867b`. Its implementation is commit `9e1a641` and its latest candidate replay source is `f6897816d3a06a0ceb04c12195670e1df2a0b302`. It adds a per-feed operator diagnostic with the last fetch attempt, last successful publication, active content digest, and whether directory sync is pending. Fetch attempt time is process-local and absent after restart until another fetch finishes. Publication time and digest come from the retained cache file and are restored after restart. A failed, rejected, empty, or unchanged fetch does not claim a new publication. After a directory sync failure, the active digest remains visible, publication time is withheld, and pending sync is explicit until durability is confirmed.

The original Q022 reference establishes rule, cache, HTTP, and restart outcomes for `S04-LISTS-001` in [REVIEW-02.md](REVIEW-02.md#q022-retention). The [Q022 check-time review](REVIEW-02.md#q022-check-time) and [external timing capture](CHECK-TIME.md) lack a direct internal per-feed check clock. The pinned Core and Advanced Blocking source exposes aggregate check fields, but no per-feed check field. This diagnostic is a candidate-only operational improvement; per-feed clock parity remains **unverified**. No Rust timestamp is used as the expected original result.

The implementation is in `crates/tdns-policy/src/refresh.rs`, `crates/tdns-engine/src/feeds.rs`, and `crates/tdnsd/src/blocking.rs`. The synthetic two-feed HTTP regression in `crates/tdns-engine/tests/feed_refresh.rs` checks status after success, HTTP failure, unusable content, 304, and a fresh-process restart. The directory sync failure unit test in `crates/tdns-policy/src/refresh.rs` checks unconfirmed publication state and recovery. These tests retain the existing rule assertions. S04 remains accepted for its recorded scope under [REVIEW-02.md](REVIEW-02.md). This candidate adds a diagnostic outside that scope; its deviation review is pending and does not reopen S04 acceptance.

The focused checks passed on Rust 1.99.1:

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --locked -p tdns-engine --test feed_refresh
cargo +1.99.1 test --locked -p tdns-policy failed_directory_sync_keeps_the_renamed_feed_visible_and_retries_durability
cargo +1.99.1 check --locked -p tdnsd
```

## S05 source-bound candidate replay

After rebasing onto `227693e`, the S05 native zero-denial replay ran twice in fresh isolated namespaces on source `f689781`. It compared ten client queries and eight peer reply hashes and rejected all nine mutation controls. It reproduced the established client TTL, ECS source, and outbound DO differences. The daemon SHA-256 was `e6f52e4cd748c392b31229740bd43c25abbf4a0bf75780d9a878ffc8b8e228f9`.

The exported reports and raw bundle are in the ignored `.reference/native-ecs-zero-denial-runs/export.feedstatus-227693e` directory in the feed-status worktree. Export and `--verify-export` passed. The typed reports and comparison are now versioned in `evidence/s05/resolver-ecs-zero-denial-native-current-f689781/` for the verifier refresh; the raw traces remain outside Git.

The S05 verifier keeps `63f278f` as historical evidence and uses `f689781` for the current source-bound wire pair. This refresh checks provenance, typed outcomes, packet bindings, and comparator controls. It does not approve any deviation or extend S05 acceptance; independent review and integrated gates remain open.

Candidate review status: pending independent review and any later S09 concurrent feed-edit replay. S04 acceptance remains unchanged. Recheck if the source audit changes the feed source interpretation or direct original per-feed clock evidence becomes available.

The later [Q022 check-time scope review](CHECK-TIME-SCOPE.md) excludes an
unavailable internal per-feed original clock from S04 parity. This diagnostic
remains an intentional Rust-only improvement with independent review pending.
