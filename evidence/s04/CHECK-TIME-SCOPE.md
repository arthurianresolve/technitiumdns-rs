# Q022 check-time scope review

Codex reviewed the pinned Core and Advanced Blocking feed paths on
22 December 2026 for `S04-LISTS-001`. This is an implementation-side scope
decision. The [paired timing capture](CHECK-TIME.md) and
[Q022 retention review](REVIEW-02.md#q022-retention) supply the observations.

The original Core exposes one `BlockListLastUpdatedOn` value. Advanced Blocking
uses one `_blockListUrlLastUpdatedOn` value and each list's `LastModified`, which
represents a file or HTTP validator time. Neither scoped implementation exposes
an internal check clock for each feed. A per-feed internal timestamp cannot
therefore be compared as an original-server state assertion in S04.

The observable S04 check-time contract is the feed's HTTP activity within the
declared action and quiet windows, the aggregate Core check clock where exposed,
and the resulting validator, file, rule membership, answer and restart state.
Two independent paired captures each recorded 42 stage windows and 57 HTTP
exchanges. The shortest measured quiet interval was 148.3568 ms against a
140 ms minimum. A positive peer control preceded the measured zero-request
restart windows. The comparator rejected a shifted request, a missing timing
event, an impossible response order and reused process identities. Both runs
retained all 42 frozen membership and cache states.

This closes the proposed **internal per-feed clock parity assertion** for the
S04 scope as inapplicable. It does not convert an unobserved internal value to
a measured zero. The [Rust per-feed status candidate](FEED-STATUS-CANDIDATE.md)
is an intentional operator diagnostic. Its separate
[`S04-FEED-STATUS` deviation](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
remains pending independent review. S09 still owes the concurrent edit and
refresh rerun under `S04-LISTS-001`. If a later pinned reference exposes a
per-feed check clock, reopen this scope decision and capture both references
before comparing Rust.
