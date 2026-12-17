# S05 explicit-peer cache admission review

`S05-CACHE-ADMISSION-001` is a candidate-only regression for the explicit-peer
answer cache. The pinned Technitium server has not yet been observed with a
full live cache under this workload. This change therefore makes no parity
claim. It also does not close Q025, Q043 or the reopened integrated S05 gate.

## Reproduction and correction

On `dev` at `97fa2cb`, the focused `tdns-cache` test was changed to require a
fifth live view answer to enter a four-entry cache. The first run failed at
`cache.insert(key(5), ...)`: the previous code rejected every new live answer
until an entry expired. The earlier test required that rejection.

The cache now retains one insertion-order index and two deadline indexes per
entry. At capacity, the resolver first reclaims eligible stale entries. The
cache then evicts the oldest retained entry until the new answer fits. An
answer larger than the
entire byte budget leaves existing entries intact. Expiry and reclamation pop
due entries from their indexes instead of scanning the whole map. Replacement,
scope invalidation and key removal update every index and byte counter.
Shared `Arc` keys avoid copying a DNS question into each index. The standard
library `HashMap` keeps its randomized hasher. The cache's byte budget includes
estimated index metadata, but remains an estimate rather than process RSS.

The unit regressions check live-view eviction, byte-pressure eviction,
oversized rejection, replacement, overlap invalidation, stale reclamation,
accounting and ECS precedence. The loopback resolver test checks that a warm
answer requires no peer request, a different cold name is admitted at a
one-entry limit, and the evicted name reaches the peer again.

The first workspace run failed the existing
`stale_multi_target_route_and_peer_share_one_cache_entry_limit` test at its
final warm lookup with `ClientWaitTimedOut`. Its previous assertion required
the old route answer to remain cached after a newer direct-peer answer was
published at a one-entry limit. The corrected test now observes both route
peer requests after that eviction, supplies a controlled replacement answer,
and checks that a following route lookup is warm. The focused rerun passed.

## Verification

All commands use Rust 1.99.1 and the locked offline dependency graph.

```sh
cargo +1.99.1 test --locked --offline -p tdns-cache
cargo +1.99.1 test --locked --offline -p tdns-resolver --test cache_admission
cargo +1.99.1 test --locked --offline -p tdns-resolver --test multi_target stale_multi_target_route_and_peer_share_one_cache_entry_limit
cargo +1.99.1 clippy --locked --offline -p tdns-cache --all-targets -- -D warnings
cargo +1.99.1 clippy --locked --offline -p tdns-resolver --all-targets -- -D warnings
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 clippy --workspace --all-targets --locked --offline --features tdnsd/dnscrypt -- -D warnings
python3 tools/check_api_plan.py
```

The corrected cache suite passed 20 tests. The loopback admission test passed
with peer request counts `1, 1, 2, 2, 3` and one retained cache entry after
each query. Both focused Clippy runs passed. These checks do not establish
dedicated-host throughput, memory RSS, or a pinned-reference eviction policy.
The first corrected full default workspace run passed 448 tests, with 11
existing ignored specialist probes. The DNSCrypt-enabled workspace passed
453 tests with the same 11 ignored probes. The locked MSRV build, workspace
Clippy in both configurations, formatting and the API plan checker passed.
Those full suites ran before a final defensive check that prevents an internal
deadline-index mismatch from looping under the cache lock. After that check,
the 20 cache tests, 11 focused resolver integration tests, optional-feature
workspace Clippy and formatting passed.
The API checker reported 287 consistent pairs and skipped the optional client
source and upstream server comparisons because neither path was supplied.
`Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.

Before integrated S05 acceptance, capture the pinned full-cache behavior,
repeat this workload against the daemon, review any compatibility deviation,
and measure cold churn and warm-hit latency at the production target size.
