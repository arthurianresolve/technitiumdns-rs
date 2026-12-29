# S04 feed refresh and publication verification

The [Q047 feed-edit checks](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh)
reopen S04. The [candidate tests](../material-improvements/README.md) hold a
download across configuration changes, including A-to-B-to-A. The original
management comparison and S09 transactions remain open. The
[HTTP transport checks](FEED-TRANSPORT.md) and Q022 observations below
cover the downloader and publication path.

The Q022 loopback integration couples the Rust HTTP downloader, per-feed
writer, durable cache and immutable reader snapshots. The reader path never
holds the writer lock while waiting for an HTTP reply or a disk operation.
A writer serializes fetch, ingest and publication for each feed. A different
feed can complete independently. Cancellation before the cache write frees
the writer. Once the blocking disk operation starts, it owns the writer
through publication even if the async caller leaves.

| Observation | Result |
| --- | --- |
| Concurrent feed refresh | A completed a 200 replacement while the separate peer held B's request. B's retained child and shared marker were visible during the overlap. |
| Failed and unusable replies | The peer observed B's old conditional date after a 503 and again after an invalid 200. B kept the same reader snapshot through those attempts and a later 304. |
| Restart | A fresh Rust process opened both accepted files without making a fetch. A had its new marker, B kept the old marker and both still attributed the shared marker. |
| Source or parser edit | Reopening the same slot with a changed URL or parser format yielded an empty reader. Reopening with the original identity restored the accepted rules. Cache filenames contain a digest of the URL and the parser tag. |
| Same-feed retries | Two concurrent requests for one feed arrived with the expected initial and updated validators. Cancelling a third stalled request released the writer for a fourth request, which received 304 and preserved the published rules. |
| Corrupt cache | The loader rejects altered metadata independently of an altered body. A reader keeps its prior snapshot when replacement fails before rename. |
| Directory sync failure after rename | Reopening the cache and reading the active subscription both show the new generation. The refresh reports the sync error and retries the directory sync before staging another replacement. A successful retry preserves the same file and rules. |

The first parallel test execution exposed two scratch directories named from
the same wall-clock reading. It failed before sending its HTTP request. The
corrected helper reserves a process-scoped sequence with exclusive directory
creation. The corrected same-feed and two-feed scenarios both passed.

A fault injected after rename on `fa6b389` left the active rules and HTTP
validator on the old generation while reopening the file exposed the new
generation. The regression injects the directory sync error at the same
boundary and checks both views. The writer holds the directory handle until
sync succeeds. A second failed sync prevents another replacement, and an
ordinary 304 can complete the sync without rewriting the cache. An isolated
HTTP replay with the same injected error also confirmed that subscribers
receive the renamed rules and the next request uses the new validator.
The subscription test checks that repeated errors do not notify readers
again when the snapshot has not changed. Directory sync errors remain
refresh failures. The new rules are already visible after rename, and
their survival across a crash remains uncertain until the directory sync
succeeds.

The [cache matrix](LIST-CACHE.md) independently replays all 42 pinned states
through the real Rust cache using typed fetch outcomes. The loopback integration
covers the core feed path. The [Q022 review](LIST-REFRESH.md#q022-review)
covers live core reports and Advanced Blocking groups on DNS listeners.
The [S04-LISTS critical
decision inventory](../../technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv)
includes HTTP status and size limits, prior-file recovery, usable-rule checks,
unchanged-body handling, durable replacement and publication. Compiler
condition attribution and the release denominator remain unmeasured.

```sh
cargo +1.99.1 test -p tdns-policy -p tdns-engine --locked --offline
cargo +1.99.1 test -p tdns-policy --lib --locked --offline failed_directory_sync
cargo +1.99.1 test -p tdns-engine --lib --locked --offline refresh_error_shares_changed_rules
cargo +1.99.1 test -p tdns-engine --test feed_refresh --locked --offline
cargo +1.99.1 test -p tdns-transport --test feed --locked --offline
cargo +1.99.1 audit --deny warnings
```

## Interrupted HTTP refresh across restart

The [MI-063 replay](feed-status/interrupted-refresh.json) covers the
restart part of `S04-LISTS-001` under Q047. The
[collector](../../tools/reference/replay_interrupted_feed.py) at `8af3c5ec`
used the stock Rust 1.99.1 fixture-root build at `dea8fbe3`. Four schedules
ran in a disposable loopback namespace. Each used a fresh directory, a
controlled HTTP peer, three successive daemon processes and the same feed
ID. Two schedules used SIGTERM and two used SIGKILL during the second A
download. The daemons had no resolver, so an unblocked marker returned
REFUSED and a blocked marker returned NXDOMAIN.

| Phase | DNS and HTTP observations |
| --- | --- |
| A, first HTTP 200 | No validator on the first request. A blocked only the alpha marker after publication. |
| A, interrupted HTTP 200 | The request carried A's original validator. The peer sent a complete new marker line but withheld one declared body byte through process exit. Alpha stayed blocked and the new marker stayed unblocked. The recorded file digest survived both termination modes. |
| B, same feed ID and new URL | No A validator or rules appeared before the B response. B's HTTP 200 blocked only bravo. A's file was unchanged and a separate B file appeared. |
| Return to A | Before the HTTP response, the daemon restored A's digest, publication time and alpha rule with no completed fetch recorded. It sent the original A validator. HTTP 304 retained the publication time, both files and the active rules. |

All 84 marker replies across 12 processes matched. The held HTTP connection
was still open immediately before termination. This measures interruption
before publication. Crash durability between rename and directory sync,
concurrent group transactions, removal, the original management workflow
and independent review remain open.

Use the [verification dependencies](../../tools/reference/requirements-verify.txt)
for offline verification. For a fresh capture use unused paths.

```sh
python3 -B tools/reference/replay_interrupted_feed.py
python3 -B tools/reference/native_stock_build.py .reference/feed-stock --target .reference/feed-target
unshare -Urn python3 -B tools/reference/replay_interrupted_feed.py \
  --stock .reference/feed-stock --report .reference/interrupted-refresh.json
```
