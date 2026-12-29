# S04 feed refresh and publication verification

The [Q047 feed-edit checks](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh)
reopen S04. The [candidate tests](../material-improvements/README.md) hold a
download across URL and parser changes, A-to-B-to-A, and disabling a feed.
They check stale-response rejection, visible rules, active digest, validator,
re-enable recovery and the absence of a peer request while disabled. The
[original API comparison](#url-edits-during-a-held-download) covers manual
URL edits only. The pinned API has no per-feed parser or enabled-state control,
so those two schedules remain candidate-only evidence. Independent review
approves only the measured manual URL schedules; S09 transactions remain open.
See the [scoped Q047 disposition review](Q047-DEVIATION-DISPOSITION-REVIEW.md).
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
[collector](../../tools/reference/replay_interrupted_feed.py) at `b0c51037`
used the stock Rust 1.99.1 fixture-root build from the same commit. It
reproduced the executable digest from `dea8fbe3`. Four schedules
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
concurrent group transactions and removal remain open. The Q047 review is
limited to the two manual URL schedules and does not approve the full deviation.

### Incomplete bodies on the pinned original

The [original API service](feed-status/original-interrupted.json) and Rust
both kept the accepted rules, file digest and HTTP validator when one
declared response byte was missing. Technitium also kept a separate
`.downloading` file after interruption, restart and HTTP 304 in all four
schedules. A later successful HTTP 200 replaced the active file and cleared
the staging path. Rust had no extra file after exit. The observation
concerns the staging path’s presence. It does not establish how many
pending bytes reached disk.

The [collector](../../tools/reference/compare_interrupted_original.py) at
`f2a4c267` reused the [URL edit probe](#url-edits-during-a-held-download) and its
verified executable. It persisted A before a manual refresh and kept A
selected through restart. The peer sent the complete obsolete marker line
and withheld a further byte. Each run checked that the staging path
appeared while the old rules were active and the HTTP connection was open.
The four schedules used 12 processes and 44 management readbacks. Six
controls rejected changed termination, reused processes, replaced cache
bytes, missing staging state, publication of the incomplete body and an
incorrect validator after restart. A repeat produced identical observations
after excluding process IDs.

Each side had two SIGKILL schedules. For the other two schedules, the
original probe closed its command stream and awaited
`DnsWebService.StopAsync`. The Rust daemon received SIGTERM. In the first
two exploratory attempts, SIGTERM alone left the original probe waiting
for a command after eight seconds. Those attempts were discarded. The
original service manager’s SIGTERM handling remains unmeasured.

This comparison covers incomplete-body recovery. Rust additionally used
B between the two A processes and different marker names. The original
used Core list queries and the Rust replay used live DNS packets. The
separate [URL edit trial](#url-edits-during-a-held-download) covers
completed, delayed downloads across edits.

Use the [verification dependencies](../../tools/reference/requirements-verify.txt)
for offline verification. For a fresh capture use unused paths.

```sh
python3 -B tools/reference/replay_interrupted_feed.py
python3 -B tools/reference/compare_interrupted_original.py
python3 -B tools/reference/compare_interrupted_original.py --capture .reference \
  --report .reference/original-interrupted.json
python3 -B tools/reference/native_stock_build.py .reference/feed-stock --target .reference/feed-target
unshare -Urn python3 -B tools/reference/replay_interrupted_feed.py \
  --stock .reference/feed-stock --report .reference/interrupted-refresh.json
```

## URL edits during a held download

For Q047 and MI-063, the [pinned management service](feed-status/original-url-edits.json)
published a delayed download after its URL changed from A to B and back to A.
The [Rust library](../../crates/tdns-engine/src/feeds.rs#L128-L220) returned
`Superseded`. This is a measured difference under
`S04-FEED-CONFIG-GENERATION`. Independent review approves the two manual URL
schedules only; parser and enabled-state held-request behavior remains
unmeasured. The full deviation and Q047 remain open.

The [probe](../../tools/reference/FeedEdits/Program.cs) at `b8027786` ran
Technitium 15.6.2 in a disposable loopback network namespace. It used the
authenticated settings API for URL changes, manual refreshes and readback.
Automatic refresh was disabled throughout. The controlled HTTP peer held
the affected A request open until the service had acknowledged each edit.
Each observation included the current URL, four Core block-list queries,
the per-URL file digests and their Last-Modified times. The peer recorded
the next If-Modified-Since value. Blocking results come from Core's list
manager, without a DNS listener or recursive routing in the comparison.

| Schedule | Pinned Technitium | Rust library |
| --- | --- | --- |
| Start empty, hold A, set B, set A, release A | The obsolete marker became active and its bytes reached A's file. The next A request sent the obsolete response's validator. | No active rules or digest. The next A request sent no validator. |
| Publish old A, hold the next A, set B | The old A marker stayed active while the B setting was visible. | Readers immediately saw no active rules for B. |
| Release the old request while B remains selected | A's file was overwritten with the obsolete response. Neither A marker was active. The first request for B sent no validator. | The delayed response was discarded. Reopening A recovered the old accepted marker. The first request for B sent no validator. |
| Publish a fresh response for the selected URL | A blocked only the current marker or B blocked only the replacement marker. Restart and HTTP 304 retained the selected rules and validator. | Reopening the corresponding cache recovered the same selected marker. The separate [interruption replay](#interrupted-http-refresh-across-restart) covers Rust process restart and HTTP 304. |

The pinned [settings handler](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceSettingsApi.cs#L1548-L1562)
updates the URL list and schedules a configuration save. With automatic
updates disabled, [changing between two nonempty lists](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L519-L539)
retains the active rules. A [completed download](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L611-L675)
replaces the requested URL's file before reloading the currently configured
lists. The Rust writer checks its configuration generation before staging.

The [collector](../../tools/reference/compare_feed_edits.py) ran each
schedule twice with fresh directories. Four schedules and four restarts
produced 42 settings readbacks and 168 recorded marker checks. A second
capture reproduced every field except process IDs. The probe rejected a
substituted Core digest. Eight replay controls rejected reused processes,
assembly drift, lost edits, incorrect publication, wrong validators,
premature rule removal, an unchanged A file and incorrect restart rules.

At `b8027786`, six [Rust feed tests](../../crates/tdns-engine/tests/feed_refresh.rs)
passed on locked offline Rust 1.99.1, including both URL schedules and
the parser change. The seventh entry is the ignored restart helper that
the Q022 loopback test launches in a separate process. The original Core
URL setting has no per-feed parser or enable switch equivalent to the
Rust library controls. Those differences
and automatic refresh remain unqualified. S09 must still check group
membership, removal, concurrent writers and durable configuration changes.

## Candidate parser and enabled-state regressions

The current `feed_refresh` suite adds two independent held-request schedules.
When the parser changes from Core block to Core allow while an old response is
held, the old response returns `Superseded`, leaves the new parser cache empty,
and cannot become active. A fresh request publishes only the allow rule; a
reopened feed recovers that accepted parser-specific cache. When a feed is
disabled during a held refresh, the delayed response is `Superseded`, readers
become unavailable, and a disabled refresh opens no peer connection. Re-enable
restores the last accepted rules and validator; only a subsequent current
response replaces them.

On Rust 1.99.1, the locked offline command below passed **8 tests, 1 ignored**.
These are candidate regressions, not a matched original comparison: the pinned
Technitium management API has no equivalent per-feed parser or enabled-state
setting. Q047 and MI-063 remain partial while group edits, removal, concurrent
writers, durable configuration transactions and independent full-scope review
remain outstanding.

Run the first command for offline verification. Fresh capture requires
the pinned .NET SDK, original sources and S00 binaries in `.reference`.

```sh
python3 -B tools/reference/compare_feed_edits.py
python3 -B tools/reference/compare_feed_edits.py --capture .reference --report .reference/url-edits.json
python3 -B tools/run_workspace_tests.py -- -p tdns-engine --test feed_refresh
```
