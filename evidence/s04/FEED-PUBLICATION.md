# S04 feed refresh and publication verification

The [Q047 feed-edit checks](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh)
reopen S04. The [candidate regressions](../../crates/tdns-engine/tests/feed_refresh/configuration.rs)
start from accepted rules and hold downloads across parser and enable changes,
including A-to-B-to-A and an identical-configuration control. The
[original role and enable observations](#held-parser-and-enabled-state-transitions)
now cover equivalent `!URL` and `#URL` controls with an independent active feed.
The earlier [URL comparison](#url-edits-during-a-held-download) and its
[scoped independent approval](Q047-DEVIATION-DISPOSITION-REVIEW.md) retain their
manual-URL-only scope. The new comparisons await independent review. The [automatic-update probe](#automatic-startup-and-edit-triggered-refreshes) measures startup and edit-triggered overlap; elapsed periodic expiry and S09 transactions remain open.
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
schedules only. Parser and enabled-state observations added below await
independent review. The full deviation and Q047 remain open.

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
the Q022 loopback test launches in a separate process. The separate probe below subsequently identified equivalent role and
enable controls through URL prefixes. Those new comparisons await independent
review. The automatic-update observation below has its own scope. S09 must still check group
membership, removal, concurrent writers and durable configuration changes.

## Held parser and enabled-state transitions

The [frozen original report](feed-status/original-transitions-02105809.json)
contains five schedules, each repeated in a fresh directory and restarted in
a separate process: **10 observations, 20 unique processes, 116 settings
readbacks and 928 blocked/allowed marker-membership checks**. The
[collector](../../tools/reference/capture_feed_transitions.py) and separate
[reference probe](../../tools/reference/FeedTransitions/Program.cs) at
`021058094d9ada8aa2f9fc56bfa298da5554d9fa` use the pinned Technitium 15.6.2
assemblies, SDK 10.0.405, runtime 10.0.16 and en-US culture. The original
automatic refresh is disabled. Credentials stay in private state directories;
the report contains only normalized synthetic observations and provenance.

The original accepts `!URL` for allow-list parsing and `#URL` for a disabled
entry. An always-active canary URL prevents the disabled subject from becoming
an empty list and keeps global blocking enabled. This corrects the earlier
statement that equivalent original controls were unavailable. The probe checks
authenticated settings readback, Core blocked and allowed membership, persisted
file hashes and modification dates, per-source HTTP validators and restart.
It does not compare DNS wire replies.

| Edit while the second response is held | Pinned original after release | Rust library after release |
| --- | --- | --- |
| Block → Allow | Writes the obsolete body and makes it an allow rule. | `Superseded`; the Allow cache remains empty and the prior Block file remains recoverable. |
| Block → Allow → Block | Writes and activates the obsolete Block body. | `Superseded`; retains the accepted Block rules, file and OLD validator. |
| Disable, release, re-enable | Writes the obsolete body while disabled; subject rules disappear and canary remains. Re-enable does not reload immediately with automatic updates disabled. | `Superseded`; no disabled fetch, and re-enable restores accepted rules and the OLD validator. |
| Disable → Enable before release | Writes and activates the obsolete Block body. | `Superseded`; retains the accepted Block rules, file and OLD validator. |
| Identical Block configuration | Publishes the held body; the next request uses its NEW validator. | Same intended publication; the configuration generation remains unchanged. |

Before release, original edits leave the accepted old Block rules visible.
For all five schedules, the original's next subject request sends NEW from
the late body's file. A subsequent current HTTP 200 and a separate process's
HTTP 304 preserve current rules and the validator. The Rust regressions check
304 retention, later 200 publication and reopened parser-specific recovery.
The original and Rust observations are separate entry points and are not a
claim of whole-daemon or API parity.

The [offline verifier](../../tools/reference/verify_feed_transitions.py) pins
the publication bytes, producer sources and each pre-existing frozen observation
hash. Its independent [original expectation model](../../tools/reference/compare_feed_transitions.py)
checks the observed state rather than deriving expectations from Rust.
Fifteen named corruption controls exercise run completeness, isolation,
role/rule/cache/validator changes, canary removal, missing/reused processes,
reference build drift, duplicate variants, HTTP work, no-op publication and
restart state. Seven Python tests check these controls, producer and publication
drift, source-specific ordering and rejection of substituted Rust outcomes.
Cross-source HTTP arrival order is retained but can vary; order within each
source must match. Intermediate canary files are retained as observations;
only completed `finish`/`settled` snapshots qualify their exact bytes.

A substituted Core manifest was rejected before startup with empty stdout and
`Reference assembly digest mismatch: DnsServerCore` (exit -6). Its retained
stderr digest and all capture execution/log hashes are in the report. Raw
credential-bearing state and exploratory observations remain outside Git.

The five Rust schedules are in
[`feed_refresh/configuration.rs`](../../crates/tdns-engine/tests/feed_refresh/configuration.rs).
The complete suite at `02105809` passed **11 tests, zero failures, one ignored
restart helper** on locked offline Rust 1.99.1; the helper is invoked by the
Q022 test. The consolidated suite and tdns-policy/tdns-transport verification
passed **194 tests, zero failures, ten ignored**. An earlier consolidation run
put a publication helper in the wrong fixture and failed its OLD/NEW validator
assertion. The corrected run is recorded separately as a fixture correction,
with no product-defect claim. The current qualification record links the exact
sources and log digests.

Run from the repository root with the verification requirements installed:

```sh
python3 -B tools/reference/verify_feed_transitions.py
python3 -B -m unittest discover -s tools/reference -p test_compare_feed_transitions.py
python3 -B tools/run_workspace_tests.py -- -p tdns-engine --test feed_refresh
```

Fresh original capture requires a separately built `FeedTransitions.dll`, the
pinned S00 assembly manifests, a disposable loopback network namespace and
unused output/state paths. Run `capture_feed_transitions.py --help` for the
explicit runner, namespace, state and output arguments, and capture each of
`parser`, `parser-aba`, `disabled`, `enabled-aba`, `unchanged` twice. Never replace
the frozen publication with a fresh capture.

The observations await independent disposition. The previous manual URL
approval is unchanged. Q047 and `S04-FEED-CONFIG-GENERATION` remain open for
that review, elapsed periodic expiry and the S09 group/removal/concurrent
writer/durable-configuration transaction. See the [S04 acceptance checklist](ACCEPTANCE-CHECKLIST.md).

## Automatic startup and edit-triggered refreshes

A separate [automatic-update reference probe](../../tools/reference/FeedAutomatic/Program.cs)
and [collector](../../tools/reference/capture_feed_automatic.py) at
`915023c8b3f03a7225579d25c4b577a1c44fb685` keep the update interval enabled
at one hour. The first accepted response comes from the **unmodified real
startup timer**, with no preceding manual refresh or clock manipulation.
The [frozen report](feed-status/original-automatic-915023c8.json) has five
schedules repeated in fresh directories and processes: **10 observations,
20 unique processes, 126 settings readbacks, 1,008 blocked/allowed marker
checks and 100 peer requests**. These processes are distinct from the 20
in the manual-transition report. The initial timer wait is recorded in each
observation and checked against a bounded 4–12 second observation window;
this is an observer control, not a latency or performance qualification.

After the timer publishes OLD, a manual second refresh stays held while the
same parser/enable/ABA/no-op settings are applied. A changed setting starts
an additional forced refresh on the original. The peer completes each newer
edit-triggered body before releasing the older held body. The result is a
measured difference from Rust's per-feed serialization:

| Schedule | Pinned original with automatic updates enabled | Rust library queued refresh |
| --- | --- | --- |
| Block → Allow | The newer current body becomes an Allow rule; the older held body subsequently overwrites the file and becomes the obsolete Allow rule. | The queued refresh opens no early connection. The obsolete response is `Superseded`; the queued request then uses the new parser identity with no validator and publishes current. |
| Block → Allow → Block | Each edit-triggered refresh finishes first, but the older held body later overwrites the newest Block file and rules. | The ABA does not revive the old generation. The queued current request uses the accepted OLD Block validator. |
| Disable until the older response completes | The canary-only forced reload removes subject rules. The held body still writes the obsolete subject file. Re-enable starts a new refresh using NEW from that file. | The old response is `Superseded`; a queued refresh returns `Disabled` without HTTP. Re-enable recovers accepted rules and OLD, then accepts current. |
| Disable → Enable before release | Re-enable's current body becomes active; the held older body subsequently replaces it with obsolete rules. | The held response is `Superseded`; the queued request uses OLD and publishes current. |
| Identical Block settings | Starts no edit-triggered subject refresh. The held body publishes and supplies NEW to the next request. | The generation remains unchanged. The held body legitimately publishes; the queued current refresh uses NEW. |

Every schedule then publishes current and restarts in a fresh original process;
HTTP 304 retains the current file, role and membership. A disabled settings
readback can precede or follow its canary-only background reload. The comparator
permits precisely those two immediate membership states and requires only
canary membership at the following completed `finish`. It never treats that
readback as an atomic configuration transaction. HTTP order is compared within
each source, and completed cache snapshots are compared exactly.

The Rust regression
`s04_lists_001_queued_refresh_uses_the_configuration_after_the_held_response`
executes all five configurations through `ManagedFeed::refresh`. It verifies
serialization while held, generation rejection or valid no-op publication,
current parser-specific validators, disabled peer silence, final current rules
and reopened files. The full feed suite at `915023c8` passed **12 tests, zero
failures, one ignored helper** on locked offline Rust 1.99.1; all-target engine
Clippy and workspace formatting passed. The
[qualification record](feed-status/automatic-qualification-915023c8.json)
binds sources, commands and retained log hashes. After merging incoming `dev` work, the same Rust and Python suites passed at `80336a72` (12 and 15 tests respectively); engine all-target Clippy, formatting and plan/API checks passed. The aggregate passed Q046/Q045, then stopped at stale integrated-forwarder source qualification. Whole-slice acceptance is not established by these focused passes.

The [offline automatic verifier](../../tools/reference/verify_feed_automatic.py)
pins publication bytes, producer/model sources and pre-existing frozen run
hashes. Twelve corruption controls challenge timer identity/window, isolation,
process reuse, newer and late rule publication, cache, enablement, missing or
extra HTTP work, no-op behavior and restart. Eight additional Python tests
exercise those controls, the forty-process combined denominator, precise
disabled-readback bounds, timer priming, validator order and producer/publication
drift. A substituted Core manifest is rejected before startup with empty
stdout; its control/log hashes are retained. The new original expectation model
was committed before the selected repetitions and is independent of Rust.

```sh
python3 -B tools/reference/verify_feed_automatic.py
python3 -B -m unittest discover -s tools/reference -p 'test_compare_feed*.py'
python3 -B tools/run_workspace_tests.py -- -p tdns-engine --test feed_refresh
```

This covers startup and edit-triggered automatic work, not the elapsed one-hour
expiration or fifteen-minute recurring polling interval. The Rust execution
covers the feed library's queued refreshes; daemon timer scheduling and S09 API
transaction parity are not claimed. DNS wire parity, current whole-slice
structural coverage and independent disposition remain open. The previous
manual-URL-only approval is unchanged.


## Real periodic expiry and automatic warm restart

The [real-hour schedule report](feed-schedule/README.md) adds two plain periodic
baselines per implementation. The original uses the unchanged one-hour setting
and fifteen-minute polling timer; Rust runs its configured 3,600-second daemon
schedule. OLD stays active across waiting/held snapshots, CURRENT publishes
after the periodic response, and both restore CURRENT on warm restart.
Original settings/Core and Rust DNS/cache observers are qualified separately;
this is not full DNS wire or hot configuration API parity.

Another four original processes observe aggregate clock reset and its advance
on the automatic warm-start 304. The hourly Rust traces contain an extra canary
304 which the original collector could not locate relative to readiness. The
corrected collector and four short-control Rust processes separately reproduce
a canary request before readiness, then no work during the later observation.
Those controls receive no elapsed-hour credit. Exact source, executable,
process and observation identities remain in the manifest.

The twenty new offline tests preserve these findings and reject changed timing,
publication, cache, validators, clock, assembly/process identity and hidden
startup work. Independent review, a configuration edit spanning a held periodic
request, current whole-slice integration and S09 transaction obligations remain
open. The earlier manual-URL approval is unchanged.

## Original periodic-plus-edit results awaiting review

The [completed real-hour publication](periodic-edits-23cf44db/README.md)
supersedes the earlier missing/running status for original periodic edits.
Ten trials use twenty additional distinct original processes, 726 readbacks
and 100 HTTP requests. All match the model committed before capture, including
late obsolete publication after CURRENT responses, exact validators/cache and
fresh-process restart recovery. Waits are 3,599,998–3,600,011 ms; no clock or
timer was shortened and no trial was restarted. Manual controls remain frozen
and receive no hourly credit.

The missing original observation is closed at the recorded producer scope.
Current Rust daemon scheduler/hot API parity, S09 group/removal/concurrent
writers/durable transactions, structural coverage and independent disposition
remain owning work. No reviewer has expanded the historical manual-URL
approval; Q047 and S04 acceptance remain open.
