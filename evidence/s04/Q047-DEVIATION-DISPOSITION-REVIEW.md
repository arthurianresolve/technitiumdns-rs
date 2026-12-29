# Q047 feed configuration generation review

**Candidate reviewed:** `d0483cb98b6dc5c84b27065e5345bb06a9421dbe`

**Independent review:** read-only Codex subagent review against that revision
**Disposition:** approve the measured manual URL edit schedules only. Keep the
full `S04-FEED-CONFIG-GENERATION` deviation and Q047 open.

## Reviewed behavior

The paired manual-refresh observations establish two schedules:

- With A held during A-to-B-to-A edits, pinned Technitium publishes the late
  A response and uses its validator on the next A request. Rust returns
  `Superseded`, publishes no obsolete rules or digest, and sends no validator
  for that discarded response.
- With A held while B is selected, pinned Technitium keeps the prior A rules
  visible until the response completes, then overwrites A's file with the
  obsolete response. Rust discards the response, keeps the accepted A file,
  and does not publish those rules for B.

The original API capture ran both schedules twice with fresh directories. It
contains eight process runs, 42 settings readbacks, 168 marker checks and
eight offline controls. The capture also rejects substituted Core assemblies.
The Rust regression and implementation at `b8027786` match the reviewed blobs
at this candidate:

| Input | Candidate blob |
| --- | --- |
| `crates/tdns-engine/src/feeds.rs` | `be0b6185889e0f51bb97da66c9fd3f07a2dcbd2b` |
| `crates/tdns-policy/src/refresh.rs` | `4b1d3307d651f768caf6de042c57f39c84001f5c` |
| `crates/tdns-engine/tests/feed_refresh.rs` | `512c5c9a46efc4e664847121b46a73971a1d6eb5` |

The reviewer checked the pinned settings API and block-list manager source
links alongside the capture and Rust generation check. The evidence supports
rejecting an HTTP result whose URL configuration generation became obsolete.
It does not support changing the result back to the pinned server's stale
publication behavior.

## Remaining scope

The parser-change regression starts from an empty cache; the enabled-state
regression runs after publication. Neither holds a response across the change,
and matching original controls are absent. Automatic refresh, group
reassignment, removal, concurrent writers, and durable S09 configuration and
restart reconciliation also remain open. The scoped review therefore does not
approve those cases, close Q047, or accept S04.

Reopen this review if the generation check, per-source cache identity,
publication boundary, original API build, or either collector changes.

Evidence: [URL edits during a held download](FEED-PUBLICATION.md#url-edits-during-a-held-download) ·
[original capture](feed-status/original-url-edits.json) ·
[feed regression](../../crates/tdns-engine/tests/feed_refresh.rs).

## Subsequent evidence awaiting review

The historical findings above describe `d0483cb9`; the independent decision
has not expanded. At `02105809`, the five
[held parser/enable/ABA/no-op regressions](../../crates/tdns-engine/tests/feed_refresh/configuration.rs)
start from accepted rules and cover cache identity, validators and recovery.
The [new original comparison](FEED-PUBLICATION.md#held-parser-and-enabled-state-transitions)
identifies equivalent `!URL` and `#URL` settings with a second active feed,
correcting the earlier missing-control assumption. Ten observations use 20
fresh processes and retain exact original expectations. Their disposition is
**pending independent review**. Automatic refresh, S09 transactions, measured
current structural coverage and slice acceptance remain open. The
[acceptance checklist](ACCEPTANCE-CHECKLIST.md) records those obligations.


At `915023c8`, the separate [automatic-update probe](FEED-PUBLICATION.md#automatic-startup-and-edit-triggered-refreshes)
adds ten observations from another 20 fresh processes. The real startup timer
primes OLD; edit-triggered newer downloads can complete before the held older
body overwrites the original's current file/rules. Rust's queued-refresh
regression exercises all five configurations and verifies serialization plus
generation rejection. This evidence also awaits independent review. Elapsed
periodic expiry and daemon scheduler/API parity remain open. No reviewer has
expanded the historical manual-URL approval.


## Real-hour baseline addendum awaiting review

[Recorded periodic and warm-restart observations](feed-schedule/README.md)
now qualify plain elapsed-hour publication and cache recovery. They do not
include configuration edits across the held periodic request, so that Q047
schedule remains owning work. The original Core aggregate clock reset and
warm automatic 304 are independently recorded. The extra Rust canary request
and historical pre-readiness counting gap remain explicit; four short-control
processes reproduce startup work and receive no hourly credit. These new
observations, clock distinctions and remaining schedule gaps await independent
disposition. No reviewer has expanded the historical manual-URL approval, and
S04 is not accepted by this addendum.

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
