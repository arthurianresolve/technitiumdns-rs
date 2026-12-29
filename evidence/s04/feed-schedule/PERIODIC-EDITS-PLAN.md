# Q047 held periodic requests — prospective qualification

This work covers `S04-LISTS-001`: a real original periodic request stays held
across a parser role change, parser ABA, disable, enable ABA or identical
settings. The existing plain hourly baselines and startup/edit-triggered
observations remain frozen. No new periodic-edit execution is claimed here.

The [new collector](../../../tools/reference/capture_feed_periodic_edits.py)
uses the unchanged FeedPeriodic host and its real one-hour setting. It first
accepts OLD from the real startup timer, waits for the recurring timer without
calling force refresh, observes OLD while holding that periodic response,
applies the selected edits, completes any edit-triggered CURRENT response,
then releases the older OBSOLETE response. It finally restores CURRENT and
checks cache/validator recovery through a fresh original process. A separate
canary stays enabled throughout. All original assemblies remain pinned.

The [expectation model](../../../tools/reference/compare_feed_periodic_edits.py)
is committed before new observations. Its post-edit hypotheses come from the
frozen manual/automatic overlap corpus; real periodic execution must requalify
them. A discrepancy remains a finding with its normalized progress file and
failure log. Neither the original expectation nor the Rust policy may be
silently changed to make the comparison pass.

Before the expensive trials, run every mode twice with `--trigger manual-control`
using the same collector, host, response payloads, settings and observer. This
explicit control calls force refresh for the held request. It has no hourly
credit. Its results qualify the observer and compare against the existing
manual-overlap observations. Shortened clocks or modified timers are not used.
Then freeze the producer and start two real periodic observations per mode in
separate loopback-only namespaces: ten observations, twenty original processes
including warm restart. The independent model must reject manual controls as
periodic evidence. Save complete source/executable identities, assembly
substitution rejection, elapsed/UTC observations, per-source HTTP sequence,
cache hashes, membership, readback counts and process identities.

The collector writes normalized incomplete checkpoints before long waits and
at each subsequent readback. A failed trial must retain its first discrepancy;
a controller must not restart merely because a wait or observation times out.
Only normalized synthetic observations may be published. Private state contains
credentials and remains outside Git. Existing retained binaries avoid another
build on the nearly full filesystem; concurrent reference instances must fit
the available memory and disk.

Rust queued-refresh/generation regressions are a separate comparison. The Rust
daemon has no equivalent hot settings API in this slice. These original
observations cannot establish live API, daemon scheduler or S09 transaction
parity, measured structural coverage, independent disposition or S04 acceptance.
