# S04 acceptance checklist — pending review

S04 remains **open** under the current [slice plan](../../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates).
This checklist does not supersede the [historical functional acceptance](EXIT.md)
or enlarge the [manual URL deviation approval](Q047-DEVIATION-DISPOSITION-REVIEW.md).
The implementation owner is responsible for current replays; the independent
reviewer and acceptance decision are **not assigned or recorded**.

## Identity and reproduction

The new Q047 original observations were captured from producer
`021058094d9ada8aa2f9fc56bfa298da5554d9fa` using the pinned original
assemblies in the S00 manifest. The
[frozen report](feed-status/original-transitions-02105809.json) carries exact
reference, producer, executable, execution, frozen-observation and log hashes.
Its SDK is 10.0.405, runtime 10.0.16 and culture en-US. All peers and inputs
are synthetic, isolated and development-only. Credentials and raw state remain
outside Git.

The manual-transition Rust feed suite was rerun on merged source
`3e9f93c2f13bc6a1779fb0f1145f1a47684b4842` with default engine features,
Rust 1.99.1 and target `x86_64-unknown-linux-gnu`: 11 passed, zero failed,
one ignored restart helper. The Q022 parent test invokes the helper separately.
The [qualification record](feed-status/transitions-qualification-3e9f93c2.json)
records lockfile/source/log identities, commands and scope limits. The subsequent [automatic-update qualification](feed-status/automatic-qualification-915023c8.json) records the source at `915023c8`, 12 passing Rust tests and the independent timer-enabled original repetitions. Both new observation sets await independent review. The same record includes a merged-source recheck at `80336a72`: 12 Rust tests and 15 Python tests passed, with engine all-target Clippy, formatting and plan/API checks. The aggregate passed Q046/Q045 and stopped at stale integrated-forwarder source qualification; all 32 campaign input baselines still require requalification, with no missing inputs.

## Exit criteria

| Criterion from the slice plan | Evidence and remaining work |
| --- | --- |
| Synthetic configuration; overlapping IPv4/IPv6 groups; listener port/address precedence | Historical [selector](ADVANCED-SELECT.md) and [functional review](EXIT.md). Requalify applicable current runtime and integrated native authority inputs before claiming current acceptance. |
| Allow/block and CNAME policy | Historical [Core wire](CORE-WIRE.md), [Advanced daemon](ADVANCED-DAEMON.md), [regex](ADVANCED-REGEX-REFERENCE.md) and [CNAME](CNAME-POLICY.md) evidence. Current whole-slice integration is not supplied by the feed-only run. |
| Q033 domain precedence fixtures | [Forwarding review](ADVANCED-FORWARDING.md), [precedence](FORWARDING-DECISIONS.md), [endpoint replay](ADGUARD-UPSTREAM.md). Q033 remains an S05/S06 handoff; new native FIN findings retain their separate source scopes. |
| Q022 r8 per-feed recovery and last-valid policy | Existing [retention review](LIST-REFRESH.md#q022-review), [publication](FEED-PUBLICATION.md), [clock scope](CHECK-TIME.md) and [review addendum](REVIEW-02.md). Internal original per-feed check clocks remain unobserved, distinct from measured fetch work. Q022-CHECK-TIME disposition remains pending. |
| Q023 independent source attribution | Existing [Core report review](CORE-REPORT.md#q023-review); S08 disclosure/redaction rerun remains a later owning obligation. |
| Q024 before/after policy decisions | Existing [configuration impact](CONFIGURATION-IMPACT.md); retain unknown rows whose client/listener inputs were absent. Optional CLI preview does not confer live API parity. |
| Q047 r9 obsolete configuration publication | Two manual URL schedules independently approved. Five new parser/enable/ABA/no-op schedules have original observations and Rust regressions; independent disposition is pending. Ten automatic-update observations from another 20 processes measure the unchanged startup timer and edit-triggered overlap. Rust queued-refresh regressions cover all five configurations. The [real-hour baselines](feed-schedule/README.md) measure plain expiry, publication and restart at recorded producers; separate original warm-start runs measure aggregate-clock reset/automatic 304. The extra Rust canary request and the first collector's pre-readiness counting gap remain explicit. The [original periodic-plus-edit trials](periodic-edits-23cf44db/README.md) now match the precommitted model; current Rust daemon scheduler/API parity and independent disposition remain open. S09 owns group membership, removal, concurrent configuration writers and durable transaction/restart reconciliation. |
| Review differences from last-valid retention | Preserve the deviation register's separate pending statuses, including S04-LAST-VALID, S04-FEED-STATUS and S04-FEED-CONFIG-GENERATION. An offline verifier grants no approval. |
| Critical decisions | Retained profiles and proposed pairs have their recorded build scopes. No current whole-slice release denominator, compiler attribution or independently accepted coverage total is supplied here. |

## Review and handoff

Before a new acceptance decision, obtain independent disposition of the new
Q047 observations and relevant retention/status deviations, review the real-hour baselines and periodic-plus-edit observations, resolve current daemon scheduling gaps, and requalify every affected current runtime/fixture/checker campaign.
The S04 owner must reconcile the current critical-decision inventory; unsupported
sites and missing measurements remain visible. S09 transaction obligations stay
with that slice and require an explicit reviewed disposition of what S04 can
accept beforehand. The reviewer must record the exact candidate, date, scope,
decision, prerequisites and unresolved owning work before the gate changes.

Changes to generation checks, per-parser/source cache identity, publication
boundaries, reference builds, collectors, expected observations or configuration
transactions reopen the affected review. The previous manual-URL approval is
unchanged by the new observations. No fresh acceptance decision is recorded.

```sh
python3 -B tools/reference/verify_feed_transitions.py
python3 -B tools/reference/verify_feed_automatic.py
python3 -B -m unittest discover -s tools/reference -p test_compare_feed_transitions.py
python3 -B tools/run_workspace_tests.py -- -p tdns-engine --test feed_refresh
python3 -B tools/check_migration_plan.py --base 3e9f93c2f13bc6a1779fb0f1145f1a47684b4842
python3 -B tools/reference/evidence_freshness.py
```


## Real-hour baseline qualification

The [new schedule record](feed-schedule/README.md) covers eight original
processes, four real-hour Rust processes and four short observer-control Rust
processes. Short controls receive no hourly credit. Its independent verifier
and twenty rejection/regression tests pass at the recorded producer scopes.
The original aggregate clock is distinct from internal per-feed clocks and
Rust publication time. The frozen hourly collector's broad early-HTTP scope
text is corrected by the documented pre-readiness observation gap.

[Qualification](feed-schedule/qualification-0daf5ba8.json) preserves current
freshness limits. The DoH native FIN campaign has been requalified and its
input baseline advanced after the passing merged replay; 31 other registered
campaigns still need requalification. At that checkpoint, Q046 rejected current applicability first
at `vendor/hickory-resolver/Cargo.toml` after the standalone harness changes.
The later [fresh Q046 pairs](../material-improvements/q046-23cf44db/README.md)
now pass source qualification while preserving that refusal and the prior pair.
No source-scope exception or slice acceptance is inferred from feed-only or
resource-only observations.


The [periodic-edit observer controls](periodic-edit-controls-23cf44db/README.md)
now qualify all five configurations twice against the prior common original
observations. They use 20 fresh original processes and receive no hourly credit.
The [real periodic-edit plan](feed-schedule/PERIODIC-EDITS-PLAN.md) is committed
with the independent model before capture. Its separate long-running trials
remain unqualified until their terminal results are inspected; no acceptance
or deviation status changes because a collector has merely started.

## Completed original periodic-edit observations awaiting disposition

[Ten real-hour trials](periodic-edits-23cf44db/README.md) now finish in twenty
additional distinct original processes. All 726 readbacks and 100 HTTP requests
match the precommitted model; the 136 common-control readbacks match the
separately frozen manual controls, retaining both trigger commands. This
supersedes the earlier running/unqualified status for these original trials.
The original observation gap is closed at its recorded producer scope. Current
Rust daemon/API integration, S09 transactions, structural coverage, independent
deviation disposition and S04 acceptance remain open.
