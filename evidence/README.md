# Verification evidence

Start with the [slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
and [behaviour questions](../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv).
A report describes the source, inputs, build and schedule it names. Some
archived filenames contain `current`. Use the source checks below to determine
which reports still apply to the checked-out runtime.

## Current runtime qualification

The [validation lifetime correction](s05/denial-corpus-647fc959/README.md)
at `647fc959` reopened runtime qualification. At `867d4f8b`, four of 18
registered campaigns passed: the [integrated forwarding replay](s05/integrated-forwarder-d91aae8d/README.md)
and the [three transport harnesses](s03/receive-harness-d91aae8d/README.md).
The full verifier at `07908f32` passed Q045 and forwarding, then stopped at
the S03 transport inventory. Fourteen campaigns still need fresh evidence: the nine
resolver/authority campaigns and five S03 inventory, mapping, admission,
listener-socket and HTTP checks. Thirteen fail runtime binding; client
admission fails its source check.

Three of 33 later S05 checks passed separately on the corrected runtime: the
[ordinary denial and lifetime replays](s05/denial-corpus-647fc959/README.md)
and [original waiter continuations](s05/original-waiter-lifecycle/README.md).
The remaining 30 reject earlier runtime evidence.

The five S03 checks and S04 feed evidence were refreshed against source
`13a8b0b8`; focused checks and the 1,288-test full verifier passed on the
`45e0ce2d` candidate. The `647fc959` runtime change made those reports
historical. The current full verifier fails at the old S03 inventory's runtime
binding. The S03 cohort retains zero pair credit and an unset
critical denominator.

The VM108 mixed-TTL replay at `608c18b5` is also historical. The
[current-source checker](../tools/reference/verify_vm108_cache.py) rejects its
recorded full-runtime binding at `07908f32`; the cache and resource results
remain specific to the recorded build pending a current-runtime replay.

At `07908f32`, the campaign freshness report marks 15 of 18 campaigns for
requalification and three unchanged. The extra path-level flag is the
integrated-forwarder campaign: seven changed checker files are under its broad
`tools/reference` input. Its [individual checker](../tools/reference/verify_integrated_forwarder.py)
passes at `07908f32`; the freshness report tracks changed inputs and does not
replace that result.

## Requalification after the ECS fix

At the `30517c65` snapshot, all 17 registered campaigns passed their
individual checks: the registry tracked fifteen shared campaigns and two
standalone harnesses. The current registry has 18 campaigns; each capture
retains its producer identity.
[Additional S05 replays](s05/RUNTIME-REPLAY-06127C1F.md) cover stale
referrals, ECS, iterative negative responses and DNSSEC peers. The
[adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md) remains open.

Both [DNSCrypt release profiles](dnscrypt/REVIEW.md#decision-replay-at-30517c65)
passed clean replay and source checks. The [full verifier](../tools/reference/verify_evidence.py)
initially rejected the older default-feature cache schedules. With the
[default-feature](s05/cache-default-06127c1f/README.md) and
[signed UDP](s05/cache-signed-06127c1f/README.md) replays it passed the
cache checks and stopped at the historical VM108 mixed-TTL report.
Use `d0ce118c` to replay the checks on the matching runtime. The 17
registered checks covered only part of the integrated evidence.

## Source checks at `3500eb13`

The [input report](../tools/reference/evidence_freshness.py) flagged 15 of
17 [registered campaigns](campaign-inputs.json) against the older
`f698fba4` and `a3b4dec1` baselines. Only the [UDP receive](s03/receive-harness-1e53ee8f/README.md)
and [egress/TLS](s03/release-harness-06127c1f/README.md) harnesses had
unchanged inputs. The report compares paths and cannot establish whether
a later capture passed.

The [integrated verifier](../tools/reference/verify_evidence.py) checked
both [Q045 comparisons](s03/Q045-REVIEW-HANDOFF.md), the [integrated forwarder](s05/integrated-forwarder-06127c1f/README.md),
the [transport inventory and profiles](s03/current-refresh-06127c1f/README.md),
both harnesses and the [nine resolver and authority campaigns](s05/RESOLVER-REPLAY-74d2b654.md).
These replays used the corrected ECS runtime.

The verifier then stopped at the [S04 policy decisions](../tools/reference/verify_policy_decisions.py).
All four [decision records](s04/current/) bind an older `Cargo.lock`.
The [CNAME guard](s04/current/cname-guard-decisions.json) also binds a changed
`crates/tdns-engine/src/lib.rs`. Later checks did not run in that invocation.
The [subsequent policy and feed replay](s04/policy-accf4b56/README.md)
passed 13 policy pairs and four release feed pairs on matching inputs.
Both [DNSCrypt profiles](dnscrypt/DECISIONS.md) failed their separate
input freshness check.

See the [shared replay plan](s05/EVIDENCE-SYNERGIES.md#shared-setup-for-the-next-replay)
for work that can reuse the same setup across slices.
The [S00–S04 revalidation](S00-S04-REVALIDATION.md) and
[S03 operational follow-up](s03/OPERATIONAL-FOLLOWUP-2026-12-24.md)
describe earlier builds.

## Review by scope

| Scope | Entry point | Review status |
| --- | --- | --- |
| S00 | [Reference and TTL](s00/review-2026-12-15/ACCEPTANCE.md) | Accepted for the recorded scope. |
| S01 | [Workspace review](s01/REVIEW.md), [resource reporting v2](material-improvements/README.md#consolidated-resource-reporting-at-909a835d) | Reopened for Q046. Original telemetry and independent review remain open. |
| S02 | [Codecs](s02/ACCEPTANCE.md) | Accepted for the recorded scope. |
| S03 | [Transport review](s03/EXIT.md), [Q045 handoff](s03/Q045-REVIEW-HANDOFF.md), [13a8b0b8 source cohort](s03/current-refresh-13a8b0b8/README.md) | Open. The five refreshed checks are historical after the `647fc959` runtime change; current freshness checks reject that older runtime. Pair credit remains zero, independent review and Q045 remain open, and the release MC/DC denominator is unset. |
| S04 | [Policy review](s04/REVIEW-02.md), [feed publication](s04/FEED-PUBLICATION.md), [13a8b0b8 feed cohort](s04/feed-status/README.md) | Open. The feed cohort is historical after the `647fc959` runtime change; current freshness checks reject its older binding. Q047 and the internal per-feed clock remain open. |
| S05 | [Historical reviews](s05/EXIT.md#additional-historical-records), [resolver replay](s05/RESOLVER-REPLAY-57dc821a.md), [stale refresh](material-improvements/README.md#ecs-stale-refresh-at-79e55d3b), [DNSSEC](s05/PQ-DNSSEC-READINESS.md) | Open. The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) separates missing evidence from independent decisions. |
| S06 | [Authority review](s06/EXIT.md), [routing and referrals](s06/native-integration-57dc821a/report.json) | Open for integration, authority views (Q048) and online publication (Q049). Earlier acceptance covers the original subset. |
| S07 | [UPDATE permissions](s07/UPDATE-PERMISSION.md), [zone transfers](s07/ZONE-TRANSFER.md) | Partial original-server observations. Q038 remains open. |
| S15 | [Warm-cache peer checks](s15/WARM-CACHE-PEER.md), [VM108 mixed-TTL replay](s15/vm108-cache-608c18b5/README.md) | The VM108 report is historical and fails current full-runtime binding. Re-run before current-source qualification; Q042 and release qualification remain open. |
| Optional DNSCrypt | [Review](dnscrypt/REVIEW.md), [decision records](dnscrypt/DECISIONS.md) | Separate feature configuration. Independent review remains open. |

The [UDP reply trials](s03/udp-reply-evaluation/README.md) and
[concurrent receive trials](s03/udp-reply-evaluation/CONCURRENT.md) support
retaining the existing daemon path. For Q027 and Q043, see the [scoped denial history](s05/RESOLVER-STALE-ZERO-DENIAL.md)
and [IPv6 encrypted denials](s05/ipv6-encrypted-zero-denial/README.md).
For Q043, the [S05 campaign summary](s05/EVIDENCE-SYNERGIES.md) links the
route and cache checks, including [source-zero coexistence and independent
expiry across views](s05/source-zero-views/README.md). The adjudication
queue tracks remaining evidence separately from reviewer decisions.

## Offline verification

Run the checks separately from the root of a clean checkout with full Git
history. The [reference checker tests](s03/EVIDENCE-QUALIFICATION.md) exercise
both archived reports and rejection of changed inputs. Passing those tests
does not qualify the current runtime. Omit `--committed-only` to include
local changes. The input report identifies affected campaigns. Each campaign
checker verifies the observations and their source bindings.

```sh
python3 -B tools/reference/evidence_freshness.py --committed-only
PYTHONPATH=tools/reference python3 -B -m unittest discover -s tools/reference
python3 -B tools/reference/verify_s03_receive_harness.py
python3 -B tools/reference/verify_integrated_forwarder.py
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
python3 -B tools/reference/verify_evidence.py
```

The [verifier](../tools/reference/verify_evidence.py) checks historical
records against their captured revisions and selected replays against the
checked-out sources. It also checks the [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
A successful check leaves independent review and slice acceptance separate.

For new captures follow the [reference guide](../tools/reference/README.md)
and [verification protocol](../technitiumdns-rs/Technitium-Rust-Architecture.md#6-behavioural-verification).
Keep raw traces, binaries and private configuration outside Git. Preserve
frozen original expectations and publish reviewed synthetic reports in a
new revision-specific location.
