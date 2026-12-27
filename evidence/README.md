# Verification evidence

Start with the [slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
and [behaviour questions](../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv).
A report describes the source, inputs, build and schedule it names. Some
archived filenames contain `current`. Use the source checks below to determine
which reports still apply to the checked-out runtime.

## Current runtime qualification

At `51b5e338`, all 18 [registered campaigns](campaign-inputs.json) passed
separately. The [S03 inventory](s03/current-refresh-a7330b6f/README.md)
accounts for all 3,536 branch records. All 58 daemon profiles, 40 separate
[harness profiles](s03/receive-harness-a7330b6f/README.md) and 18 dependent
[feed profiles](s04/feed-status/README.md) replayed. Integrated verification
passed those inventory and daemon checks and the
[nine resolver and authority campaigns](s05/RESOLVER-REPLAY-1024c3eb.md).

The [native resolver replay](s05/NATIVE-REPLAY-A7330B6F.md) passed for zero-cap
and unsolicited ECS, minimized NXDOMAIN and stale referrals. After the
[signature-expiry correction](s05/denial-corpus-8564f04e/README.md), the
[MTL fork replay](s05/pq-dnssec-mtl-forks-48af38e.json) passed all 12 trials.
The [DNSSEC replay](s05/DNSSEC-REPLAY-A7330B6F.md) now covers ZSK and KSK
rollover, all 42 algorithm workloads and 55 policy cases. The
[signed-cache replay](s05/cache-signed-a7330b6f/README.md) passed all five
checks. Integrated verification at `fa53ed8f` then stopped at the
[VM108 pressure trial](s15/vm108-cache-d91aae8d/README.md). Its candidate
predates the signature-expiry correction. The
[VM108 repeat](s15/vm108-cache-a7330b6f/README.md) verified all 557,056
replies. The [signed-route and multi-EDE checks](s05/do-signature/README.md#replay-after-the-signature-expiry-correction)
also passed separately.
The [default cache](s05/cache-default-48af38e9/README.md), [plain retry](s05/plain-retry-cache/README.md)
and [encrypted padding](s05/encrypted-padding/README.md) passed separately.
Three signed schedules exercised 71 of 97 Q040 cases on the corrected runtime.
The [S05 adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
tracks remaining verification and independent decisions. The
[34 additional S05 checks](s05/EVIDENCE-SYNERGIES.md#shared-setup-for-the-next-replay)
can run separately when integrated verification stops early.

At candidate `8eb967d1`, the refreshed [zero-cap](s05/native-zero-coexistence/README.md)
and [signed-zero denial](s05/signed-zero-denial/README.md) reports are bound
to the current `dev` runtime. All 34 later S05 checks pass. The 16 reports
from `d91aae8d` that cover signatures well before expiry are requalified in
the [reply-expiry record](s05/REPLY-EXPIRY-REQUALIFICATION-3D2DF51C.md);
the other checks retain strict current-source binding.

### Last full verification

At `9226f9a0`, all 18 [registered campaigns](campaign-inputs.json)
and all 33 later S05 checks passed separately. The integrated verifier
passed through the S07 transfer checks, including 1,306 reference tests.
The [resolver replay](s05/RUNTIME-REPLAY-D91AAE8D.md),
[ECS route matrix](s05/ECS-ROUTE-REPLAY-D91AAE8D.md) and
[VM108 pressure comparison](s15/vm108-cache-d91aae8d/README.md)
use the runtime after the DNSSEC lifetime correction.
The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
tracks remaining evidence and independent decisions.

The 18 campaigns at that revision covered [integrated forwarding](s05/integrated-forwarder-d91aae8d/README.md),
[nine resolver and authority comparisons](s05/RESOLVER-REPLAY-a0e0db54.md),
[five transport checks](s03/current-refresh-d91aae8d/README.md) and
[three transport harnesses](s03/receive-harness-d91aae8d/README.md).
The [older transport inventory](s03/current-refresh-13a8b0b8/README.md)
and [feed report](s04/feed-status/decisions-13a8b0b8.json) passed on the
`45e0ce2d` candidate. Those reports and the [VM108 cache replay](s15/vm108-cache-608c18b5/README.md)
retain their earlier runtime identities.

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
| S03 | [Transport review](s03/EXIT.md), [Q045 handoff](s03/Q045-REVIEW-HANDOFF.md), [release inventory](s03/current-refresh-a7330b6f/README.md) | Open. Eleven proposed pairs, Q045 and the release MC/DC denominator await review. |
| S04 | [Policy review](s04/REVIEW-02.md), [feed publication](s04/FEED-PUBLICATION.md), [feed replay](s04/feed-status/README.md) | Open. Four proposed pairs, Q047 and the internal per-feed clock still need review or evidence. |
| S05 | [Historical reviews](s05/EXIT.md#additional-historical-records), [resolver replay](s05/RESOLVER-REPLAY-1024c3eb.md), [stale refresh](material-improvements/README.md#ecs-stale-refresh-at-79e55d3b), [DNSSEC](s05/PQ-DNSSEC-READINESS.md) | Open. The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) separates missing evidence from independent decisions. |
| S06 | [Authority review](s06/EXIT.md), [routing and referrals](s06/native-integration-1024c3eb/report.json) | Open for integration, authority views (Q048) and online publication (Q049). Earlier acceptance covers the original subset. |
| S07 | [UPDATE permissions](s07/UPDATE-PERMISSION.md), [zone transfers](s07/ZONE-TRANSFER.md) | Partial original-server observations. Q038 remains open. |
| S15 | [Warm-cache peer checks](s15/WARM-CACHE-PEER.md), [VM108 mixed-TTL replay](s15/vm108-cache-a7330b6f/README.md) | At `a7330b6f`, all 557,056 replies passed. The candidate avoided 512 hot refetches and used more CPU and memory in these runs. Q042 and release qualification remain open. |
| Optional DNSCrypt | [Review](dnscrypt/REVIEW.md), [decision records](dnscrypt/DECISIONS.md) | Both release profiles passed [independent replay](dnscrypt/REVIEW.md#decision-replay-at-bfa32aea) and source checks. Review remains open. |

The [UDP reply trials](s03/udp-reply-evaluation/README.md) and
[concurrent receive trials](s03/udp-reply-evaluation/CONCURRENT.md) support
retaining the existing daemon path. For Q027 and Q043, see the [scoped denial history](s05/RESOLVER-STALE-ZERO-DENIAL.md)
and [IPv6 encrypted denials](s05/ipv6-encrypted-zero-denial/README.md).
For Q043, the [S05 campaign summary](s05/EVIDENCE-SYNERGIES.md) links the
route and cache checks, including [source-zero coexistence and independent
expiry across views](s05/source-zero-views/README.md). The adjudication
queue tracks remaining evidence separately from reviewer decisions.

## Offline verification

Run each command from a clean checkout with full Git history. Omit
`--committed-only` to include local changes. The first command checks the
registered input paths. The second verifies recorded outcomes and runs
the reference tests if it reaches that stage.

```sh
python3 -B tools/reference/evidence_freshness.py --committed-only
python3 -B tools/reference/verify_evidence.py
```

If verification stops early, run only the checks needed for diagnosis.
The following commands also work independently. Running them separately
does not clear an earlier failure.

```sh
python3 -B tools/reference/verify_s03_receive_harness.py
python3 -B tools/reference/verify_integrated_forwarder.py
python3 -B tools/reference/verify_s05_followups.py
PYTHONPATH=tools/reference python3 -B -m unittest discover -s tools/reference
```

Check the optional DNSCrypt configuration separately. The [release replay](dnscrypt/REVIEW.md#decision-replay-at-056dcffc)
requires a separate build.

```sh
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
```

The [reference checker tests](s03/EVIDENCE-QUALIFICATION.md) exercise archived
reports and rejection of changed inputs. Passing these tests alone leaves
runtime qualification open.

The [verifier](../tools/reference/verify_evidence.py) checks historical
records against their captured revisions and selected replays against the
checked-out sources. It also checks the [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
A successful check leaves independent review and slice acceptance separate.

For new captures follow the [reference guide](../tools/reference/README.md)
and [verification protocol](../technitiumdns-rs/Technitium-Rust-Architecture.md#6-behavioural-verification).
Keep raw traces, binaries and private configuration outside Git. Preserve
frozen original expectations and publish reviewed synthetic reports in a
new revision-specific location.
