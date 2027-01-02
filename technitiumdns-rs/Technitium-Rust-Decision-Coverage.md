# Decision coverage for the Technitium Rust port

[Architecture and gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) · [Decision scope](Technitium-Rust-Decision-Scope.tsv) · [TTL inputs](Technitium-Rust-TTL-Inputs.jsonl)

Use the [historical S05 review](../evidence/s05/EXIT.md) and [open resolver checks](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) to identify regression inputs. Vary upstream DO, client DO and validation separately. Record the observed branch for direct child queries. Map the [worker pool](../crates/tdns-resolver/src/pool.rs) to admission, sharing and stale decisions. Trace view selection and validation through the [backend](../crates/tdns-resolver/src/backend.rs) and [reply construction](../crates/tdns-resolver/src/reply.rs). Include the direction of CD cache reuse, rejected refresh retention and final signature lifetime checks. A passing packet replay supplies no independence pair by itself.

**Release MC/DC remains unmeasured.** The [S02 formatter and legacy review](../evidence/s02/ACCEPTANCE.md), [S03 dispatcher and UDP observations](../evidence/s03/DECISIONS.md) and [S04 functional review](../evidence/s04/EXIT.md) record individual builds and their limits. The release inventory and denominator are incomplete. During [S05](../evidence/s05/RESOLVER-SPIKE.md) track cache, worker and validation decisions separately from successful fixture replay.

The [DoQ and native cache trials](../evidence/s03/DOQ-CACHE-RELEASE.md) record per-case branch evaluations for two feature configurations alongside the [`b83dc4c1` default S03 ledger](../evidence/s03/current/README.md). Each report identifies the executable that produced its counts.

Modified condition/decision coverage (MC/DC) asks whether each condition can independently change the result of its decision. Target **100% of in-scope, project-owned critical condition occurrences** for each declared release configuration. Report behavioural parity, standards conformance, structural coverage and performance separately. A pair alone says nothing about whether the resulting DNS answer was correct.

## Scope before measurement

The [hosted DNSCrypt replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52667144981) at `051aa85e` reproduced the [57 protocol and 18 administration sites](../evidence/dnscrypt/decisions.json). Keep [source freshness](Technitium-Rust-DNSCrypt.md#local-branch-integration), event replay and independent MC/DC review separate.

The [historical release record at `0486d568`](https://github.com/arthurianresolve/technitiumdns-rs/blob/0486d568/evidence/dnscrypt/decisions.json) reflects the integrated DoQ and cache changes. The [refresh history](../evidence/dnscrypt/REVIEW.md#decision-record-after-forwarding-and-cache-changes) traces the changes since wildcard UDP. Compared with the [forwarding record at `1a2b87c8`](https://github.com/arthurianresolve/technitiumdns-rs/blob/1a2b87c8ef0d434866f767bb1caf19b033c1d12f/evidence/dnscrypt/decisions.json), both workspace digests changed. Only the administration section changed its decision inputs. Both event digests and all 57 protocol and 18 administration site maps stayed the same. For each [DNSCrypt case](../evidence/dnscrypt/DECISIONS.md), reconcile unmatched conditions, skipped operands and the compiled release configuration before assigning MC/DC credit.

The [scope table](Technitium-Rust-Decision-Scope.tsv) traces responsibilities to audited C# methods or to local evidence and implementation. Run `python3 -B tools/check_migration_plan.py` for the current counts by source. The prefix identifies the responsible slice. Carry earlier cases forward, including S09 restore in S14 interrupted migration. Count each compiled occurrence once even when several areas exercise it.

| Scope | Action |
|---|---|
| `pilot` | Calibrate the method on TTL formatting. Keep these results outside critical totals. |
| `critical` | Find all Rust decisions implementing that responsibility, including those in shared helpers. Link each to its requirements and cases. |
| `review` | At design review, identify any critical decisions in the area. Record remaining boundaries and rationale. An unresolved classification keeps the inventory open. |

Apply the critical scope across every slice, even in areas absent from the table. Include recursion permission, policy precedence, isolation of views and in-flight work, DNSSEC status, update and transfer authorisation, authentication, privileged writes and migration. Exercise third-party behaviour through its adapter and include the project's own checks. Keep dependency internals outside the project total.

Before viewing coverage results, review the actual Rust code for the selected target and features.

1. Assign each decision a stable ID and version its source location, enclosing symbol and ordered expression. Include Boolean values returned, assigned or passed to another function. Keep repeated operands distinct. Count one condition occurrence per compiled decision and configuration. Track callers separately so that several callers of a shared helper do not multiply its obligations.
2. Number conditions in evaluation order. Record negation, nesting, short-circuit edges and possible outcomes. Start with Boolean values, comparisons, `!`, `&&` and `||`. For a single condition require both outcomes. Track those singleton decisions separately so that tools omitting them cannot hide gaps.
3. Review patterns, guards, `?`, macros, async code, generics and optimised-away decisions against the available mapping. Record an unsupported or ambiguous site explicitly. Avoid changing working code just to make a measuring tool accept it.
4. Compare the reviewed inventory with the instrumented build in both directions. Resolve every missing, extra or multiply mapped site. A decision hidden by a feature belongs in the relevant configuration. A compiled but unobserved decision remains open.

For S09, use the [API scenarios](Technitium-Rust-API-Checks.md#mandatory-scenarios) to identify decisions about permissions, field presence and default selection. Link the method, path and variant to the observed Rust decision. A pair of HTTP responses alone cannot show which condition changed the decision. Report API compatibility and MC/DC separately.

### Input checks, resource reports and publication

The first two areas below require classification. The remaining three are critical. The [implementation evidence](../evidence/material-improvements/README.md) records functional checks. No independent condition pairs have been accepted for these extensions.

| Area | Decisions to isolate |
|---|---|
| `S00-FRESHNESS` · `S00-BUILD-001` | In the [input checker](../tools/reference/evidence_freshness.py), vary baseline availability, tracked changes, missing paths, ignored configuration and uncommitted inputs. Verify the effect of `--committed-only` separately. |
| `S01-RESOURCE` · Q046 | For [native](../crates/tdns-resolver/src/pool.rs#L793-L839) and [explicit](../crates/tdns-resolver/src/forwarder_resources.rs#L97-L113) reports, hold work at zero and vary sample availability. Vary the [native queue allowance, flight limit and acquisition waiters](Technitium-Material-Improvements.md#resource-reports), permits, flights, [managed reservations and retirement](../crates/tdns-transport/src/connection_pool/resources.rs#L63-L75) independently. Separate a busy client snapshot from the resolver quiescence decision. Check disabled, busy and empty persistent-cache samples, DNSCrypt key retention and registered QUIC socket lifetimes separately. |
| `S04-FEED-GENERATION` · Q047 | In [feed refresh](../crates/tdns-engine/src/feeds.rs#L128-L220), distinguish an identical edit from A-to-B-to-A, generation exhaustion, disabled refresh, obsolete results and source-specific recovery. |
| `S06-AUTHORITY-VIEWS` · Q048 | Vary [destination and client prefix lengths](../crates/tdns-authority/src/zone.rs#L64-L86) independently. Compare omitted, unknown and explicit destinations. Hold the client fixed while changing the [selected namespace](../crates/tdns-authority/src/zone.rs#L588-L599), including an empty matched view. Map equal-selector, budget, serial and successor guards separately. |
| `S06-ONLINE-PUBLISH` · Q049 | For [live approval](../crates/tdnsd/src/authority_control.rs), isolate frame bounds, socket ownership, digest, base generation and both removal sets. Check cancellation and [snapshot identity under the publication lock](../crates/tdns-authority/src/preview.rs#L132-L145) separately. |

### Q046 native quiescence compiled map

The [historical release capture](../evidence/material-improvements/q046-native-quiescence-release.json)
at `1e97e134` remains archived. The [later native-owner capture](../evidence/material-improvements/q046-native-quiescence-release-b98191ba.json)
replays the same four owner-state profiles against `b98191ba`, but its runtime
source is no longer current. It maps the
ordered conditions in `NativeSocketSnapshot::quiescent` at
`crates/tdns-resolver/src/native_sockets.rs:41` to compiled occurrence
`_RNvMNtCs6qcjVi07Aoj_13tdns_resolver14native_socketsNtB2_20NativeSocketSnapshot9quiescent`.
Both reports use a default-feature Linux x86_64 optimized release binary and
separately profile the all-zero owner state and each single-owner state:

| Case | UDP sockets | TCP streams | TCP connecting | Candidate target condition |
|---|---:|---:|---:|---|
| `S01-RESOURCE-001-Q046-QUIESCENCE-ZERO` | 0 | 0 | 0 | all true |
| `S01-RESOURCE-001-Q046-QUIESCENCE-UDP_OWNER` | 1 | 0 | 0 | condition 1 false |
| `S01-RESOURCE-001-Q046-QUIESCENCE-TCP_STREAM` | 0 | 1 | 0 | condition 2 false |
| `S01-RESOURCE-001-Q046-QUIESCENCE-TCP_CONNECTING` | 0 | 0 | 1 | condition 3 false |

The three zero-to-single-owner comparisons are candidate
unique-cause-compatible pairs because the other two owner fields stay zero.
LLVM emitted no native MC/DC records. Independent review has not accepted
these pairs, so they receive no coverage credit.

The [current-source shutdown map](../evidence/material-improvements/q046-native-quiescence-shutdown-live.json)
and [raw-profile replay](../evidence/material-improvements/q046-native-quiescence-shutdown-replay.json)
bind to `a1be0a80`. Six compiled sites in `settle_monitored_resources` now
include both true and false outcomes for general resolver work (`1/2`) and the
upstream-socket predicate (`1/2`). The combined native-work term records
`1/2`; the forwarder term is false-only in this native probe (`0/2`), and the
settling deadline is true-only (`1/0`). Counts are true/false evaluations.

The [supplemental forwarder capture](../evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-a1be0a80.json)
and [replay](../evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-replay-a1be0a80.json)
use separate idle and held-request daemon processes. They observe the
forwarder-monitor condition false and true and the deadline true and false
with held work. The monitor candidate pair and deadline outcomes remain pending
independent review, receive no MC/DC credit, and the final held-request sample
is non-quiescent. Other compiled occurrences, feature configurations and
targets remain open. The stable case IDs and remaining S01/Q046 work stay under
the owning behaviour question.

The [native method source-scope record](../evidence/material-improvements/q046-native-quiescence-native-scope.json)
is historical evidence for four owner-state profiles at candidate `1af5c938`.
It maps one `NativeSocketSnapshot::quiescent` occurrence, but its original
instrumented binary is no longer retained, so raw-profile replay is not
available. Its build also omitted the Cargo flag environment and it does not
qualify the current integrated daemon. The current
[integrated release record](../evidence/material-improvements/q046-native-quiescence-integrated.json)
was captured at `43b2986d` with the schema-v2 integrated verifier and LLVM
condition instrumentation on every compiled Rust crate in a default-feature
Linux x86-64 `tdnsd` release. Five profiles (four owner states and one held
TCP-connect shutdown probe) map to one resolver occurrence. Three candidate
pairs observe each owner predicate both ways while holding the other owner
fields constant. LLVM emitted zero MC/DC records. The pairs remain pending
independent review and receive no coverage credit. Capture and raw-profile
replay passed, rejecting all nine negative controls. The verifier binds the
condition-mapper digest to the capture commit and compares the recorded
compiled-function count with LLVM's mapped count. The preceding `0b2292b4`
record is [archived](../evidence/material-improvements/q046-native-quiescence-integrated-0b2292b4.md).
The earlier clean snapshot replay at `e525d833` passed against the former
verifier inputs. The audited-input replay at `03c358bb` passed with
`inputs=requalification_required`; its [replay record](../evidence/material-improvements/replay-q046-native-snapshot-03c358bb.json)
identifies the changed capture and verifier inputs. The campaign baseline
advanced to `03c358bb`. A second clean snapshot replay at `17e4b2ae` passed with `unchanged_inputs`; the [confirmation record](../evidence/material-improvements/replay-q046-native-snapshot-17e4b2ae.json)
reports no changed, uncommitted or missing inputs. After the final narrative
and link correction, replay at `445ea220` also passed with unchanged inputs;
its [record](../evidence/material-improvements/replay-q046-native-snapshot-445ea220.json)
confirms no campaign input drift. Earlier path-mapping failures remain
preserved in the [replay records](../evidence/material-improvements/replay-q046-native-snapshot-406853dd.json),
[second](../evidence/material-improvements/replay-q046-native-snapshot-912ee5c3.json)
and [third](../evidence/material-improvements/replay-q046-native-snapshot-462cbe79.json).
Other resource owners, targets, feature configurations, the S01 denominator
and independent review remain open.

The historical condition counts from the source-scoped capture are:

| Owner state | UDP condition true/false | TCP stream true/false | TCP connecting true/false |
| --- | ---: | ---: | ---: |
| Zero | 3/0 | 3/0 | 3/0 |
| UDP owner | 2/1 | 2/0 | 2/0 |
| TCP stream | 3/0 | 2/1 | 2/0 |
| TCP connecting | 3/0 | 3/0 | 2/1 |

These are historical source-scoped candidate pairs. They remain pending
independent review and receive no credit. The current integrated capture above
records the toolchain, command, instrumentation flags, effective temporary
directory and build configuration. The archived source-scope verifier and its
four mutation checks remain at
`tools/reference/verify_q046_native_snapshot_scope.py` and
`tools/reference/test_verify_q046_native_snapshot_scope.py`; current-source
qualification uses the integrated capture campaign.

To replay the current shutdown map, retain its raw profile outside Git and run:

```sh
export CARGO_TARGET_DIR=/tmp/tdns-q046-shutdown-current-7941
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-native-quiescence-shutdown-a1be0a80/profiles \
  --shutdown-replay evidence/material-improvements/q046-native-quiescence-shutdown-live.json \
  --output evidence/material-improvements/q046-native-quiescence-shutdown-replay.json
```

This replay checks the binary, runtime source, collector, raw profile and
compiled occurrences. It does not grant MC/DC or independent-review credit.
The daemon-only binary does not instrument the three conditions inside the
`tdns-resolver` dependency's `NativeSocketSnapshot::quiescent`; those branch
entries are missing, not measured zero. The current integrated record above
supplies branch observations for that occurrence, but the candidate pairs
remain unreviewed and receive no MC/DC credit. The archived `b98191ba` owner
map remains source-stale for its integrated-daemon scope.

### Project-owned vendored changes

For `S05-VALIDATION`, include project-owned patches in vendored dependencies
and the Rust code that uses them. Exclude unchanged upstream internals from
the project denominator. Each replay below applies to its recorded build.

| Local implementation | Case and observed functional scope | Remaining structural work |
|---|---|---|
| [`hickory-proto` algorithm selection](../vendor/hickory-proto/src/dnssec/algorithm.rs), [supported algorithms](../vendor/hickory-proto/src/dnssec/supported_algorithm.rs) and [public-key verification](../vendor/hickory-proto/src/dnssec/public_key.rs) | `S05-PQ-DNSSEC-001`: supported 14/15/18, valid and corrupted signatures, unsupported and mixed DS/RRSIG cases | Inventory the actual local match arms, guards, length/error checks and compiled feature paths. Leave unsupported constructs and missing independence observations visible. |
| [`hickory-net::verify_dnskey_rrset`](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-PQ-DNSSEC-001`: DNSKEY signature expiry for 14/15/18, algorithm-18 missing/corrupted signatures, named KSK anchoring, signed parent DS, leaf expiry and denial controls | Map both the local trust-anchor fallback and named-anchor parent-DS selection guards, including their closure/iterator conditions, to compiled decisions. No independence pair is credited by the daemon outcomes. |
| [`tdns-resolver` reply admission](../crates/tdns-resolver/src/reply.rs) | `S05-PQ-DNSSEC-001`: dual Ed25519/ML-DSA-44 RRsets, one valid signature, both invalid, proving-signature expiry and unused-signature lifetime | Inventory secure-data admission, signature association and lifetime selection at compiled condition sites. The dual-chain replay gives functional outcomes, not MC/DC independence pairs. |
| [Algorithm-19 reply rendering](../crates/tdns-resolver/src/reply.rs) | `S05-PQ-DNSSEC-001` covers cold and cached rendering, standalone A, truncated denial and downstream validation. [Fork replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) | Map the eligibility guard and proof, algorithm and ladder checks to actual compiled conditions. The same bytes under a different signer or key tag must keep the full form. Structural coverage remains open. |
| [Authenticated CNAME terminal selection](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-PQ-DNSSEC-001` covers same-zone NSEC and NSEC3 alias denial. [PowerDNS Recursor comparison](../evidence/s05/PQ-DNSSEC-POWERDNS-RECURSOR.md) | Map the wildcard gate, eligible question and response shapes, secure SOA and hop checks, bounds and unique successor decisions. Functional cases alone earn no MC/DC credit. |
| [Authenticated DS signal reuse](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-PQ-DNSSEC-002` covers reuse within a strict validation and delegation lookup on a subsequent request. [Query counts and lifetime controls](../evidence/s05/PQ-DNSSEC-DS-SIGNAL-999407E.md) | Map the request and validation-policy guards, DS admission, and the monotonic TTL and signature-time conditions to their compiled occurrences. MC/DC remains open. |
| [Response-local authenticated DNSKEY reuse](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-PQ-DNSSEC-001` covers authenticated SOA and denial RRs, zero key and signature TTL, signature expiry, and later requests. [DNSKEY reuse and source-bound S05 replay](../evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md) | Map the response-shape, key and signature proof, TTL and wall-time, owner and capacity checks to compiled condition occurrences. Leave iterator guards and unobserved conditions open. |
| [Route-local authenticated DS and DNSKEY reuse](../vendor/hickory-net/src/dnssec/authenticated_cache.rs) and [proof lifetime](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-AUTHENTICATED-REUSE` covers `S05-DNSKEY-REUSE` and `S05-ECS-VALIDATION-WORK`. The [signed tests](../crates/tdns-resolver/tests/validation_reuse.rs) include native UDP with ECS and CD. | Map cache attachment, anchor identity, policy, owner, class, positive proof shape and entry and byte limits. Vary received data TTL, proof lifetime and signature validity independently. Check ECS sharing within a route, view isolation and unchecked bypass. Compiled pairs remain unmeasured. |
| [Anchored child signature admission](../crates/tdns-resolver/src/backend/child.rs) | `S05-PQ-DNSSEC-002` covers a secure alternative with the same owner, class and covered type, mismatched identities and unverified data. | Map the fast path, signature classification and secure-set membership to compiled decisions. MC/DC remains open. |
| [Ordinary NSEC3 denial and opt-out](../vendor/hickory-net/src/dnssec/nsec3.rs), [response classification](../vendor/hickory-net/src/dnssec/mod.rs) and [child admission](../crates/tdns-resolver/src/backend/child.rs) | `S05-VALIDATION-002` exercises complete DS proofs, opt-out and AD, DNAME, malformed SHA-1 endpoints, mixed parameters and mixed zones. The [17 signed tests](../evidence/s05/RFC8198-IMPLEMENTATION-CORRECTIONS.md) span the ordinary NSEC and NSEC3 corrections. | Map closest-encloser, next-closer, wildcard, DS, AD and child admission conditions to compiled occurrences. The [40 mapped corpus IDs across nine families](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks) still require fixture reconciliation. Functional results supply no MC/DC pairs. |
| [Exact-owner NSEC type denial](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-VALIDATION-002/R8198-NSEC-EXACT/known-nsec-or-rrsig`: signed NSEC/RRSIG qtype and bitmap matrix; the pre-fix empty-bitmap case incorrectly authenticated NODATA. | Map the QTYPE NSEC/RRSIG guard to compiled occurrences. Fifteen functional variants pass; independent MC/DC and pinned-original comparison remain open. |
| [NSEC response-zone filtering](../vendor/hickory-net/src/dnssec/mod.rs) | `S05-VALIDATION-002/R8198-CANONICAL/other-zone-wrap` pairs a child SOA with independently anchored intervals. The parent interval was accepted before the fix. The sibling was a negative control. | Map owner and successor membership in the SOA zone to compiled occurrences. Check signer identity separately across nested zones. MC/DC and pinned-original comparison remain open. |

These are scope obligations, not a completed decision inventory or coverage
measurement. The [patch provenance](Technitium-Rust-Source-Audit.md#runtime-patch-supplement--20-december-2026)
and [candidate replay](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md)
identify the tested sources. Independent mapping and skipped-input review,
the release denominator and release MC/DC remain open.

The named-anchor correction at `db8a27e` adds a distinct parent-DS selection
obligation in `verify_dnskey_rrset`: vary whether no DNSKEY is already secure
and whether the RRset owner is root. Retain the actual
`dnskey_proofs.iter().all(|p| !p.0.is_secure())` occurrences and the root
short-circuit separately from the all-keys-anchored fallback. Hold the named
anchor fixed while varying DNSKEY RRSIG validity. The [BIND route evidence](../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md)
and [live parent-DS cases](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md)
supply functional observations, not compiled condition mappings or MC/DC pairs.

### Reply admission and dual-signature scope

At candidate `63f278f`, `S05-VALIDATION` also covers project-owned
[`Reply::new_with_terminal`, `signature_limit` and `signature_render_limit`](../crates/tdns-resolver/src/reply.rs).
The [focused regression](../crates/tdns-resolver/src/reply.rs) and
[daemon cases](../crates/tdnsd/tests/resolver_ecs_validation.rs) exercise a secure
RRset with an additional unverified signature, valid selected proof lifetime,
failed proof and ordinary classical/PQ alternatives. This is separate from the
vendored DNSKEY fallback obligation above.

Inventory the actual admission, selected-signature and lifetime condition
occurrences for each compiled configuration. Vary RRset proof, selected RRSIG
proof, additional RRSIG state and validity times independently where feasible;
retain unsupported iterator/closure paths and missing observations explicitly.
Functional pass counts do not supply MC/DC pairs, and no structural coverage
credit is added by the dual-chain replay.

<a id="transport-and-listener-evidence-at-26504c2d"></a>

<a id="transport-and-listener-evidence-at-1029825c"></a>

<a name="transport-and-listener-evidence-at-2cb17e64"></a>

<a name="transport-and-listener-evidence-at-c1ee97d7"></a>

### Transport and listener evidence at `b142287c`

The [Linux daemon inventory](../evidence/s03/current-refresh-b142287c/summary.json) records 3,685 compiled occurrences in 895 branch functions across 2,781 spans. Six mapping functions were ambiguous and 127 functions had no linked counters. The 58 profiles below yielded eleven proposed pairs. Independent review and the release-wide denominator remain open.

The [quiescence replay](../evidence/s03/current-refresh-b142287c/quiescence-copies.json) attributed separate native and explicit-forwarder counter blocks across 24 instrumented profiles and 24 ordinary controls. Four [ECS profiles](../evidence/s03/current-refresh-b142287c/ecs-maximum-copies.json) exercised record 5286. Record 6006 had zero counters in those profiles only. Neither observation grants pair credit. The [previous inventory](../evidence/s03/current-refresh-c1ee97d7/README.md) retains its original build and mapping.

| Compiled decision | Candidate pairs | Evidence and limits |
|---|---:|---|
| [`S03-CLIENT-FAIRNESS-001/cli`](../evidence/s03/current-refresh-b142287c/client-admission-cli.json) in [`arguments`](../crates/tdnsd/src/main.rs#L429-L440) | 4 | Ten reconstructed profiles and ten ordinary controls cover three per-client options and encrypted-listener presence. The listener case passes this guard and then fails on the deliberately absent certificate. It establishes no handshake or readiness result. |
| [`S03-LISTENER-SOCKET-001`](../evidence/s03/current-refresh-b142287c/listener-socket.json) in [`socket_matches`](../crates/tdns-policy/src/selector.rs#L96-L106) | 4 | Twelve reconstructed profiles and twelve ordinary controls cover the port wildcard, port mismatch, IPv6 address and scope comparisons. Count this occurrence once across S03 and S04. The [two-interface comparison](../evidence/s03/Q045-REVIEW-HANDOFF.md) is separate. Q045's deviation disposition is recorded; its measured release coverage remains open. |
| [`S03-HTTP-PHYSICAL-001`](../evidence/s03/current-refresh-b142287c/http-physical.json) in [`validate_dns_size`](../crates/tdns-transport/src/doh.rs#L237-L244) | 3 | Across HTTP/2 and HTTP/3, 36 profiles and 36 ordinary controls reconstruct separately against the two physical copies. Both copies show the lower bound. Only the header/URI copy shows the upper rejection. A streamed 413 occurs before the completed-body check. |

The release, UDP receive and listener TLS harnesses were recaptured against
runtime source `035e6622` after `dns.rs` and `main.rs` changed. The [release
harness](../evidence/s03/release-harness-current-035e6622/README.md) records
four candidate pairs across eight executions; the [receive
harness](../evidence/s03/receive-harness-035e6622/README.md) records two pairs
across twelve executions; and the [listener TLS
harness](../evidence/s03/listener-tls-current-035e6622/README.md) records four
pairs across twenty executions. Each audit replay passed, all accepted-pair
counts remain zero, and independent review remains pending. The prior
`63a2c9c9` reports remain archived. These harnesses do not supply a release
denominator or overall S03 coverage percentage.

**Accepted pairs from these three campaigns remain zero.** Review the mappings, observed outcomes and proposed values of skipped operands independently. Ordinary controls supply application observations only. Runtime admission, connection ownership, cancellation and draining still require measured pairs. The critical denominator remains open.

### DNS policy and resolver decisions

The following transport counts belong to earlier builds. The `b83dc4c1`
ledgers predate shared client admission; keep their source slots and candidate
counts separate from the `1773846f` and `4ca5ab89` observations.

Use the [DNS policy and resolver cases](Technitium-Rust-DNS-Checks.md) for
Q021–Q028 and Q043–Q045. Split each variant used for a pair into separately
identified inputs. Establish independence at each evaluated condition in the
compiled decision.

For Q045, the [Linux UDP destination inventory](../evidence/s03/UDP-DEST-SITE-INVENTORY.md)
identifies ten adapter guards. The historical [default Linux daemon inventory](../evidence/s03/current/README.md#additional-boundary-cases)
assigns twelve compiled slots and eleven candidate pairs to this scope. The
current [instrumented release run](../evidence/s03/udp-destination-daemon-current.json)
recaptures D01–D03 in two wildcard and concrete repetitions. Each site has
both outcomes; D02 has three evaluations per daemon and no invocation
attribution. LLVM emitted zero MC/DC records, so these pairs have no accepted
coverage credit. The older `current/faults.json` and `current/pktinfo.json`
profiles use a different binary and do not support the later release mapping.
The new [current-source edge release record](../evidence/s03/udp-destination-edge-current.json)
uses the `caff4a41…` binary at source commit `86f043a2…` and records two
repetitions each for D04, D07 and D10. D04 pairs full and short synthetic
`sendmsg` results (`0/1` and `1/0`); D07 pairs loopback and unspecified packet
information (`0/1` and `1/0`); D10 pairs injected `EIO` and `EAGAIN` (`0/1`
and `1/0`). Each pair maps to one compiled occurrence. LLVM emitted zero MC/DC
records, all six pairs remain pending independent review, and none receives
coverage credit. The D10 EAGAIN run recorded one injected send call and no
reply during the observation window; this proves the guard outcome, not retry
completion. These synthetic edge cases do not complete the release denominator
or close the other UDP destination decisions. The historical slot `106.0`
combined family and mapped-address checks. The [three
daemon cases](../evidence/s03/canonical-peer-condition-pairs.md) used base
`6ab07300` with the `ingress.rs` change published in `67c47cd1`; an independent
review accepted one pair for each separate decision in that binary. Keep that
historical ledger unchanged.

The [source-flow report](../evidence/s03/s03-q045-current-source.json)
reconstructs two candidate pairs in the default-feature release daemon: D01
(`Destination::new`) and D03 (`Destination::send`). Its proof ties D01's two
evaluations per daemon to the UDP socket initialized in `bind_dns` and then
dispatched through `serve_datagrams`. Both source-flow pairs remain pending
independent review and receive zero credit. The current [release report at
`86f043a2`](../evidence/s03/udp-destination-daemon-current.json) records six
candidate pairs across D01–D03 over two wildcard/concrete repetitions. LLVM
emitted zero MC/DC records. The registered [snapshot replay](../evidence/s03/replay-udp-destination-current-d205ab35.json)
passed at `d205ab35` with `inputs=requalification_required`; its record lists
the changed runtime, capture and verifier inputs. The confirmation replay at
`15a12ee8` also passed with `unchanged_inputs`; its [record](../evidence/s03/replay-udp-destination-current-15a12ee8.json)
reports no input drift. Q045 remains open with no release denominator or
overall coverage percentage. The replaced `f9a82a1a`
record is [archived](../evidence/s03/udp-destination-daemon-current-f9a82a1a.md).
The `25cdaf3` test build isolated D01 and D03. A [separate harness](../evidence/s03/udp-destination-harness-pairs-2ea9ffb.json) isolated D02 and D05. The earlier daemon has separate [D01 call-site attribution](../evidence/s03/udp-d01-callsite-pair-d43ed0b.json) and [D03 release cases](../evidence/s03/udp-destination-daemon-pairs-804d233.json). Its [release matrix](../evidence/s03/RELEASE-SOURCE-CLASSIFICATION.md) also attributes D02, D05, D06, D08 and D09. Each pair belongs to its measured binary.

The [release mapping at `a7dd593`](../evidence/s03/release-instrumentation-a7dd593.json) found the same ten locations with nightly. The MSRV export emitted no branch records. The `--help` run never entered the adapter.

The [S03 map and ledger](../evidence/s03/current/README.md) reconcile 489 file records to 390 compiled slots and 99 folded records for the `b83dc4c1` default Linux build. The 746 isolated profiles support 256 unique-cause-compatible and nine masking candidates. All 373 cases also ran twice on the [packaged MSRV daemon](../evidence/s03/current/ordinary.json). Its matching application results provide functional checks only.

The [ledger replay](../evidence/s03/current/README.md#evidence-and-controls) checks each candidate against both trials of two distinct cases. The target condition and decision must both change. The profiles must support each reported evaluation or skip. When a case enters the same decision several times, retain the evidence identifying the relevant invocation.

Of 125 open slots, 54 have [no matching raw counter](../evidence/s03/current/counters.json). The [ELF check](../evidence/s03/current/linked.json) also found no profile records for these symbols in the linked executable. Leave their per-trial counts absent. For 41 of these slots another compiled copy at the same source span has a candidate pair. That pair belongs only to the measured copy. Of the 71 open slots with counters, 32 lack a true outcome, 24 lack a false outcome, ten lack independence or invocation proof and five were never evaluated inside functions that ran.

The [six-scope audit](../evidence/s03/current/README.md#scope-reconciliation) found 204 selected source locations with 207 scope memberships. The [scope table](Technitium-Rust-Decision-Scope.tsv) counts each compiled slot once by primary owner. Of the [763 additional spans](../evidence/s03/current/scopes.json), the [supplementary transport review](../evidence/s03/current/README.md#scope-reconciliation) maps 93 to 107 compiled slots and 25 named folded records. Of the 107 slots, 94 belong to proposed S03 scopes and 13 to the feed adapter. The 66 S03 candidates include seven initial singleton guards, 20 candidates from 55 HTTP ingress cases, 19 from 42 PROXY cases, 15 from 35 upstream HTTP cases, three from four simulated bind-failure cases and two from three DoT liveness cases. Each case ran twice on both daemon builds. The write-loop pairs reconcile pending-frame polls and all queue/write counts. Pinned standard-library source and four probe processes establish the read-only exhausted iterator value for both PROXY v1 family pairs; the probe earns no daemon credit. The upstream trials preserve HTTP/2 protocol preemption and reconcile variable large-body frame counts with append counts in each trial. The bind trials identify each failed UDP bind and the final retry-budget evaluation in ordered syscall traces. Fresh bounded DoT process lifetimes prove the skipped age value for the idle pair; a recently renewed entry reaches the final age reaper with idle still valid. Keep these counts separate from the primary ledger.

The [shared source review](../evidence/s03/current/shared-source-review.tsv) classifies all 670 spans in seven files. The 667 proposed critical and three proposed noncritical classifications await independent review. The [wire review](../evidence/s03/current/WIRE-SOURCE-REVIEW.md) retains the pending cache-comment correction and unmapped Boolean expressions. Track the [resolver obligations](../evidence/s03/current/RESOLVER-SOURCE-REVIEW.md) and [28 engine review leads](../evidence/s03/current/README.md#shared-source-inventory) separately.

| Default Linux daemon at `b83dc4c1` | Compiled slots | Candidate pairs | Remaining slots |
|---|---:|---:|---:|
| [Primary six scopes](../evidence/s03/current/ledger.json) | 390 | 265 | 125 |
| [Supplementary transport](../evidence/s03/current/transport-review.json), S03 portion only | 94 | 66 | 28 |
| [Shared files](../evidence/s03/current/shared-pairs.json), including other owners | 772 | 102 | 670 |

The [shared replay](../evidence/s03/current/shared-measurements.json) checks
1,150 isolated profiles. Its 102 candidates include the retained 45 from
[54 CLI configurations](../evidence/s03/current/CLI.md), 30 assigned to S03
and 15 to S05, and the new EDE payload-length candidate. Of the 670 open
slots, 92 lack linked profile records; leave their counts absent. Twelve
other slots have both outcomes without a demonstrated pair, including
three affecting S03. The three ledgers cover distinct compiled source
occurrences and await independent review.

| Evidence | What identifies the observed condition or invocation |
|---|---|
| [Nested expressions](../evidence/s03/current/NESTED-DECISIONS.md) | Nineteen candidates match complete source formulas, including explicit skips and independently fixed CLI inputs. |
| [Repeated helpers](../evidence/s03/current/INVOCATION-ATTRIBUTION.md) | Four candidates identify the first entry using source bounds and the same Option-presence verdict in every entry. Compiler controls cover value and reference forms of `if let` and `let else`. |
| [Listener iteration](../evidence/s03/current/LISTENER-ITERATION.md) | Fixed listener options and complete loop counts identify DoQ as the second element in the DoH3/DoQ array. |
| [ECS retry](../evidence/s03/current/ECS-RETRY-PAIR.md) | Peer-verified request bytes establish ECS presence when the REFUSED check short-circuits. Each case evaluates the outer guard once. |
| [Response correlation](../evidence/s03/current/CORRELATION-CALLER.md) | The sole direct TLS caller identifies one invocation among mixed helper entries. All four non-target predicates were true at every entry. |
| [ECS absence](../evidence/s03/current/ECS-OPTIONS.md) | The preceding guards and entry counts identify the first `options.is_empty()` evaluation at `335.0`. This pair covers only the absence check. |

The [release inventory](../evidence/s03/current/RELEASE-INVENTORY.md) extends the [24-file audit](../evidence/s03/current/README.md#shared-source-inventory) to all 65 project files emitted by this build. Across 2,108 source spans, 3,003 LLVM file records resolve to 2,651 compiled slots and 352 folds. The 41 additional files account for 1,382 of those slots. The [source crosswalk](../evidence/s03/current/SOURCE-CROSSWALK.md) maps 1,760 spans to Boolean syntax nodes, 311 to unsupported condition patterns and 37 to opaque macros. The [syntax census](../evidence/s03/current/SOURCE-SYNTAX.md) also retains source-only review obligations. Critical scope, vendor patch ownership and the release denominator remain open. No classification or mapping alone earns MC/DC credit.

The [pattern inventory](../evidence/s03/current/PATTERN-STRUCTURE.md) retains 1,777 condition and match patterns. Of those, 311 have exact root relations and 1,466 lack them. Source parts alone establish neither typed feasibility nor the number of compiled conditions. The [slice and enum control](../evidence/s03/current/SLICE-PATTERN-OBSERVER.md) demonstrates why a single aggregate success count cannot distinguish two ways a pattern can fail. The simple Option observer does not apply to the compound ECS pattern at `334.0`.

**ECS conditions in the archived daemon.** The [hardware observer](../evidence/s03/current/ECS-PATTERN-HARDWARE.md) recorded 62 complete calls to [`Datagram::ecs_option`](../crates/tdns-wire/src/datagram.rs#L202-L205) across 16 profiles separate from the shared replay. It separates two comparisons behind shared slot `334.0`. Both overlap that slot, which remains open. That ECS campaign adds no pair to the 102 shared candidates at `b83dc4c1`.

| Condition | Observations | Review status |
|---|---|---|
| Exactly one option at `334.0` | 30 true, 32 false | One candidate compares a single option with a duplicate. When the length check failed, the observer read the first element’s tag independently of the skipped variant check. An empty list supplies no tag. Mapping, observer and pair review remain open. |
| Subnet variant at `334.0` | 30 true, zero false, 32 skipped | The false branch remains unobserved. Keep skips distinct from evaluated outcomes. |
| More than one option at `336.0` | The [option trials](../evidence/s03/current/ECS-OPTIONS.md#measured-paths-and-attribution) observed true on duplicates and no false outcome. | Check whether a single mismatched value can reach this guard after the pattern fails and the empty check returns false. |

The [construction review](../evidence/s03/current/ECS-CONSTRUCTION.md) accounts for 81 function bodies in the wrapper and its production child modules, including fresh policy queries and EDNS transfer. The MSRV probe shows that Hickory alone permits a Subnet key with a different value variant. The proposed constraint depends on the safe wrapper API, wire normalization and constructor and field privacy. Independent semantic and feasibility review must address both missing outcomes. Neither slot is excluded. The probe earns no daemon coverage. The EDE campaign below supplies callback attribution at `373.0`; its fixed skipped operand remains unresolved.

The [EDE payload campaign](../evidence/s03/current/EDE-OPTIONS.md) adds one
candidate for `375.0`, backed by separate ordered-callback pairs in both
mapped retain-loop copies. All four non-target checks are evaluated true
at each selected endpoint. Ten traced profiles join the shared replay;
ten matching untraced controls remain separate. The negated macro at
`374.0` now has both outcomes but retains its implicit-condition obligations.
The non-EDE guard at `373.0` has callback attribution and still lacks the
fixed non-target evidence needed for independence. Neither aggregate gains
credit, and the complete critical denominator remains open.

The [EDNS key-coherence proposal](../evidence/s03/current/EDNS-COHERENCE.md)
links all 81 wrapper/child bodies to the canonical value-to-key relation.
It proposes why a unique-cause pair for `373.0` and constructor/code false
paths after EDE admission at `374.0` are infeasible in the safe API domain.
Its 22 std-only MSRV witness processes include component counterexamples,
numeric enum aliases and two complete code enumerations. These are source
and feasibility review inputs; they add no daemon coverage or exclusions.
The separate Subnet-variant constraint and full denominator remain open.

The [combined source and invocation review](../evidence/s03/current/EVIDENCE-SYNERGIES.md) keeps each compiled identity separate. The [linker controls](../evidence/s03/current/LINK-DIAGNOSTICS.md) distinguish missing records from measured zero and demonstrate live counters without a standalone code symbol. All 100 functions without linked records on `b83dc4c1` remain open. The controls and unsuccessful executable rebuild provide no exclusions or pairs.

The [previous S03 build](../evidence/s03/RELEASE-SOURCE-CLASSIFICATION.md) had 449 file records, 355 compiled branches and 94 folded records. Keep its [daemon ledger](../evidence/s03/daemon-branch-ledger.json) and [six-scope results](../evidence/s03/critical-coverage-status.json) separate from both later builds.

The [S04 revalidation](../evidence/S00-S04-REVALIDATION.md#s04-policy) reproduced 13 unique-cause-compatible pairs across four test suites. The [feed trials](../evidence/s04/feed-status/decisions-5963cd6d.json) cover nine schedules twice on daemon `b882dd79`, isolating cache presence, digest, validator and publication. Current runtime differs at `281598fe` (`pool.rs`), so current-source credit is open. Four pairs await independent review; the byte-limit guard lacks a true outcome.

**Current-source S03 inventory at `4689c2e4`.** The [fresh condition build and
six-scope map](../evidence/s03/current-refresh-4689c2e4/README.md) supersede the
`16fe690b` inventory for the recorded `dev` revision. They account for 2,796
compiled spans and 3,700 branch occurrences with no unresolved emitted file
records. The map retains 889 candidate S03 spans across six scopes, 1,040
shared-source sites and 127 counterless functions. It grants no pair or
denominator credit. A separate [Q045 release capture](../evidence/s03/udp-destination-daemon-current-4689c2e4.json)
uses the same binary and inventory and records two candidate pairs; both need
independent review. The complete release denominator, source ownership,
condition-to-occurrence attribution and full operational profiles remain
open.

| Area | Conditions to vary while holding other inputs fixed |
|---|---|
| `S03-UDP` | Vary the advertised size, effective limit, fit after glue removal and signed response handling. In the [public reply trials](../evidence/s03/current/public.json), only the A control reached the client. ANAME, forwarder and application records stopped at the first public check. Only A and ANAME form the candidate pair for slot `158.0`. |
| Q045 · `S03-UDP-DEST` | In the [UDP adapter](../crates/tdns-transport/src/udp_destination.rs), vary concrete versus wildcard binding, packet information, address family, IPv6 scope and IPv4-mapped peers. Check listener context and reply source under reordered completion. Reconcile the [Linux site map](../evidence/s03/udp-destination-site-map-25cdaf3.json) with the source and map other platforms separately. |
| Q044 · `S05-NEG-MINIMIZED-001` | The [adapter and daemon profiles](../evidence/s05/minimized-cache/README.md#decision-evidence) at `f9919b53` map the five [matcher conditions](../crates/tdns-resolver/src/backend.rs#L1111-L1117), the network error guard and the direct negative path. Six compound condition pairs and one singleton pair await review. Keep the two uncounted argument comparisons, missing negative exits, short-circuit proofs and separate release builds open. |
| `S04-ROUTE` | The [eight forwarding cases](../evidence/s04/current/forwarding-decisions.json) reproduced four pairs after binding the three name comparisons to [`choose_rule`](../crates/tdns-policy/src/forwarding/index.rs). Isolate suppression operands 1 and 2 in `forwarding.rs`. |
| `S04-LISTS` | Prior file present, update available, parse result and publication decision for one source. In the planned S09 rerun, vary publisher admission and configuration identity across a newer feed edit. |
| `S04-EXPLAIN` | Vary group selection, tied sources, reporting, TXT and EDNS. For [saved policy checks](../crates/tdns-engine/src/blocking/explain.rs), isolate client admission, UDP ANY, DS network allow versus listener block, disabled group, core/Advanced precedence and CNAME termination. Vary missing, rejected and refresh-due feeds separately from [detail disclosure](../crates/tdnsd/src/blocking/check.rs). The added decisions have no measured pairs yet. |
| `S04-IMPACT` | Review changes to group, route and local data. Count shared production policy decisions once. Keep test-only comparison logic outside the daemon total |
| `S03-CLIENT-ADMISSION` | Vary global and per-client capacity for connections, requests and resolver waiters independently. Check rejection precedence, ownership through response writes and release on cancellation. The [functional trials](../evidence/s03/CLIENT-FAIRNESS.md) and CLI pairs cover different decisions. |
| `S05-ADMISSION` | Check eligible work, view equivalence, queue capacity and native waiter capacity. Hold encrypted-client capacity fixed, then vary it separately. |
| `S05-BACKGROUND-CAPACITY` | In [configuration](../crates/tdns-resolver/src/config.rs) and [`Pool::start`](../crates/tdns-resolver/src/pool.rs#L1262-L1369), vary foreground reservation, class caps, aggregate permits and worker availability separately. Exercise same-key joins at capacity, refusal without queuing and cancellation before publication. Map [counter events](../crates/tdns-resolver/src/counters.rs) to cache outcomes, admitted work, rejections and failures. The [candidate tests](../crates/tdns-resolver/src/pool/tests/background.rs) leave compiled occurrences and independence pairs unmeasured. |
| `S05-SHARING` | Vary caller deadline, remaining callers and worker completion. For [mixed-case sharing](../evidence/s05/ETCHDNS-FORWARDING.md#s05-sharing-001), separate unsigned A eligibility, caller identity, view and EDNS limits. Hold the effective payload size fixed while varying [opaque option codes and values](../evidence/s05/RESOLVER-MULTI-TARGET-SHARING.md#distinct-opaque-edns-options). Check worker counts, outgoing options, case and ID restoration for each caller. |
| `S05-CACHE` | In [native `make_room`](../crates/tdns-resolver/src/pool.rs), vary entry and byte pressure, ordered deadlines, expiry beyond the stale window, positions 16 and 17 and the number of victims. Check FIFO fallback. In [`ScopedCache::evict_live`](../crates/tdns-cache/src/lib.rs) vary FIFO versus SIEVE and remaining budget at zero and one. In `sieve_victim` check cold and marked cursors, 255–257 marked entries, full lap, removed keys, wrap and tail eligibility on each side of the wrap. Split the budget across multiple byte-pressure victims. The [functional cases](../crates/tdns-cache/src/tests/sieve.rs) grant no condition coverage. Check admission and subsequent reuse independently. |
| Q043 · `S05-ECS` | Hold the view and query fixed. Vary prefix eligibility, exact-source matching and expiry independently. Verify both entries are live in [reverse publication order](../evidence/s05/broad-first-routes/README.md). In the [source-zero trials](../evidence/s05/source-zero-views/README.md), the first view always held the short-lived entry. Vary view order and expiry independently before claiming independence. |
| Q043 · `S05-ECS-REPLY` | Vary client ECS presence, source classification, upstream option provenance and private view selection separately. Compare the capped key, reported scope and cold and warm echoes. |
| Q043 and Q044 · `S05-VALIDATION` | For `S05-ECS-AD-REQUEST` in the [reply renderer](../crates/tdns-resolver/src/reply.rs#L656-L657), hold the answer secure and vary DO with request AD clear, then vary request AD with DO clear. Vary secure status with a fixed request that asks for AD. Preserve the skipped operands and establish their values independently. Check signature visibility separately. The [valid Ed25519 A trials](Technitium-Rust-DNS-Checks.md#signed-denials-and-validation-schedules) cover warm AD requests. Cold AD requests, CD, invalid proofs and compiled pairs for this decision remain open. |
| `S05-STALE` | Vary stale eligibility, wait expiry and validation separately. Check omitted, zero and bounded `stale_reply_ttl` against retry fallback and the [secure signature cap](../crates/tdns-resolver/src/reply.rs#L575-L600). These new configuration and TTL selection decisions remain unmeasured. At failed-refresh publication, distinguish absent, still eligible and expired entries. Observe retained retry, failure reuse and recovery when the retry deadline or stale deadline expires first. Record compiled condition pairs separately from the functional observations. [Late failure](../evidence/s05/FAILURE-CACHE-REVIEW.md#failure-after-stale-expiry-during-refresh) · [Both deadline orders](../evidence/s05/resolver-stale-referral-recovery-b270ae2.json) |
| `S05-STALE-OWNER` | In `Owner::finish`, vary exact-key selection (including DO=0 reuse of a DO=1 answer), candidate presence and each validated/stale-allowed/eligible predicate. With the candidate fixed, vary bogus failure, diagnostic answer and clean result. The new state regressions cover the plain-key mismatch and cold bogus control; compiled occurrence mapping and independent pairs remain open. |
| `S08-ORIGIN` | Review upstream classification, cached status, local CNAME handling and disclosure decisions. Include per-client counting through shared work and duplicated queries. |

The proof-aware plain-retry cache candidate adds four project-owned S05
decision sites. `S05-EDNS-PROOF-01` is
`Service::lookup`'s `!has_plain_fallback(index) || client DO`: vary the
fallback route with DO=0 and DO=1, then hold DO=0 while disabling the
fallback route. `S05-EDNS-PROOF-02` is `State::selected_key`'s
`!key.need_signatures`; compare complete and plain entries under each caller
requirement. `S05-EDNS-PROOF-03` is `State::publish`'s
`answer.signatures_requested`; compare the plain retry and EDNS success for
the same question. `S05-EDNS-PROOF-04` is `State::publish`'s late-plain
guard: vary plain versus complete response, complete-entry presence,
freshness and eligibility independently while holding the cache limit and
question fixed. Include the inner `entry.fresh() && entry.eligible(limits)`
conditions in the compiled inventory. The focused service and daemon tests
show functional outcomes, but no instrumented condition-occurrence mapping
or MC/DC credit is claimed for these sites.
For example, hold an eligible miss at a peer and keep the view, name, deadline and waiter count constant. Change only the available worker capacity. Check the actual Rust branch before crediting a pair. A joined request may skip the capacity check entirely. If two timings changed or worker identity cannot be recovered, leave that occurrence open.

### Operational decisions added in revision 0.7

Map the [operational cases](Technitium-Rust-Operational-Resilience.md) to actual Rust decisions. Keep separate case IDs for variants used as pair evidence. Derive pairs only after observing the compiled expression and each evaluated condition.

| Area | Decisions to inspect |
|---|---|
| `S09-REVERT` | Candidate listener activation, eligibility of the old endpoint, address scope and required TLS mode. Review candidate-only environment/read-only write gates and observations of active and persisted state separately. |
| `S13-SYNC` | Applying a shared field, retaining local identity, committing the checkpoint and replaying an interrupted change |
| `S03-EGRESS` | Vary connection reuse, address family, source availability and replacement. The [deadline cases](../evidence/s03/release-profile-pairs-64944a7.json) isolated the expiry check in `connect_before`; the [source-validation cases](../evidence/s03/EGRESS-SOURCE-PAIR-REVIEW.md) isolated ten `OutboundSources::new` leaf conditions. The [daemon deadline trials](../evidence/s03/current/deadlines.json) isolate six checks across retries, fallback and TLS setup. The [daemon lease trials](../evidence/s03/current/leases.json) cover DoT and HTTP/2 expiry, renewal and eviction. Check actual bind and rotation outcomes separately. |
| `S03-TLS-POLICY` | Reconcile the [three client harness pairs](../evidence/s03/RELEASE-PAIR-REVIEW.md) for hybrid group selection, TLS version selection and trust digest partitioning and the [two shared listener version pairs](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md) with the daemon. Trace native configuration and route selection separately. |
| `S11-RESERVATION` | Named reservation, forced removal, conflicting static record and dynamic overwrite permission |
| `S05-FORWARD` | For Q033 vary [indexed rule selection](../crates/tdns-policy/src/forwarding/index.rs) across exact, wildcard, root and catch-all terms, rank ties, declaration order and multi-domain rules. Check local authority, selected transport, per-forwarder validation and extended error reporting. For upstream DO, separate route type, client DO and validation mode |
| Q033 · `S05-FORWARD-005` | For [DoQ reuse](../evidence/s03/DOQ-CACHE-RELEASE.md), vary opt-in, view identity, connection liveness, 60-second expiry, 16-slot eviction and peer admission separately. Check one replacement after a reused connection fails to open a stream before writing. After a write, verify no retry. Keep [direct API size, ID and deadline probes](../evidence/s03/doq-query-bounds/README.md) separate from daemon coverage. |
| `S05-FORWARD` · `S05-FAILURE-001` and `S05-FORWARD-002` | In [`health::schedule`](../crates/tdns-resolver/src/health.rs), isolate target count, the 100 ms deadline boundary, endpoint health, question history and a ready sibling. In [exchange recording](../crates/tdns-resolver/src/lib.rs), vary observation eligibility, confirmed send, timeout, SERVFAIL and recovery. Trace each occurrence to an attributed invocation. [Functional trials](../evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002) |
| Q027 and Q033 · `S05-ADAPTIVE-UPSTREAM` | In the [explicit-forwarder scheduler](../crates/tdns-resolver/src/health/adaptive.rs), vary endpoint identity, history expiry, latency order, hedge bounds and remaining deadline. Separate cancellation from failure. Test retry thresholds and due time, per-endpoint and shared recovery limits, lease release and success. Map [configuration and peer tests](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-c-forwarding-controls) to compiled guards. Independence pairs remain unmeasured. |

For Q032, hold a named reservation and lease constant and vary only the forced-removal input at the decision boundary. A release followed by deletion may also change reservation state. Use fresh snapshots and record the actual inputs. For Q030, two different interruption times demonstrate recovery paths. They cannot by themselves show the independent effect of a Boolean condition.

### Authority and transport decisions

For [Q034–Q042](Technitium-Rust-Authority-Checks.md), the [source links](Technitium-Rust-Decision-Scope.tsv) identify the nearest Technitium operation. Rust policies such as retained-key recovery and backend selection need their own requirements. The C# entry points do not establish those policies. Use the actual compiled Rust guards to decide which conditions can form pairs.

| Area | Hold fixed and vary independently |
|---|---|
| Q034 · `S06-PUBLISH` | Hold generation and owner fixed while changing validation or durable acknowledgement. Separately change owner on catalogue removal. |
| Q035 · `S06-DELEG` | Hold the zone fixed. Separate record preservation, feature state, client signal and presence of an actual delegation. |
| `S06-REFERRAL` | Hold the question and parent fixed. Separate RD, permission, binding selection, glue match and blocking. For a pinned child vary DS presence, key tag, algorithm and digest individually. Check authoritative status and proof disposition separately. Track cache separation by view, generation and CD. Functional replays alone earn no independence credit. |
| Q036 · `S02-DECODE` | At the adapter boundary vary available input, remaining work and fallback eligibility. Keep third-party decoder decisions outside the project count. |
| Q037 · `S03-EARLY` | Separate handshake completion, stream admission, deadline and cancellation. The [listener harness](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md) isolates the DoT handshake guard and shares two version-choice pairs with TLS policy; the remaining early-data dispatch path is open. A configuration constant alone supplies no pair. |
| Q038 · `S07-UPDATE` and `S07-XFR` | Distinguish authenticated identity, zone permission, prerequisite, transfer continuity and permission to retry. |
| Q039 · `S07-REFRESH` and `S10-ROLLOVER` | Review validity deadlines and bounds separately from the statistical distribution of due times. |
| Q040 · `S05-VALIDATION` | Vary the proof verdict with checking intent fixed. At [exact expiration](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks), map the validator time comparison and the resolver lifetime guard separately. Check fresh replies, cache selection, stale reuse, AD and failure classification independently. |
| Q044 · `S05-VALIDATION` | In the patched `hickory-net::dnssec::verify_dnskey_rrset`, hold DS authentication fixed and vary whether every DNSKEY was already an explicit trust anchor, then vary DNSKEY RRSIG validity. In `tdns-resolver` reply admission, hold checked data fixed while varying alternate and proving RRSIG status. The [42-workload and 55-scenario replays](Technitium-Rust-PQ-DNSSEC.md#current-status) provide functional evidence. For named anchors, map root-store emptiness, exact-name presence, and the distinct-owner and zone-containment conditions in `TrustAnchors::is_isolated_named_anchor` to the DS lookup guard. Compiled independence pairs remain unmeasured. |
| Q041 · `S10-RECOVERY` | Separate permission to restore from permission to activate. Test expiry, compromise and remaining references to the key. |
| Q042 · `S15-IO` | For [UDP admission](../crates/tdns-transport/src/ingress.rs), vary per-IP and global saturation, dispatch since the last retry, completed versus held handlers and shutdown during the scheduling turn. Map the [burst and overload regressions](../evidence/s15/UDP-ADMISSION-RECHECK.md) to compiled conditions before claiming coverage. Review backend selection, readiness and fallback in each supported build. Preserve existing critical policy and identity decisions on every path. A [comparative benchmark](../tools/perf/Q042.md#prepare-a-comparative-benchmark) supplies no compiled decision coverage or deployment credit. |

A timing change, packet count or successful restore cannot establish which condition controlled a branch. Keep performance evidence separate. Where features are compiled separately, never combine observations from different builds into a pair.

The [Pi-hole release supplement](Technitium-Rust-Source-Audit.md#pi-hole-stable-release-supplement--20-december-2026) adds planned inputs for `S04-LISTS`, `S08-ORIGIN`, `S08-LOG` and `S09-REVERT`. Inventory actual compiled conditions for privacy checks before persistence, telemetry budgets, history page limits and configuration ownership when those components exist. Source comparisons and proposed cases earn no MC/DC credit; keep unimplemented and unmatched sites visible.

## Evidence for one pair

Use **unique-cause-compatible MC/DC** as the proposed primary rule. Agree the rule and any treatment of short-circuiting before collecting results. For a target condition, require two distinct case IDs from the same build, compiled decision and rule version. Each case must supply a distinct runtime evaluation.

- Start with two passing application cases. Check the [required assertions](Technitium-Rust-Architecture.md#evidence-for-each-assertion) for both case IDs. An incomplete observer leaves a required assertion unverified and the pair ineligible. Check the behaviour against independently reviewed expectations, including any approved difference and post-state. Retain the specific invocation within each case, especially for loops, retries and concurrent requests.
- Reconstruct both paths from the ordered expression. Record each occurrence as `T`, `F` or `–` (skipped). A missing event, ambiguous attribution, overflow or incomplete run invalidates the observation. Never replace such a gap with `–`.
- Both runs must evaluate the target. Its value and the decision outcome must both change. Other inputs to the decision must stay fixed. For a skipped non-target, retain `–` in the trace. Accept a logical completion only under a separately validated rule with independent proof that the input is pure, fixed by the stimulus and unchanged. Otherwise leave the pair open. Do not infer the result of an uncalled lookup, a read of changing state or a timed operation.
- Keep optional masking results in their own report. Show that toggling only the target changes the result at each endpoint. Prove that other changes are masked, including their combined effect. Never combine policies to fill gaps in either total.
- For coupled or infeasible conditions, retain the constraint, attempted tests and independent review. An exception can explain a gap without adding a covered occurrence.

## First exercise with the TTL formatter

In [ZoneFile.GetTtlString](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ZoneFile.cs#L218-L260), a zero check inside the final `else` is already implied by the preceding positive check on an unsigned remainder. Copying that branch structure would introduce a condition that cannot vary on that path.

The [S00 reference](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) supplies the frozen strings. The [S02 observations](../evidence/s02/decisions.json) cover two separate Rust guards. The [13-case refresh](../evidence/s02/decisions-856e2d6f.json) reproduced the formatter and legacy envelope branch vectors after cached TTL rounding moved the formatter guards to lines 103 and 109. The hypothetical compound expression `remaining > 0 || output.is_empty()` below illustrates short-circuit reasoning only. Let A and B be its left and right conditions. These illustrative pairs earn no Rust coverage credit.

| Existing case ID | Seconds | State before this decision | A | B | Append seconds |
|---|---:|---|:---:|:---:|:---:|
| `S02-TTL-018` | 3600 | Larger unit emitted, zero remainder | F | F | F |
| `S02-TTL-019` | 3630 | Larger unit emitted, 30 seconds left | T | – | T |
| `S02-TTL-015` | 0 | Empty output, zero remainder | F | T | T |

- **B** has a candidate pair in 018/015. A remains false.
- **A** has a candidate pair in 018/019. B is skipped in 019. Require independent evidence for the same nonempty prefix and an accepted completion rule. Leave A open if either is missing. A passing string comparison cannot establish that B was evaluated.
- As a negative control, reject 015/019 as a pair for either condition because both decision outcomes are true. Use the actual compiled guards for the application verdict.

## First DNS exercise

For `S03-RECURSE`, apply the [Q008 observer controls and Q009 dispatch checks](Technitium-Rust-Architecture.md#evidence-for-each-assertion). Use a cold, ordinary IN A query with no authoritative answer and no blocking rule. In S03 use a controlled authority miss and a resolver stub that counts calls. In S05 use a controlled upstream with a fixed answer. The [reference dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2933-L2950) checks recursion desired (RD) and permission after querying local authority.

| Proposed case | RD | Permitted | What to verify in the reference and candidate |
|---|:---:|:---:|---|
| `S03-RECURSE-001` | Yes | Yes | Recursive dispatch and the expected response. Verify upstream work from S05 |
| `S03-RECURSE-002` | No | Yes | REFUSED, no recursive call |
| `S03-RECURSE-003` | Yes | No | REFUSED, no recursive call |
| `S03-RECURSE-004` | No | No | REFUSED, no recursive call. Both inputs change relative to 001 |

[Historical daemon release observations](../evidence/s03/daemon-recursion-pair-e3ab05b.json)
repeat 001/002 with the same loopback permission policy and 001/003 with
explicit allow and deny policies, using a controlled synthetic UDP upstream.
The actual `tdnsd` guard at `tdns-engine/src/lib.rs:372` evaluates RD and
permission once per case. RD flips 0/1 to 1/0 while permission is skipped in
002; permission flips 0/1 to 1/0 with RD fixed in the policy cases. The
upstream receives one request in each allowed case and none in refused cases.
These are two eligible daemon release condition pairs pending independent
review, not a full recursion or six-scope coverage claim.

The [default daemon ledger](../evidence/s03/current/ledger.json) records 20 recursion candidates. Its four remaining slots (`4.0` through `7.0`) belong to referral checks on the unconfigured dispatcher. The [native referral tests](../evidence/s03/current/README.md) exercise a different compiled occurrence. Keep their results separate.

Check RCODE, RD, RA, dispatch path and call count. For a Rust guard shaped like `!rd || !permitted`, 001/003 exercises permission with RD fixed. In 001/002 the second operand is skipped in 002. Require independent evidence of the same precomputed permission under the completion rule before counting the RD pair. Reject 001/004 for unique cause because both inputs change.

In S06 repeat the miss against the real authority, then add a positive local answer. An earlier authoritative return exercises a different path and earns no credit for a bypassed recursion guard.

## Tool evaluation and acceptance

Treat `rust-MCDC` as an optional engineering prototype. Keep production, locked Rust 1.99.1 CI and offline replay independent of it. Any alternative measurement method must meet the same evidence rules. Record the version and limits actually demonstrated for each construct and target. A matching workspace version alone cannot establish compiler or collector compatibility.

| Stage | Required work | If evidence is insufficient |
|---|---|---|
| S00 | Link scope to reference behaviour. Capture the TTL strings twice and test the comparator as specified in the architecture. | Keep S00 open for missing reference evidence. Rust coverage does not apply yet. |
| S01 | Define the decision record and a separate, opt-in measurement job. Hand-check small compiled examples covering negation, singleton, repeated operands, nested short-circuiting, a returned Boolean and an unsupported construct. | Record which constructs the method can measure. Keep ordinary builds independent of tool availability. |
| S02 | Compare actual TTL paths with the worked exercise. Check instrumented and ordinary runs against the same expectations. Start critical measurement on legacy import guards. | Record missing capabilities and a follow-up. A pilot result cannot certify import logic. |
| S03–S14 | Inventory changed decisions, execute required cases in isolation and reproduce selected pairs from the raw evidence. Repeat integrated cases as adapters replace test doubles. | Carry unresolved critical items by ID into the slice record. Keep the affected coverage claim open. |
| S15 | Reconcile every declared target and feature set with the release candidate. Have a second reviewer reproduce the report and inspect remaining gaps. | Withhold a full-coverage claim if any obligation lacks proof. Require an explicit release decision for residual gaps. |

Before trusting a collector, demonstrate that the process rejects a wrong binary or source map, merged profiles without case identity, a lost event presented as a skip, a failed application test with plausible vectors and a pair crossing two builds. Remove one necessary test from a known complete example and verify that the expected occurrence reopens. A demo, successful tool exit or percentage from a line report cannot establish MC/DC.

For concurrency, follow a single request through its tasks. Keep per-request traces separate from stress tests. If the collector cannot attribute observations, use a controlled test of the actual decision and retain the independent integration test. Do not infer the decision from coincident replies.

## Record and reconcile results

Keep these linked records in the test evidence store. Use stable IDs across reruns and preserve earlier revisions. Publish only reviewed, sanitised summaries.

| Record | Minimum fields |
|---|---|
| Build | Build ID, candidate commit, lockfile digest, target, features, cfg, profile, compiler and LLVM identities, collector revision, options, executable and mapping digests, rule version |
| Obligation | Obligation ID, requirement, slice, area, source revision, Rust path and symbol, decision ID, ordered expression, build ID, compiled occurrence ID, condition ID, scope rationale |
| Observation | Observation ID, build and compiled occurrence IDs, case and run IDs, invocation ID, fixture digest, application verdict, ordered condition IDs and states, decision outcome, raw trace digest |
| Pair | Pair ID, obligation ID, policy and version, two observation IDs, non-target justification and any completion proof, reviewer and verdict |
| Gap | Gap ID, obligation ID or unresolved site, reason, supporting evidence, owner, next action, review decision and recheck trigger |

Assign each in-scope occurrence one current state per configuration and policy.

- **Covered** requires a reviewed pair. Apply the same two-case, same-build and application checks to a singleton, recording both outcomes.
- **Uncovered** means valid measurement lacks the necessary observations.
- **Blocked** includes unsupported constructs, incomplete analysis, invalid evidence and unresolved mapping.
- **Reviewed gap** records an accepted limitation or proven infeasibility. It contributes no coverage.

With a complete inventory, reconcile `total = covered + uncovered + blocked + reviewed gaps`. Show counts separately for compound conditions and singletons. Calculate each rate as `covered / total` only with a known, nonzero total. If the scope is incomplete or lost evidence obscures the denominator, show known counts and **unmeasured**. For a verified empty scope report **not applicable**. Never average configurations or round a partial result to 100%.

Rebuild totals from retained evidence in a clean directory without reading the earlier report. Require identical classifications and pair IDs. Reopen affected records when source, features, target, compiler, optimisation, mapping, collection, fixtures, application expectations or proof rules change. Preserve the earlier result and explain what superseded it. An instrumented run establishes only the tested build's behaviour. Repeat functional checks on the uninstrumented release build.

See the [Rust compiler coverage guide](https://doc.rust-lang.org/rustc/instrument-coverage.html) and [LLVM's explanation of condition independence](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html#interpreting-reports). Use these for background only. Apply the project rules above to the measured Rust build.
