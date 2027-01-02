# S03 decision observations

## Current six-scope release mapping

The source-bound inventory for `4c99e593` is the [current refresh](current-refresh-4c99e593/README.md).
It binds a fresh optimized condition-instrumented daemon, source inventory,
and six-scope mapping to that exact `dev` revision. The map contains 889 unique
candidate spans across 1,299 scope memberships, 1,040 shared sites awaiting
owner review, and 15 functions with an open primary owner. It grants no
accepted pair credit; the release denominator and coverage percentage remain
unset.

The separate [current-source Q045 release capture](udp-destination-daemon-current-4689c2e4.json)
uses the `4689c2e4` binary and inventory recorded in that capture. The 4c99e593
update changed evidence tooling and records, not Rust runtime inputs, so its
runtime source remains equivalent to the selected cohort. The capture records
D01 and D03 candidate pairs from repeated wildcard and concrete listener
cases. Both remain pending independent review and receive zero accepted
coverage credit. Q045's full structural coverage and S03 acceptance remain open.

## Historical six-scope source evidence

The [`281598fe` cohort](current-refresh-281598fe/README.md) is historical. It
contains a release-bound six-scope map at
[`release-scope-mapping.json`](current-refresh-281598fe/release-scope-mapping.json).
Its source inventory and map were regenerated from the retained build,
profile, LLVM export, and source snapshot after the syntax parser gained
support for Rust expressions passed to unqualified `format!`. The regenerated
map preserves 889 candidate source spans and six scope-specific inventories.
Its source crosswalk finds 1,349 exact condition facts and 829 exact decision
facts, with no compiled source span missing a condition-fact candidate. These
are candidates, not an accepted critical denominator or coverage percentage.

The parser records the `if answer.secure` condition inside
`crates/tdns-resolver/src/reply.rs:724`; it does not expand the macro or
interpret other macro token languages. This closes the missing source-fact
classification for that site. Ownership, condition-to-occurrence attribution,
per-case release pairs, and full critical coverage remain open.

Source classification, shared S03/S05 ownership, exact condition-to-occurrence
attribution, per-case release pairs, and the complete critical denominator
remain open. The previous [`b882dd79` map](current-refresh-b882dd79/release-scope-mapping.json)
is retained as historical evidence. The older
[`critical-coverage-status.json`](critical-coverage-status.json) is tied to
source `25cdaf3c` and is historical. The 281598fe map remains a historical
source and occurrence crosswalk; it grants no pair credit or coverage percentage.

The optional probe measured the compiled `Dispatcher::route` guard on the
source and tests in `d9d20cc5c5a9a734053afe33a28c72cfb21317c1`. Its
[observation manifest](recursion-decisions.json) records the source, compiler,
binary, tool, lockfile, individual profile and coverage-export digests. The
ordinary Rust 1.99.1 run and the separate nightly build passed the same four
application assertions. The nightly uses `condition` instrumentation with LLVM
23.1.5. No opt-in tool enters the MSRV build.

The ordered conditions are `!query.recursion_desired()`, then `!allowed`. Each
case ran in a separate process with one correlated UDP question and one
evaluation of the same compiled guard. The refusal body's counter identified
the decision outcome. A zero counter denotes a skipped second operand only
when the first operand evaluated true in that attributed guard and the
compiler map contains both occurrences.

| Case | RD absent | Permission denied | Refusal body executed |
| --- | --- | --- | --- |
| S03-RECURSE-001 | F | F | No |
| S03-RECURSE-002 | T | Skipped | Yes |
| S03-RECURSE-003 | F | T | Yes |
| S03-RECURSE-004 | T | Skipped | Yes |

Cases 001 and 003 isolate permission with RD held true. Cases 001 and 002
change RD. An independent application witness holds the immutable precomputed
permission true for the same kernel peer. The compiler counter still identifies
the second occurrence in 002 as skipped. Cases 001 and 004 change both inputs
and fail the pair rule. A separate replay of the retained process evidence
reproduced the [pair report](recursion-pairs.json) byte for byte and rejected
eight controls. The tested compiler emitted zero native MC/DC records at the
attributed recursion occurrence.

Four separately profiled UDP socket cases observed the [glue retry decision](udp-glue-decisions.json)
and its retry branch. Cases 001 and 002 hold the single immutable MX question
fixed while varying glue. Cases 001 and 003 hold glue present and vary the
question from MX to TXT. Case 004 observes a complete answer after glue removal.
The recorded pairs apply to those attributed test-build occurrences. The
release build decision denominator and MC/DC total remain unmeasured.

| Area | Changed production decisions and evidence status |
| --- | --- |
| S03-RECURSE | The recursion guard has per-occurrence observations. The standard query and class guards, control hook exits and ordinary UDP ANY handling have functional checks. Other dispatcher occurrences need structural attribution. |
| S03-UDP | The glue retry has two attributed operands. The unsigned UDP boundaries have a paired run. Admission, length bounds, response budget, optional EDNS, minimal TC and other encoding decisions still need structural attribution. |
| S03-EGRESS | Q031 has paired outcome evidence. The expired UDP and TCP regressions prove deadline enforcement at the socket boundary. Family selection, optional source bind, scope validation, deadline and encrypted negotiation still need structural attribution. Connection reuse requires the S05 integration. |
| Stream and PROXY | Length framing, timeout, immediate-peer trust, version, family, transport, header bounds and TLV framing have socket tests. Relevant condition paths are unmeasured. |
| Encrypted listeners | TLS and ALPN admission, DoH method and body validation, QUIC stream admission and DoQ framing have socket tests. Relevant condition paths are unmeasured. |

Run `python3 tools/decision-coverage/s03_recursion.py` with the installed
`nightly-2026-11-09` and matching LLVM tools. The script creates an ignored
scratch directory for the build and separate raw profiles. The initial manual
instrumentation command left build-script profiles in the checkout root. Those
profiles were retained under the ignored run directory. The reproducible
script puts build-script profiles in its scratch directory immediately. Use
`python3 tools/decision-coverage/s03_recursion.py --replay RECURSION_DIR` from
the commit recorded in the pair report to reproduce the retained run. The
replay checks the recorded lockfile against that checkout. Run
`python3 tools/decision-coverage/s03_udp.py` for the UDP glue observations.

## S04 dispatcher rerun

The recursion collector reran on `586ce590029b30c02e145075d0628c2cd1bd3ad1`
after the production dispatch path gained opt-in policy and the resolver
availability bit. Both guard pairs reproduced against the new compiled site.
All eight collector controls rejected the intended change. The historical S03
and current S04 binary observations remain separately identified.
[Compiled rerun](recursion-policy-replay.json)

The UDP collector reran on `68818b490f78b985516092a3a4228d9c3b569531` after
oversized DNS replies gained EDE removal ahead of the budget retry. All four
socket observations reproduced their earlier operand paths and outcomes.
Both recorded glue-retry pairs remain eligible on the new compiled site.
[Compiled UDP rerun](udp-policy-replay.json)

Both collectors reran on `01c76a8ae3e0b76bcfd2cbb7be876dda814deb8f` after
the dispatcher gained Advanced Blocking. Each recorded four observations
and confirmed the two eligible pairs at its compiled site. The recursion
collector repeated its eight rejection controls. These observations cover
the existing recursion guard and glue retry. Advanced Blocking decisions
still need their own structural coverage.
[Recursion rerun](recursion-advanced-blocking-replay.json) · [UDP rerun](udp-advanced-blocking-replay.json)

The bounded regex implementation changed the dispatcher and lockfile again.
On `6da7ef5`, the collectors each repeated four socket observations and
confirmed both pairs for their respective sites. The recursion collector
rejected all eight controls. Regex policy decisions remain outside these two
probes.
[Recursion rerun with regex](recursion-advanced-regex-replay.json) · [UDP rerun with regex](udp-advanced-regex-replay.json)

After the dispatcher began passing Advanced Forwarding routes to the resolver,
both collectors reran on `8a9fa32298bbe8bd2a3ab2afdbd21e4bc8c5c881`. Each
recorded four observations and confirmed both pairs at its compiled site. The
recursion collector rejected all eight controls. Structural coverage of the
forwarding decisions remains unmeasured.
[Recursion rerun with forwarding](recursion-forwarding-replay.json) · [UDP rerun with forwarding](udp-forwarding-replay.json)

Both collectors reran on `656b8389e192250e8ce0da7eab4a72cfe2792260` after
recursive answers gained CNAME policy checks. Each repeated four observations
and confirmed both pairs at its compiled site. The recursion collector
rejected all eight controls. CNAME policy decisions still need structural
attribution.
[Recursion rerun with CNAME policy](recursion-cname-replay.json) · [UDP rerun with CNAME policy](udp-cname-replay.json)

The AdGuard Upstream importer changed the forwarding route representation
and lockfile. Both collectors reran on `b0a499706579889e8293fe114c074ba7672d4732`
and confirmed four observations and two eligible pairs at their respective
sites. The recursion collector rejected all eight controls. This replay
covers the existing recursion and glue-retry decisions.
[Recursion rerun with file import](recursion-adguard-replay.json) · [UDP rerun with file import](udp-adguard-replay.json)

Both collectors reran on `9273f2641e5e594e25d13eb4e5745030f7db5eb6` after
the dispatcher began finalizing EDNS at the client boundary. They reproduced
four observations and two eligible pairs at each existing site. The recursion
collector rejected all eight controls. Structural attribution of the new
EDNS decision remains open.
[Recursion rerun](recursion-edns-finalization-replay.json) · [UDP rerun](udp-edns-finalization-replay.json)

The collectors reran on `e3602c6a93c3d8f0cf3c5167e5156332eb71432c` after
the forwarding selector restored the pinned declaration order. Each
recorded four observations and two eligible pairs at its existing site.
The recursion collector rejected eight controls and reproduced its
observations from the retained profiles. The new forwarding and legacy
import decisions still need structural attribution.
[Recursion rerun](recursion-forwarding-parity-replay.json) · [UDP rerun](udp-forwarding-parity-replay.json)

The collectors reran on `74c178f8448f212576b8c4aa8024ad0b67601206` after
the classic listener and UDP fixtures began sharing a paired socket binder.
Each collector again recorded four observations and two eligible pairs at
its existing site. The recursion collector rejected eight controls. The new
startup retry has separate socket observations and still needs structural
attribution.
[Recursion rerun](recursion-dns-bind-replay.json) · [UDP rerun](udp-dns-bind-replay.json) · [Bind observations](UDP-BUDGET.md)

## Q045 destination and current-source rerun

The current-source follow-up in [canonical-peer condition pairs](canonical-peer-condition-pairs.md)
splits historical `canonical_peer` slot `106.0` into the IPv6-family and
IPv4-mapped conditions. Three instrumented default-feature release-daemon
cases map both outcomes for both compiled conditions at the live `tdnsd`
occurrence; an independent review passed both pair comparisons. This closes
that scoped daemon measurement gap without changing the historical
`b83dc4c1` ledgers or the broader S03 release denominator.

On source commit `25cdaf3ca3620f66f2eece1454dcac5a3747ff9b`, the recursion
and UDP glue collectors each repeated four passing application observations
and their two eligible condition pairs in separate nightly test builds.
The recursion collector rejected eight negative controls. These are
[recursion observations](recursion-counter-replay-25cdaf3.json) and
[UDP glue observations](udp-counter-replay-25cdaf3.json) for the unchanged
runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`.

The new [UDP destination collector](../../tools/decision-coverage/s03_udp_destination.py)
measured three actual `Destination` guard sites in a single instrumented
Linux test build. Distinct passing wildcard IPv6 and concrete IPv4 socket
cases each evaluated `Destination::new` and `Destination::send` exactly once.
Their branch counts were `1/0` and `0/1`, yielding two eligible singleton
pairs. The collector rejected a wrong binary, wrong source map, merged
profiles, cross-build pair, same-case pair, removed case, lost event and
failed application assertion. [Compiled observations](udp-destination-decisions-25cdaf3.json)
retain binary, profile and coverage digests. The `Destination::receive`
branch was seen three and four times per listener test, so those observations
have **no pair credit**. A separate [single-receive harness](udp-destination-harness-pairs-2ea9ffb.json)
compiled the same source under the nightly release profile and measured one
evaluation for each outcome of the receive and truncation guards in two trials.
It has no daemon release credit.
Packet-info, peer parsing, IPv6 scope,
destination validation, retry and send-family sites in the same file remain
unmeasured. The [Linux site inventory](UDP-DEST-SITE-INVENTORY.md) lists the
ten emitted branch-map sites, their observed counts and the source constructs
the tested compiler map did not classify. Its
[site map](udp-destination-site-map-25cdaf3.json) ties all ten rows to the same
binary and separately exported test profiles.

The current-source follow-up at `0af69debcbb78ac4adff14f9b963bcb38573bd2d`
replayed four retained default-feature release-daemon profiles for Q045.
The [source-attributed report](s03-q045-current-source.json)
maps candidate D01 and D03 pairs to the live `tdnsd` occurrence. D01's two
evaluations per daemon are attributed to `bind_dns` and `serve_datagrams`;
the recorded `dns.rs` flow binds one UDP socket, retains it in `Listener::Dns`,
and dispatches that socket to `serve_udp`. D03 is evaluated once per daemon.
Both pairs remain pending independent review. Accepted credit is zero, and
the release denominator and percentage remain unset. The companion report
replays the original profile bytes; it does not claim another daemon capture.

A locked, default-feature `tdnsd` release build at `a7dd593` with Rust
1.99.1 produced a valid `--help` profile, but its LLVM export emitted zero
branch records. A separate pinned nightly build in the same release profile
emitted 26,876 branch outcomes across the binary, including dependencies;
63 project crate files account for 4,180 of those mapped outcomes, with 20
in `udp_destination.rs`. The
[release instrumentation record](release-instrumentation-a7dd593.json)
retains binary, build, profile and summary digests and the per-file project
map. The `--help` execution never enters the DNS service. These are compiler
mapping counts, not a critical denominator, reviewed source classification,
or condition-pair coverage. The nightly compiler also differs from the MSRV
compiler; reconciling its sites against the release source remains open.

A separate [release-profile harness review](RELEASE-PAIR-REVIEW.md) adds one
eligible EGRESS deadline pair and three TLS policy pairs. Two independently
run synthetic-certificate trials and raw-profile replay agreed. Their
compiled occurrences belong to the harness-linked transport library, not
the measured `tdnsd` binary. The offline verifier checks source and binary
identities, per-case profiles, application outcomes and pair attribution.

A [historical listener TLS harness](LISTENER-TLS-PAIR-REVIEW.md) retains its
original version-selection observations at the recorded producer commit. The
[current-source campaign](LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification)
maps DoT handshake deadline and TLS-result conditions separately across two
independent builds and twenty replayed profiles. The QUIC and hybrid-policy
candidate pairs remain shared with `S03-EARLY` and canonically owned by
`S03-TLS-POLICY`; the two handshake pairs belong to `S03-EARLY`. All four
current pairs remain pending independent review. This harness grants no
`tdnsd` release credit and does not prove the full early-data dispatch path.

The [replay after the signature-expiry correction](receive-harness-a7330b6f/README.md)
covers all three harnesses. Its 40 profiles produced ten candidate pairs.
Review each pair against the compiled occurrence in that build.

The [earlier egress/TLS release harness](release-harness-current-30cd01f2/README.md)
repeats the four frozen deadline and TLS-policy cases in two independent
optimized builds. Eight profiles reconstruct and all seven controls are
rejected per build. Four pairs remain pending review with zero accepted
coverage credit. The [UDP receive harness at `30cd01f2`](receive-harness-30cd01f2/README.md)
repeats wildcard, concrete and truncated packet cases in two independent
builds. Twelve profiles reconstruct and all seven controls are rejected per
build. Its two pairs also remain pending review with zero accepted credit.
Neither harness grants daemon release coverage.

A [source-validation harness](EGRESS-SOURCE-PAIR-REVIEW.md) replayed 24 profiles
for twelve `OutboundSources::new` inputs. Ten leaf condition sites had isolated
masking pairs; the two outer decision outcomes remain separate from that
count. The source-only, skipped and unpaired egress paths remain visible.

The [six-scope source review](RELEASE-SOURCE-CLASSIFICATION.md) now records
188 mapped candidate memberships at 185 distinct source locations and names
the remaining unsupported constructs. It also retains two source-only native
TLS setup obligations with no emitted branch records. Its source-range map is
tied to the nightly `tdnsd` release binary, but classification and isolated
evaluations are still incomplete. Candidate counts do not supply a denominator.

## S03 pair counts by build

The [checked status](critical-coverage-status.json) distinguishes six eligible
nightly test-build pairs from 19 release-profile harness pairs. The two
listener TLS pairs shared with early-data handling count once under TLS policy.

The [daemon ledger](daemon-branch-ledger.json) tracks 355 candidate
occurrences across six scopes. The [reconciliation](RELEASE-SOURCE-CLASSIFICATION.md)
accounts for all 94 folded records. The ledger distinguishes 170 unique-cause-compatible
pairs and nine masking pairs. Another 176 compiled occurrences remain
unpaired. Each carries its missing observation or source constraint.
Independent review is pending.

Keep the three build counts separate. The six critical scopes still lack a
complete release decision inventory. The release denominator and MC/DC
percentage remain **unmeasured** under the
[decision protocol](../../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md).
