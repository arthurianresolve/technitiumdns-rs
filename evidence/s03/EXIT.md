# S03 functional acceptance

**S03 is open.** The original acceptance below covers the tested transport
and dispatcher scope. The independent audit approved the scoped Q045 link-local
reply-source deviation; [Q045](Q045-REVIEW-HANDOFF.md) remains open for measured
structural coverage and slice acceptance. The pinned-original result and
per-reply source variation are in [the paired two-interface report](multi-interface-udp/paired-interface-report.json).

The [earlier follow-up](FOLLOWUP-2026-12-22.md), [PROXY ingress](PROXY.md),
[DoT daemon pairs](DOT-DAEMON-PAIR-REVIEW.md) and [UDP ANY pairs](UDP-ANY-PAIR-REVIEW.md)
retain their recorded scopes.

The [operational improvement plan](OPERATIONAL-IMPROVEMENTS.md) orders the six
material transport recommendations and identifies shared verification work.
The [transport counter implementation](TRANSPORT-COUNTERS.md) reopens affected
source-bound evidence for the current candidate. The existing release ledgers
remain historical at their recorded builds.
The [two-interface UDP extension](multi-interface-udp/README.md) adds functional
evidence for duplicate link-local addresses and reordered replies. Q045 and
independent structural review remain open.
The [connection lifecycle extension](POOL-LIFECYCLE.md) adds explicit DoT/DoH/DoQ
settings, opt-in native DoT/DoH and shared ownership through QUIC draining.
Original comparisons, independent review and measured coverage remain open.
The [encrypted-client admission extension](CLIENT-FAIRNESS.md) shares separate
connection, request and resolver-waiter budgets across encrypted listeners.
Its functional and pressure results do not close structural or independent review.
The [24 December validation](VALIDATION-2026-12-24.md) records current functional
checks, the [UDP prototype evaluation](udp-batch-evaluation/README.md) and the
[upstream TLS dependency](TLS-FIRST-FLIGHT.md). The [first 120 reply trials](udp-reply-evaluation/README.md)
and [120 concurrent samples](udp-reply-evaluation/CONCURRENT.md) both support
deferring production batching. The [queue trials](udp-queue-evaluation/README.md)
and [adaptive trials](udp-adaptive-evaluation/README.md) added 384 processes.
Fixed batching with reuse exceeded the throughput threshold in all four
schedules and met the full rule twice. The [dedicated receiver](udp-waitone-evaluation/README.md),
[larger queue](udp-buffered-evaluation/README.md), [bounded polling](udp-poll-evaluation/README.md)
and [combined experiment](udp-poll-queue-evaluation/README.md) added 720 processes.
The combination cleared p99 against both controls twice. It passed every
limit against default copy twice. One pair lost 366 extra packets against
doubled-queue copy. Production batching, current structural coverage and
independent review remain open.

Codex reviewed the controlled transport and dispatcher scope on 2026-12-15 UTC.
The tested implementation is `ceb56e839d772d8590edcaaecd8b3575546d754f` on
Linux x86_64 with Rust 1.99.1 and default workspace features. The Cargo lockfile
SHA-256 is `44cd516dc52dca224cab8372270abcf1eb565b6170e42df49f4a602c5346c9a5`.
The prerequisite references are the [S00 source build](../s00/build.json),
[S01 workspace review](../s01/REVIEW.md) and [S02 acceptance](../s02/ACCEPTANCE.md).

## Current structural coverage follow-up

<!-- replay status -->

- Selected [S03 transport inventory](current-refresh-281598fe/summary.json) from `281598fe`.
- [Replay at `c0a58dcd`](../material-improvements/replay-c0a58dcd.json) recorded `transport-inventory` as **failed**.

<!-- end replay status -->

The [`b142287c` inventory](current-refresh-b142287c/summary.json) records
3,685 compiled occurrences, six functions with ambiguous mappings and 127
functions without linked counters. The [earlier inventory](current-refresh-83de0832/summary.json)
had 3,602 occurrences and 132 counterless functions. Neither inventory
grants pair credit. The release denominator and coverage percentage remain
undetermined.

The [release](release-harness-current-a6495687/README.md),
[UDP receive](receive-harness-a6495687/README.md) and
[listener TLS](listener-tls-current-a6495687/README.md) harnesses were
requalified against runtime source `a6495687369a7cdc0669f13a57780d267bea6994`.
Each has two independently built and audited runs. The older `035e6622`
reports remain archived and are checked as historical evidence. These runs
replace only the source-stale harness observations: they add no accepted
MC/DC credit and do not update the incomplete six-scope inventory, release
denominator or coverage percentage. Independent review remains open.

### Structural evidence at `a7330b6f`

The [inventory at `a7330b6f`](current-refresh-a7330b6f/README.md) accounts
for all 3,536 LLVM branch records across 2,442 spans. It identifies 3,221
compiled occurrences and 315 named folds. The five additional occurrences
since the [previous build](current-refresh-d91aae8d/README.md) came from
the resolver reply code. Two symbols still have duplicate physical counter
blocks, and 122 functions lack linked counters.

All 58 daemon profiles and 58 ordinary controls passed, as did all 16
multi-interface UDP replies. The [three transport harnesses](receive-harness-a7330b6f/README.md)
reproduced 40 profiles on separate binaries. The [S04 feed replay](../s04/feed-status/README.md)
also passed all 18 profiles. Eleven daemon pairs and ten harness pairs await
independent review. Q045, the release denominator and MC/DC acceptance remain open.

### Earlier structural evidence

The [`4ca5ab89` inventory](current-refresh-4ca5ab89/README.md) accounted for
3,244 LLVM project branch records. All 58 profiles, 58 ordinary controls
and 16 multi-interface replies passed on that build.

The [historical HTTP size campaign](http-physical-pairs/README.md) separates both
physical records in 36 isolated raw profiles. Three candidate pairs have
matching ordinary controls. Completed POST bodies still lack an observed
upper-bound rejection in the helper. The same gap remains after the replay.
No pair has independent approval.

The [listener socket campaign](listener-socket-pairs/README.md)
uses the unique physical block for `socket_matches` to link four candidate
pairs to twelve reconstructed profiles and twelve ordinary daemon controls.
These shared S03/S04 observations leave Q045 structural coverage and slice
acceptance open. The scoped link-local deviation disposition is recorded in
[the independent audit](Q045-DEVIATION-DISPOSITION-REVIEW.md).

The [earlier mapping dispositions](current-refresh-1773846f/MAPPING-DISPOSITIONS.md)
explain four duplicate mapping names using the exact ELF records. Two symbols
have one physical block and two have duplicate blocks still requiring per-copy
attribution. Nine exported branch spans reconcile; the 120 counterless functions
and complete critical denominator remain open. No new pair is accepted.

The [historical checker repair](EVIDENCE-QUALIFICATION.md) keeps archived source
proofs and mutation tests reproducible while default qualification still rejects
stale runtime evidence. It does not add accepted condition-pair or review credit.

The [admission-option campaign](client-admission-cli/README.md) adds four
candidates on its recorded build with ten reconstructed raw profiles and ordinary
process controls. It grants no accepted coverage credit. Operational admission
and lifecycle gates, the critical denominator and independent review remain open.

The [1773846f refresh](current-refresh-1773846f/README.md) binds the changed
operational runtime to a fresh source/compiler/ELF inventory. It reconciles
3,216 project file records with zero unexplained residuals, while retaining
four duplicate names and 120 counterless functions. It grants no
new condition-pair or denominator credit. The ledgers below remain historical.

The [archived `b83dc4c1` release evidence](current/README.md) supersedes this
record's early decision observations. The primary ledger has 265 candidate
pairs and 125 open slots. The S03 transport supplement has 66 candidates
and 28 open slots. The [shared ledger](current/README.md#shared-slot-measurements-and-isolated-pairs)
has 102 candidates and 670 open slots across multiple slices. All three
ledgers await independent review. The [ECS length candidate](current/ECS-PATTERN-HARDWARE.md)
overlaps shared slot `334.0` and leaves it open.

The [nested CLI proofs](current/NESTED-DECISIONS.md) account for all 21
primitive slots in native/legacy isolation, resolver-limit dependencies and
ingress-limit dependencies: 19 candidate pairs and two source-constrained
gaps pending review. Source-only decisions, missing counters and the complete
critical release denominator remain open. S03 has no full MC/DC acceptance. The [invocation-attribution follow-up](current/INVOCATION-ATTRIBUTION.md)
adds four source-bounded helper candidates, three affecting S03, and
compiler controls for single Option-presence guards.

## Original functional acceptance

This record supersedes the earlier S03 exit assessment. The implementation
agent performed the technical review. Independent release review is due in S15.

| Gate | Recorded result |
| --- | --- |
| UDP, TCP and ordered dispatch | Real sockets covered admission, partial frames, pipelining, peer identity, bounded shutdown and UDP-to-TCP retry. Hook registration order and terminal controller actions passed. [Ingress review](REVIEW.md) |
| Q009 r2 recursion | One permitted miss reached the resolver. Three completed refusal trials recorded zero entries. Interrupted and absent controls could not certify zero. S05 and S06 reruns remain scheduled. [Recursion review](RECURSION.md) |
| Q021 r2 unsigned replies | The reference and Rust matched 18 TXT byte pairs, eight service RRset cases and three SOA layouts. Rust rejects the malformed SOA boundary recorded in the comparison. S07 must repeat signed response and transfer cases. [UDP budget review](UDP-BUDGET.md) |
| Q031 r2 outbound source selection | The latest paired run matched 34 requests, 20 connection accepts per backend and six typed fresh-bind failures. The changed-source negative still failed and the new expired UDP and TCP regressions passed. The S05 and S09 reruns remain scheduled. [Paired egress review](EGRESS-PAIRED.md), [latest comparison](egress-deadline-replay.json) |
| Trusted PROXY | Dedicated TCP and UDP endpoints passed trust and malformed-input tests. Both backends enforced ordered CIDR precedence and returned five identical DNS replies. The v1-on-UDP difference is recorded. [Transport interoperability](TRANSPORT-INTEROP.md) |
| TLS, HTTP and QUIC | Eight Rust socket and key-validation tests passed. The paired DoT, DoH2, DoH3 and DoQ runs matched eight DNS replies and reproduced the documented DoH cache-header difference. DoH2, DoH3 and DoQ peer resets each cancelled an observed active lookup ahead of its request deadline. Each connection answered a later query. [Paired replay](transport-interop-replay.json), [transport interoperability](TRANSPORT-INTEROP.md) |
| S03 decision observations | Separate nightly builds attributed two recursion guard conditions and the two operands of the UDP glue retry. The release decision inventory and structural totals remain open. [Decision observations](DECISIONS.md) |

The DoH3 regression held a lookup after complete body receipt, reset the
response stream and observed lookup drop within one second against a 30-second
request deadline. The original Rust test of that condition elapsed after one
second before the fix. A separate incomplete-body reset produced zero dispatch
entries. Both expired egress regressions failed before the deadline fix. UDP
returned a socket and the TCP peer accepted an expired attempt. Both tests now
observe timeout before I/O, including a bounded TCP observation window.

The S03 functional exit is accepted for the controlled scopes above. The
recorded SOA length validation, PROXY v1 datagram requirement and explicit DoH
`no-store` header are reviewed differences for their stated cases. The S03
maintainer owns the open dispatcher, UDP, framing, PROXY and encrypted
decision inventory. The S05 resolver and S09 settings owners repeat Q031 with
published settings and real connection reuse. S05 and S06 repeat Q009 and
S07 repeats Q021 with signed records and transfers. S15 owns final coverage
reconciliation and independent release review. Reopen affected assertions on
changes to transport behavior, comparison inputs or either pinned reference.
The next slice prepares independent core and Advanced Blocking feed fixtures
for Q022 under S04.

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked
cargo +1.99.1 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.99.1 test --workspace --locked
cargo +1.99.1 audit --deny warnings
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
tools/reference/capture_transport.sh
tools/transport/check_egress.sh
tools/transport/check_egress.sh --reference
python3 tools/transport/egress_peer.py pair CANDIDATE_DIR REFERENCE_DIR OUTPUT_JSON
python3 tools/decision-coverage/s03_recursion.py --replay RECURSION_DIR
python3 tools/decision-coverage/s03_udp.py
CARGO_NET_OFFLINE=true python3 packaging/linux/package.py
```

All 64 ordinary workspace tests passed. The separate Q031 namespace runs,
paired encrypted/PROXY replay, optional decision probes, strict Clippy,
RustSec audit, offline evidence, pinned API plan check and Linux package
passed. The package was built offline without .NET. Its SHA-256 is
`7627991fa84d01dd17fc4b117497cb3fe9d5b7a9b1d7fa66d675f94f1b8f285a`.
