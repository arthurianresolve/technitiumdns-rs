# DNSCrypt extension review, 17 December 2026

**Release held.** The functional checks below cover the optional Linux transport in [60fcb21](https://github.com/arthurianresolve/technitiumdns-rs/commit/60fcb2163d701228196b74655dd45264b1e889dc). This is a Rust-only extension. No Technitium API contract, migration slice or live configuration changes status here. Follow the [case register and reproduction commands](../../technitiumdns-rs/Technitium-Rust-DNSCrypt.md#verification-plan).

## Functional results

Linux x86_64, Rust 1.99.1, Go 1.27.5, Python 3.12.16 and Node 24.24.0. The locked default workspace passed 245 tests. The DNSCrypt workspace passed 248. Each had 11 ignored development probes. Both Clippy runs used all targets and denied warnings. Formatting, API plan consistency, evidence replay and the locked advisory scan passed. The API check excluded upstream drift. Only the private-root tests enabled fixture roots.

| Case | Independent input and required result | Observation |
|---|---|---|
| S03-DC-001 to 003 | Published protocol packet, altered and expired records, overlapping keys, replay and fixed storage bounds | Protocol tests passed. The 8,193rd distinct nonce evicted the oldest, and the key cache retained 512 entries. No claim about replay after restart. |
| S03-DC-004, Q021 | Independently signed large answer via AdGuard client and server. Require retained question and ID, empty TC over encrypted UDP, then AD, all 48 distinct A records and RRSIG over encrypted TCP | Passed in all eight combinations twice. The Rust packet test separately compared encrypted length with the request budget. |
| S03-DC-005 | dnscrypt-proxy 2.1.8 using default or forced TCP to tdnsd with dnsdist 1.9.16 or Unbound 1.26.2 upstream | Four combinations returned 192.0.2.9 twice. |
| S04-DC-001, S05-DC-001 | Invalid stamp, conflicting route and failed certificate discovery | Rust tests passed for atomic import and provider-only discovery. |
| S05-DC-002, Q031 | AdGuard client and server, IPv4 and IPv6, XChaCha20 and XSalsa20 upstream, UDP and TCP ingress and encrypted upstream retry | Two passes with explicit source and serial assertions. See the separate namespace check below. |
| S05-DC-002, Q033 | Go signs an Ed25519 root and A set, then changes one address after signing. The two views use different validation policies. The first is queried again after the second. | Two fresh runs of 256 responses and 96 ordered peer observations each. Both families, both suites and direct UDP or forced TCP retry passed. |
| S09-DC-001 | No access file, invalid permissions and role pairs, wrong host or origin, invalid credentials, read, denied write, rejected and successful reload | Two daemon passes. Only public schedule fields, stamp and reload permission were returned. Audit contained the role and outcome. Node ran the shipped script against a DOM substitute, including confirmation, status errors and clearing old data. No visual browser sign-off. |
| S14-DC-001 | Publish 1, reject malformed replacement, overlap 1+2, withdraw 1, restart with 2, expire 2, restore 1 | Two passes. DNS TXT discovery and management state agreed. The real expiry timer removed the last entry. Discovery timed out until recovery. The Rust clock-step test covered signed boundaries, forward pruning and rollback without reviving retired entries. |

The signed driver compared successful and bogus replies over UDP and TCP, including cached replies and UDP checking-disabled controls. Checked bogus queries returned SERVFAIL with no AD or answers, EDE 6 with EDNS and no OPT without EDNS. A CD query could return altered data without AD. The next checked query still failed. The validating view set AD on valid DO queries. The other view never asserted AD. The observer checked source, protocol, owner, type, CD, DO and the complete ordered upstream sequence. A valid DNSKEY response and a successful lookup at each peer serve as positive controls. No production trust anchor or DNS service was used.

### Q031 namespace replay

The [implementation run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49944258989/job/153939845735) is the source of the Q031 verdict. Require two successful DNSCrypt peer replays in the final step. The local workspace denied netlink access, so local controls exercised available and absent sources separately. The workflow uses a disposable Linux network namespace to add, remove and restore documentation addresses. Each family has a pinned source route and an automatic control. Expect SERVFAIL with no upstream application query while the pinned address is absent, successful automatic queries throughout and restored UDP and TCP sources after re-addition. This tests live binding on new exchanges. It does not cover the future Technitium settings API or physical interfaces.

## S15-DC-001 transport measurements

The [24 per-process samples](benchmark.jsonl) cover three rotated passes on a shared Linux x86_64 environment reporting AMD EPYC 9V74. Each row is a new process with a fresh identity. The direct driver uses AdGuardTeam/dnscrypt v0.0.3 with UDP discovery even when the data leg uses TCP. Each direct cold query rediscovers the certificate. Warm queries reuse key material. The proxy uses its own session with caching off and a local plaintext UDP driver. Its link column describes the encrypted leg to tdnsd. The client checked ID, result code and 192.0.2.9. The servers used a local zone, static data or a spoof rule. These are transport measurements with different server internals.

Times are microseconds for successful responses. Columns show the median of three per-run statistics, except total losses and maximum resident high-water mark. CPU is process time across the sample from Linux clock ticks. Proxy rows show tdnsd resource use, with separate proxy counters in the JSON. Direct phases per pass were 40 cold, 500 warm, 800 at four workers, 800 at eight, 256 at 32 and 150 sequential recovery requests. Proxy samples omit cold. Each exchange had a 300 ms deadline. Pooled loss denominators are 2,400, 2,400 and 768.

| Server | Link | Cold p50 | Warm p50/p95/p99 | 8 workers QPS | Lost at 4/8/32 | Recovery p95 | CPU ms | Peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| dnsdist | tcp | 500 | 158/268/408 | 23020 | 0/0/0 | 270 | 310 | 17048 |
| dnsdist | udp | 439 | 100/220/366 | 18751 | 0/0/0 | 143 | 130 | 16688 |
| proxy-tdnsd | tcp | n/a | 262/537/1238 | 17889 | 0/0/13 | 297 | 150 | 7088 |
| proxy-tdnsd | udp | n/a | 170/363/723 | 21832 | 0/0/22 | 380 | 70 | 7096 |
| tdnsd | tcp | 479 | 82/197/301 | 27467 | 0/0/54 | 120 | 100 | 7104 |
| tdnsd | udp | 552 | 61/135/253 | 52345 | 0/0/48 | 84 | 50 | 7044 |
| unbound | tcp | 422 | 68/214/290 | 35466 | 0/0/0 | 130 | 60 | 8816 |
| unbound | udp | 376 | 45/151/294 | 71499 | 0/0/0 | 137 | 20 | 8776 |

All cold, warm and recovery windows had zero losses. The [pre-change direct samples](before.jsonl) had 53 TCP failures at eight workers and 583 at 32. After one scheduler yield and a bounded drain of completed tasks before refusing a full peer, the corresponding counts were 0 and 54. This change affects the shared TCP accept loop. The live-slot regression verifies refusal while a slot is held and subsequent reuse. Limits remained 16 per IP and 128 total. UDP still lost 48 of 768 burst requests. No evidence here identifies a need to shard the replay cache.

The first exploratory dnsdist TCP run failed during direct TCP certificate discovery. The comparison uses the same UDP discovery path for all three servers. Fresh discovery over TCP against dnsdist is outside these results. The proxy chain and AdGuard-to-tdnsd TCP discovery are separate checks.

**Open performance decision.** No dedicated host, agreed operating load or matched internal listener limits were available for all products. Repeat the [release protocol](../../technitiumdns-rs/Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks) with fixed CPU allocation, mixed names and cache states, sustained load, queue and allocation observations and an agreed loss and recovery budget. The burst results cannot support an unrestricted capacity claim.

## Paired Rust replay

The [six matched pairs per link](paired.json) compare f2cea2a with 08524f4 on the shared Linux workspace. The same Go driver, provider identity, local record, listener address and limits apply within each pair. The server and client used disjoint two-CPU affinity sets. The order alternated between baseline first and candidate first. Each trial started a new daemon. Both builds used MSRV release settings with DNSCrypt enabled and fixture roots disabled. The report retains executable digests, CPU sets, phase durations, throughput, latency, errors, CPU time and high-water RSS. It contains no host identifier or key material.

| Link | Clients | Prior losses | Candidate losses | Requests per build | Paired median QPS change | Paired median p95 change |
|---|---:|---:|---:|---:|---:|---:|
| UDP | 4 | 0 | 0 | 4,800 | +0.9% | +5.6% |
| UDP | 8 | 0 | 0 | 4,800 | +18.3% | −1.8% |
| TCP | 4 | 0 | 0 | 4,800 | −2.8% | +16.2% |
| TCP | 8 | 9 | 0 | 4,800 | +3.7% | −0.2% |
| UDP | 32 | 25 | 50 | 1,536 | −9.9% | −25.7% |
| TCP | 32 | 841 | 505 | 1,536 | −8.4% | +21.1% |

Ratios are computed per pair, then aggregated. Tail latency includes successful exchanges only. The 32-client burst exceeds the 16-slot per-source limit. Each candidate recovery window completed all 150 requests, 1,800 total. UDP recovery throughput was 19.1% lower than baseline. Do not combine these observations with the earlier unrestricted-CPU trial.

**Dedicated-host acceptance remains open.** CPU affinity alone cannot establish exclusivity. The proposed screening rule is zero loss at 4 and 8 clients, paired median throughput at least 90% and p95 at most 110% of baseline per link and concurrency, and no loss in recovery. The four-client TCP p95 misses that proposal. Obtain a reserved host and agree the operating load and limits before measuring for acceptance. Retain the reservation and host isolation record separately. Capture CPU topology, competing work, steal time and frequency policy. Repeat sustained, mixed-name and allocation windows under the S15 protocol. Do not infer the cause of the observed difference from this short trial.

From a full checkout, run `bash tools/transport/dnscrypt/run_paired.sh /path/to/new-report.json`. This builds both revisions in separate directories and leaves the toolchain defaults untouched. It requires Rust 1.99.1, Go 1.27.5, Python 3, Linux procfs and at least four allowed logical CPUs. Review the stored observations with `python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check`. The checker rejects missing or duplicate phases and inconsistent losses. It reports ratios without granting release approval.

## Decision evidence

[DC-TRACE-2](decisions.json) records 104 toggles at 57 protocol sites and 33 at 18 management sites. Of the 137 candidate pairs, 75 have both paths fully observed and 62 require a skipped-input proof. The one-based `requires_skip_proof` list names those targets at each site. A site may be a subexpression of another decision. These numbers cannot serve as a release denominator.

The [separate reproduction workflow](../../.github/workflows/dnscrypt-evidence.yml) runs the supplemental Rust cases in fresh, uninstrumented and instrumented release-profile test binaries. The observer copies the current workspace sources into private temporary directories. The two executable digests per section distinguish those builds. The current record uses a scoped `inputs` digest for the decision gate and a full `workspace` source digest for historical provenance. The broad workspace digest does not gate unrelated changes; every triggered workflow still compiles and replays both sections. Keep the prior [DC-TRACE-1 record](https://github.com/arthurianresolve/technitiumdns-rs/blob/08524f47d3bc6b1d071c355189581c8e3369df7d/evidence/dnscrypt/decisions.json) separate. Each section identifies the compiler, test binary, observer, inputs and event digest. The [observer](../../tools/decision-coverage/dnscrypt.py) wraps exact source expressions in temporary copies, preserving short circuit order. It executes one named test per binary with one test thread. Each row starts with a neutral case followed by one toggle per operand in order. A suffix such as @2 selects the second evaluation in that case. T and F are observed, a hyphen is a short-circuited operand, and the trailing value is the decision result. The driver checks the ordered prefix, length, outcome, expected path and application assertions. Negative observer controls reject missing and reordered operands, a changed outcome and an incomplete test. Replay compares the compiler, scoped source and event digests and case paths. Temporary paths may change binary hashes.

The local integrated `dev` run after `40f0c09` initially failed to compile its management supplement because `Config::bind` now requires `IngressLimits`. The fixture now supplies the default limit. The collector reuses one disposable Cargo target directory for its four builds, reducing repeated dependency compilation without reusing test binaries. Two release-profile captures before the fixture's final formatting produced the same site maps and event digests as the remote record; the second passed `--check`. A fresh formatted-fixture capture retained those maps and event digests and refreshed the source and executable digests in [DC-TRACE-2](decisions.json). A separate release-profile `--check` reproduced both sections from fresh binaries. At that revision the CI path filter followed all crate sources and workspace manifests for the broad input digest; it still triggers full replay on crate changes. These runs do not establish the release MC/DC denominator or review the skipped-input proofs.

After the 208-commit fast-forward to `60b431f`, [DNSCrypt CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49990917688) stopped at the strict `protocol.inputs` digest comparison. The collector includes every crate source in that digest, so later S05 resolver and authority changes made the record stale. Two independent local release-profile executions on Rust 1.99.1, the second with `--check`, reproduced the same 57 protocol and 18 management site maps and the same event digests. The refreshed record changes only both input digests and the management instrumented and plain executable digests. This is a provenance refresh, not additional MC/DC credit. The failed CI observation remains linked; rerun CI on the corrected commit before claiming the workflow passes.

At `c6affb1`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50000927337) failed before its management decision cases ran. Its disposable workspace copied `crates/` but omitted the two committed S05 joint ECS fixtures included by the new `tdnsd` test. The collector now copies exactly those fixtures, hashes them as source inputs, and the workflow watches both paths. A local Rust 1.99.1 release-profile `--check` compiled and ran the cases, then reported only the stale `protocol.inputs` digest. The subsequent fresh capture retained all 57 protocol and 18 management site maps and both event digests. Only the two input digests and the management binary digests changed. The raw CI failure and local build logs remain available; neither gives additional MC/DC credit. [Decision CI on `8eea65f`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50002453555) completed successfully.

At `fad6d00`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50025407213) again failed before management cases: the disposable copy lacked the newer S05 overlapping-ECS input and reference JSON included by `tdnsd` tests. The collector now copies all four compile-time S05 fixtures and checks its list against the source before building. The workflow path filter watches the added pair. An isolated Rust 1.99.1 release-profile capture and a second independent `--check` replay both completed. The refreshed [record](decisions.json) retains all 57 protocol and 18 management site maps and both event digests; only provenance input digests and management executable digests changed. This corrects the CI setup and earns no new MC/DC credit. CI on the corrected commit remains to be observed.

At `85cfb89`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50030943922) failed its input-digest comparison after S05 cache admission changed crate sources. The Rust 1.99.1 release-profile capture above this record reproduced the same 57 protocol and 18 management site maps, event digests, rule, profile and compiler. The refreshed record updates the two input digests and four executable digests. A fresh independent `--check` replay reproduced both sections, and [CI at `1dcdc77`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50034240463) passed. This is a provenance update only; it adds no MC/DC credit.

The decision workflow runs `dnscrypt.py --freshness` before installing Rust
or compiling its disposable copies. At this earlier revision it computed a
digest of every crate source, so an unrelated crate edit made both sections
stale. It cannot update evidence or award MC/DC credit. A changed decision
input requires a full release-profile capture, an independent `--check` replay
and CI. The first local preflight against the post-`1dcdc77` resolver edits failed both sections as expected.
A full Rust 1.99.1 release-profile capture after the signed-negative change
refreshed the record. A separate disposable `--release --check` run reproduced
both reports, and the preflight then passed. The protocol section changed
only its input digest; the management section changed its input and two
executable digests. Both retained their 57 and 18 site maps and event digests.
This is provenance maintenance, with no added MC/DC credit. CI on the
committed candidate remains to be observed.

The `tdns-transport` ingress recovery change made the recorded source digests
stale. A full Rust 1.99.1 release-profile capture and
a separate disposable `--release --check` replay passed. The 57 protocol and
18 management site maps and both event digests are unchanged. Only the two
input digests and the management instrumented/plain executable digests changed.
The protocol executable digest is unchanged. The updated record remains
provenance evidence, with no new MC/DC credit. CI for this source revision is
pending.

The subsequent S05 signed-AAAA and retry-limit code commit `67ddf8c` again
made both broad source-input digests stale. The freshness preflight rejected
them before replay. A full Rust 1.99.1 release-profile capture followed by a
separate disposable `--release --check` reproduced both decision reports.
The 57 protocol and 18 management site maps and both event digests stayed
identical. Only the two input digests and the management instrumented/plain
executable digests changed; the protocol executables did not. This refresh
adds no MC/DC credit. CI for the final committed source remains to be checked.

At `a3c4645`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50071949645)
again failed its preflight because a native resolver cache-budget edit changed
both broad source digests. The collector now gates 12 protocol and 19 admin
decision-relevant files, while recording a separate 98-file workspace digest
for provenance. The workflow retains its broad crate-change trigger and full
release-profile replay, so an unrelated source change can still be checked
for changed paths without automatically invalidating the decision baseline.
The first new capture and a second independent `--release --check` run on
Rust 1.99.1 reproduced the same 57 protocol and 18 admin site maps, event
digests, rule, profile and compiler. The `--freshness` preflight passed after
the record update. The failed CI run remains evidence of the old gate; CI on
the corrected candidate still needs to pass. This adds no MC/DC credit or
approval of the outstanding skipped-input proofs.

At `7887da3`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50091001525)
failed its fixture-boundary preflight: an added S05 chronological ECS test in
`tdnsd/src/dns.rs` used two more compile-time JSON fixtures than the
collector's fixed four-file list. The collector now discovers the referenced
S05 JSON basenames from that source, validates their local paths, includes
their digests in workspace provenance and copies them into each disposable
build. The workflow watches the ECS fixture family. A fresh Rust 1.99.1
release-profile capture retained all 57 protocol and 18 admin site maps,
event digests, rule, profile and compiler; only input, workspace and executable
digests changed. A separate disposable `--release --check` replay reproduced
both sections; CI on the corrected commit remains to be observed. No MC/DC
credit or approval is added by the fixture change.

At `64ca3e2`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50179102620)
failed freshness before compilation. The explicit-peer cache option changed
`tdnsd/src/main.rs` and `dns.rs`, both scoped management inputs. A fresh
Rust 1.99.1 release-profile capture and an independent disposable
`--release --check` replay reproduced all 57 protocol and 18 management
site maps and both event digests. The management input and executable digests
and the full workspace digest changed; the protocol input and executable
digests did not. The refreshed [decision record](decisions.json) adds no
MC/DC credit or release approval. CI on the corrected commit remains to be
observed.

At `470530a`, [DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50278375603)
failed the admin input freshness preflight before compilation. The DoQ route
added source changes in `tdnsd/src/dns.rs` and `tdns-transport/src/lib.rs`,
which are scoped admin decision inputs. A fresh Rust 1.99.1 release-profile
capture and a separate disposable `--release --check` replay reproduced the
57 protocol and 18 admin site maps and both event digests. The refreshed
[record](decisions.json) changes the full workspace digest, admin input
digest and two admin executable digests; the protocol input and executable
digests remain unchanged. The source-input boundary controls and `--freshness`
preflight passed after refresh. This is provenance maintenance only and adds
no MC/DC credit or release approval. CI on the corrected commit remains to
be observed.

The [source-input boundary controls](../../tools/decision-coverage/dnscrypt_freshness_test.py)
run before freshness in CI. They perturb one digest at a time without editing
source files: a resolver-only change alters `workspace` but neither decision
gate; a DNSCrypt server change alters both gates and workspace; an admin change
alters only the admin gate and workspace; a lockfile change alters all three;
and a copied S05 fixture changes workspace provenance but neither decision
gate. All five controls passed locally.

| Cases | What stays fixed when a later operand is skipped |
|---|---|
| endpoint, label, character, stamp-prefix | Address cases preserve a valid name. Name length and prefix cases preserve legal labels. Empty and edge-hyphen cases use the second label. The short binary stamp retains the protocol byte. |
| source, discovery-status, rr, outbound, skip-udp | Source family changes with positive budget. Discovery TC retains NOERROR. Wrong owner retains IN. Oversize requests retain a single question and query type. The TCP iteration sees the same large message. |
| message, provider, seal, pad | Query class and question stay fixed during type and opcode changes. The wrong provider has empty sections. Tight padding is below MAX. Invalid marker uses index 12. |
| retain, curve | Retention changes key or suite separately. A zero public key also has a torsion constraint. Do not credit the zero-key toggle as unique cause. The other cases use a noncanonical encoding and a small-order point. |
| legacy | The truncated padding stimulus skips ranges outside the slice. These operands cannot be completed by inference. Other stimuli vary individual counts, question bytes, record fields or padding bytes. |
| metadata, tokens | Changing file type also changes length. Keep that toggle open. Permission and length use a regular file. Token line endings, equality and hexadecimal validity change independently. |
| request, headers, cl, origin | Keep iterator-dependent Host comparisons open where skipped. Header value tests use a fixed size or origin and compare a different header name. Reconcile nested subexpressions before counting. |
| prefix, interval, size | The 123-byte prefix test retains DNSC. The empty interval retains a non-reserved magic. A partial record is below the eight-entry cap. |
| binding, header | Changing ID preserves the question. A 60-byte frame still carries the complete fixed header. Other variants change only the indicated bytes. |
| bundle | The zero prefix and PQResume variants are mutually exclusive. Both preserve the signed interval and resolver key. The long interval preserves the key. Each of these and the mismatched secret is the first record, so the prior-entry set is empty. The collision case uses the second record. |
| collision | Two signed entries share only magic, only public key or only suite and serial. The valid comparison uses distinct values. |
| select, admission | The second suite comparison uses the same certificate and time. The short packet uses the same valid instant and magic. |
| role, authorization, permission | Distinct tokens cannot match both roles. Duplicating the reader header leaves the first token valid. The read and denied write both use the reader. |
| suite, retry, active, retirement, replay | Single Boolean observations. The replay case repeats the admitted packet. The TC case preserves ID and question. |

**Release MC/DC remains unmeasured.** These are candidate independence pairs in instrumented release-profile tests. Independent review of skipped-input proofs and mapping to the shipped configuration remains open. Do not combine the two binaries into a coverage percentage. The new cases exercise stamp parsing, curve checks, cache boundaries and pruning, request framing, discovery, retry, session refresh, rollback, access-file handling, HTTP validation and command queues. The [remaining review inventory](DECISIONS.md) identifies unresolved obligations. Keep timed or state-dependent skipped operands unresolved. Complete the critical inventory and apply the [release review rule](../../technitiumdns-rs/Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks) before acceptance.


### 20 December source refresh

[Decision CI at `1535783`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50661601677)
failed freshness before compilation. A full Rust 1.99.1 release-profile capture
against the decision inputs at `049ffb3` retained all 57 protocol and 18 admin
site maps, event digests, compiler, profile and rule. Only input, workspace and
instrumented/plain executable digests changed. The [maintenance record](../s05/EVIDENCE-MAINTENANCE-2026-12-20.md)
retains the independent replay result and the interrupted attempt when another
working task changed the shared manifest. New work uses an isolated checkout.
This refresh supplies no additional MC/DC credit, skipped-input proof,
independent compatibility approval or release acceptance. CI on the corrected
branch remains to be observed.


### Vendored-runtime source refresh at `fc8a9ac`

The [new source record](SOURCE-REFRESH-FC8A9AC.md) supersedes the earlier freshness
status for the `049ffb3` record. The collector now copies both vendored Hickory
packages into its disposable builds, hashes their Rust sources and manifests,
and runs two added vendor-change controls. A full Rust 1.99.1 release-profile
capture and a separate independent replay retained the same 57 protocol and
18 administration site maps, event digests, compiler, profile and rule. Only
source-input, workspace and executable digests changed. Both freshness checks
and all seven input-boundary controls pass. CI watches both vendored trees.
The retained missing-manifest failure describes the old copy setup. This
refresh adds no MC/DC credit, independent mapping review, release approval or
compatibility acceptance. Relevant later source changes require fresh evidence.


### Source refresh at `f13be0b`

The [historical refresh](SOURCE-REFRESH-F13BE0B.md) records new full release
and independent `--check` captures after the vendored DNSSEC changes.
All 57 protocol and 18 administration site maps and event digests match the
preceding record. Source-input freshness and the seven boundary controls pass.
The full workspace digest retains its `f13be0b` provenance; later unrelated
integration-test changes require no claim of a newer workspace capture.
This supplies no additional MC/DC credit, independent engineering approval
or release acceptance.

### Source refresh at `63c8e81`

The [refresh at `63c8e81`](SOURCE-REFRESH-63C8E81.md) follows the algorithm-19
implementation and excludes generated vendored build artifacts from source
digests. A full release capture and independent replay preserve all 75 site
maps and event digests. Source freshness and the seven boundary controls pass.
Workspace provenance remains attributed to the primary capture. No new
MC/DC credit or acceptance is assigned.

### Decision record after forwarding and cache changes

The [policy refresh](SOURCE-REFRESH-1D1E804.md) and
[wildcard UDP refresh](SOURCE-REFRESH-OXIDNS.md) followed `63c8e81`.
The forwarding trials at `1a2b87c8` and the DoQ and cache trials at
`0486d568` subsequently updated the [decision record](decisions.json).

Compared with the wildcard UDP record at `e0529e3c`, both workspace
digests changed. The administration section also has new input and
instrumented and plain executable digests. The 57 protocol and 18
administration site maps and event digests are unchanged. Independent
review of the candidate pairs remains open.

### Decision replay at `056dcffc`

On 24 December 2026 both input checks failed against the [previous report](https://github.com/arthurianresolve/technitiumdns-rs/blob/0486d568/evidence/dnscrypt/decisions.json).
The lockfile changed for both sections. Administration also covers the
changed daemon and transport manifests, ingress and startup code.

A locked offline Rust 1.99.1 release capture on Linux x86_64 rebuilt
the plain and instrumented cases for each section. A second invocation in
a fresh target directory reproduced both [decision reports](decisions.json).
The 57 protocol and 18 administration site maps, event digests, rule,
compiler and profile match `0486d568`. Only the input, workspace and two
executable digests in each section changed. The executable digests identify
the first capture. The independent replay compares the inputs, rule, sites,
events, profile and compiler. No extra coverage or approval follows.

```sh
export RUSTUP_TOOLCHAIN=1.99.1 CARGO_NET_OFFLINE=true
mkdir -p .reference
python3 -B tools/decision-coverage/dnscrypt.py --release > .reference/dnscrypt-primary.json
python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
```

The published report preserves the previous key order. Its parsed JSON
matches the primary capture. The reviewed file SHA-256 is
`45de66086fb7a91b9ab6c3f039efa120eeac24f0d86826336510b05f13a81dcb`.

### Decision replay at `712e9def`

Both decision input digests from the earlier report failed the freshness
check after the vendored runtime and daemon changes. A new locked offline
Rust 1.99.1 release capture and a second build in a fresh target directory
reproduced all 57 protocol and 18 administration site maps. The compiler,
profile, rule and both event digests match the [previous report](https://github.com/arthurianresolve/technitiumdns-rs/blob/712e9def8b2721d03aa5166cce9d121a5713b7ef/evidence/dnscrypt/decisions.json)
as measured in the earlier campaign. The current [report](decisions.json)
changes the input, workspace and two executable digests for each section.

The [reproduction commands](#decision-replay-at-056dcffc), source-boundary
controls and Rust supplement formatting checks passed. The paired-sample
check revalidated historical measurements. No new performance or MC/DC
credit follows. The submitted SHA-256 is
`732f653b2ad9a3c5b4f72996116f876cc5c6ebe285d9c850696655fbfa669506`.

### Decision replay at `30517c65`

The [previous record](https://github.com/arthurianresolve/technitiumdns-rs/blob/30517c65/evidence/dnscrypt/decisions.json)
failed both input checks after the runtime changed. A locked offline
Rust 1.99.1 release build captured both sections again on Linux x86_64.
A second invocation with a fresh target directory reproduced both sections
using the [same commands](#decision-replay-at-056dcffc). Source freshness,
boundary controls and replay of the historical paired samples passed.

The 57 protocol and 18 administration site maps, event digests, rules,
compiler and profiles matched the previous record. Only the input,
workspace and two executable digests changed in each section. The
[published report](decisions.json) preserves the previous key order and
matches the parsed capture. Its SHA-256 is
`055a89fb28f95ab1a08971f5d2ba1b4c878290eeb1f99e31afdb839cb4edc04d`.
Independent review remains open. This replay adds no performance or
accepted MC/DC credit.

### Decision replay at `bfa32aea`

Both input digests in the [previous report](https://github.com/arthurianresolve/technitiumdns-rs/blob/bfa32aea/evidence/dnscrypt/decisions.json)
failed the freshness check. On 27 December 2026 a locked offline Rust 1.99.1
release capture on Linux x86_64 rebuilt the plain and instrumented cases.
A [second build in a fresh target directory](#decision-replay-at-056dcffc)
reproduced both reports. The source checks, boundary controls and replay
of the historical paired samples passed.

All 57 protocol and 18 administration site maps, both event digests, the
rule, compiler and release profiles match the previous report. Only the
input, workspace and two executable digests changed in each section.
The [published JSON](https://github.com/arthurianresolve/technitiumdns-rs/blob/b739d05e2b75854f86b53b4b9f9d68cdc5b5473b/evidence/dnscrypt/decisions.json) matches the parsed primary capture.
Its SHA-256 is `347c8689fae97b66288f322ca386511c286fe4a8ee1b0bd7a92f484cf30e85d9`.
Independent review remains open. This replay adds no performance measurements
or accepted MC/DC pairs.

### Decision replay at `b739d05e`

On 28 December 2026 both input digests from the [previous release](#decision-replay-at-bfa32aea)
failed the source check. Two separate locked, offline Rust 1.99.1 builds
on Linux x86_64 ran the plain and instrumented cases in isolated loopback
namespaces. Each build used a fresh Cargo target directory.

The [record at that checkpoint](https://github.com/arthurianresolve/technitiumdns-rs/blob/6d33d34db6a858ef2d4d4e4f9aa085867500568b/evidence/dnscrypt/decisions.json) has SHA-256
`56241cb7bc5327af607a3b51a4366b3ca473fcf8eddb87c80739e1ed67a0bbb4`.
Only the input, workspace and two executable digests changed in each section.
The independent `--release --check` run reproduced all 57 protocol and 18
administration site maps, both event digests, the compiler, rule, profile
and input digests. The source boundary controls, freshness check and offline
replay of the existing paired samples passed. Independent review of compiled
occurrences remains open. This run adds no accepted pairs or performance data.

### Decision replay at `6d33d34d`

After the forwarding reload refactor, the administration input check
rejected the [previous release](#decision-replay-at-b739d05e). Its
`dns.rs` and `main.rs` inputs changed. The protocol input digest still
matched. A locked offline Rust 1.99.1 release build on Linux x86_64 ran
both the plain and instrumented tests for each section.

The [new record](decisions.json) has SHA-256
`84115c116a7d2e66b85b47f8a774e0647c512d2aecf323f6d04d4541441ca321`.
Both workspace digests and all four executable digests changed.
A separate `--release --check` build in a fresh target and loopback-only
namespace reproduced the compiler, rule, profile, input digests, 57
protocol and 18 administration site maps and both event digests. The
boundary controls, freshness check and offline replay of the retained
paired samples passed. Compiled condition review remains open.
