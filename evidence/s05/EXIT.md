# S05 functional review

Codex reviewed the Linux daemon and its isolated resolver tests on 16 December 2026.
**Historical acceptance covers the tested functional scope only.**
Later integration reopened S05 and S06. The [prior CI-backed implementation-source rerun at `98fff65`](INTEGRATION-2026-12-18-98FFF65.md)
records the remaining Q027, Q040 and Q043 work. The [cold SERVFAIL comparison](FAILURE-CACHE-REVIEW.md)
and resulting Rust correction also postdate this acceptance. The later
[explicit-peer cache admission comparison](CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison)
is included in that rerun; its independent review and additional comparisons remain open.
The [historical current-native-source rerun](INTEGRATION-2026-12-18-CURRENT-NATIVE.md)
passed its recorded integrated checks after opt-in ECS code landed, but it
predates later resolver changes and does not exercise opt-in native ECS. The
fresh [candidate run at `8e0773d`](INTEGRATION-2026-12-18-8E0773D.md) passed
base workspace, authority and route checks but failed the DNSSEC matrix; its
separate signed-negative and iterative ECS replays passed. S05/S06 acceptance
remains open.
This record follows the [S04 review](../s04/REVIEW-02.md) and supersedes the
open items in the [initial integration review](RESOLVER-SERVICE.md) for the
cases below. The [component decision](RESOLVER-CLIENTS.md) stands. Use
Hickory 0.26.4 Recursor and Resolver under the project-owned orchestration
defined by the [current backend decision](RESOLVER-BACKEND-DECISION.md). Keep the
mock, synthetic authorities, test keys and .NET tools outside the runtime.

## Reviewed build

- [Candidate](https://github.com/arthurianresolve/technitiumdns-rs/commit/db98a32679d0b208f41ef07e49511c954e284c37) on Linux x86-64, Rust 1.99.1, edition 2024. [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49906113073) exercises the ordinary workspace and package. [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49906113106) also runs the validation peer and a separate daemon build with the resolver's `fixture-roots` feature.
- The [S00 pins](../s00/review-2026-12-15/reproduction.json) identify the original server and library. The ten S05 input and reference pairs have digest `f6b9aa1bd96758d2491a565197c5c89bfd27d8922ce9511088e88c9839efd872` using the command below. The captures stay independent of the daemon.
- Workspace lock SHA-256 `50384a2f690a127c534a0757060836367e81906daddd26c7224d7e404a63c6de`. The standalone trial lock is `f6bc4c92f57e610722f7c99ed3741e437a03eda326cfb1afecaace48c1ea6932`.

## Q025 admission

**Revision 2, S05-ADMISSION-001 and 002.** The [original](resolver-admission-reference.json)
accepted 50 queued callbacks with one worker held. At saturation an independent
miss produced no UDP response. A warm lookup still succeeded and an eligible
second client received its own ID. The [daemon](../../tools/reference/replay_resolver_service.py)
repeats these observations across UDP and TCP. It defaults to zero queued
tasks. Retain the explicit queue limit and count queue time against the worker
deadline. This choice bounds queueing. It makes no claim of equal throughput.

The [pool tests](../../crates/tdns-resolver/src/pool/tests.rs) reach one running
lookup, one queued key and three waiters. The independent waiter test reaches
two waiters on one key. After cancellation and release the map and waiter
counts return to zero. A second view cannot join the held lookup. A controlled
local A answer still bypasses the saturated service, and an excluded lookup
succeeds after release. Repeat with native authority in S06.

The [first pressure run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49901318452)
used a 16-entry cache, one worker and two waiter permits. Each pass completed
2,048 sequential distinct cold lookups, forced eviction and exercised 256
additional requests while holding eight successive misses. The post-load
lookup succeeded in both passes. Linux reported baseline, final and high-water
resident memory of 19,252 / 19,508 / 19,508 KiB and 19,604 / 19,956 / 19,956 KiB.
These describe that build and workload only. Use S15 for sustained production
sizing and latency budgets.

The [current-source native admission replay](admission-cache-7d1aba8e/README.md)
repeats positive and negative cache admission on stock and observer builds.
Eight isolated daemon executions passed the pinned response and snapshot
checks. Independent review and wider integration remain open.

## Q026 shared work

**Revision 2, S05-SHARING-001 and 002.** The [original](RESOLVER-SHARING.md)
and daemon preserve a bounded fill across caller timeout and TCP departure.
The earlier caller gets the waiting diagnostic. The later one can still get
the answer. The combined daemon test staggers requests by 400 ms and checks
each 1,000 ms budget independently. After both expire a late answer warms
the cache. A new name gets its own worker. Cancelling a waiter releases its
permit while the worker remains bounded. A response arriving after worker
expiry cannot repopulate the entry. A close at the client does not timestamp
the server's FIN observation.

When both clients encounter stale data, the first wait expires before release.
The later caller receives the replacement and the next read sees the same
generation. This combines the [stale](resolver-stale-reference.json) and
[sharing](resolver-sharing-reference.json) observations as a Rust integration
control. It is not a new original capture.

The [caller deadline replay at `1029825c`](waiter-deadlines-1029825c/report.json)
repeated all four UDP/TCP combinations after the forwarding reload refactor.
All 32 paired replies matched byte for byte with zero TTL difference. The
first caller expired while the later caller remained attached to the worker.
Ten upstream DO-bit differences still need review. The [earlier replay](waiter-deadlines-c18680fe/README.md)
and [pre-reload matrix](waiter-deadlines-fc809037/report.json) remain
historical controls.

The [retry and library replay](waiter-retry-deadlines-e4534fe5/README.md)
matched 56 paired reply hashes and checked 2,128 library state snapshots.
The retry run recorded 18 upstream DO-bit differences. Q025 and Q026
remain open.

## Q027 stale service

The [current-source cache-state replay](cache-state-7d1aba8e/README.md)
repeats 13 native cache suites in 52 isolated runs, with 72 daemon processes
and 108 observer snapshots. Its raw artifacts passed audit; signed integration
and independent review remain open.

**Revision 3, S05-STALE-001 and 002.** The eight [unsigned scenarios](RESOLVER-STALE.md)
cover positive and negative data, stale absence, expiry, early failure and
replacement. The [signed scenarios](RESOLVER-SIGNED-STALE.md) cover a valid
replacement and a bogus refresh before or after the wait. The daemon checks
four replies per scenario, signature generation, AD, CD, TTL and EDE. A
failed refresh retains the authenticated address with a separate retry timer.
At this historical reviewed revision only a securely validated single-owner
A RRset with a covering signature was eligible for authenticated stale
service. The later [AAAA capture and daemon replay](RESOLVER-SIGNED-STALE.md#signed-aaaa-stale-refresh-17-december-2026)
extend that tested scope without changing this review's accepted commit.
The Rust expiry control waits past the short signature lifetime within the
stale window and requires the fresh replacement. The later
[original-server capture](RESOLVER-SIGNED-STALE.md#original-signature-expiry-observation-17-december-2026)
served an expired RRSIG with AD before refresh release. Keep the stricter
Rust validity rule as a pending compatibility deviation.
The later [NS-only referral capture](RESOLVER-STALE-REFERRAL.md) found that
the original erased a usable stale A with empty NOERROR and served that
empty result warm. Rust retains the stale A as an intentional difference;
matched candidate replay and independent adjudication are open.

The daemon observes eight prime requests and two refresh requests, one A
and one DNSKEY, versus eight and one in the original. Retain independent
validation of the refresh and account for that query in upstream work.
The [standalone trial](resolver-spike-signed-stale.json) also observes internal
publication and retry deadlines. The daemon observes generations on the wire.
Prefetch coalesces eligible refreshes. The unsigned alias test ages the CNAME
and target separately and evicts the chain at the shorter lifetime.

## Q033 forwarding and validation

The [source-bound forwarding-index comparison](forwarding-index-current/README.md)
at `b34d9a0c`, verified at `decd26ab`, matches paired original descriptors and
physical UDP outcomes against the current index and exact prior scanner.
It covers 480 selector observations per pass and 769 client exchanges per
daemon run, including physical peers, view separation and warm work. Raw
audits and rejection controls pass. This qualifies the declared selector/UDP
scope; reload races, representative load, other transport/validation schedules,
broader integration and independent acceptance remain open.

The [current-source replay at `7d1aba8e`](forwarding-index-7d1aba8e/README.md)
rebuilds the index, linear and observer variants and repeats the same bounded
UDP scope. Its 480 selector observations, 769 physical exchanges and raw
captures passed audit. Independent review remains pending; this replay adds no
performance or MC/DC credit.

The follow-up at
[`forwarding-reload-cd22bae4`](forwarding-reload-cd22bae4/README.md) records
six candidate regressions: overlapping-rule UDP reload under traffic, an
in-flight query retaining its old snapshot, authenticated DoT-to-UDP route
replacement, first-peer creation from a no-resolver initial state, and DoH/2
and DoQ route replacement with peer-attribution checks. The current DoH/2 and DoQ route-replacement results are in the
[locked test record](forwarding-reload-current/README.md). A 12-trial
shared-host diagnostic records reload latency and RSS without an acceptance
margin. The DoH/2 and DoQ checks are candidate-only and do not extend the
pinned-original UDP, nonvalidating comparison. Explicit DNSSEC validation,
native authority integration, measured MC/DC and independent review remain
open.

**Revision 2, S05-FORWARD-001 and 002.** In both declaration orders the
catch-all serves the apex, the wildcard serves a sibling and the exact rule
serves the named host. The second group uses its own peer. Identical replies
cannot substitute for observing the selected peer, source and warm silence.

The [pinned server run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49904397418/job/153800070212)
started two independent processes per scenario and transport. All 15 client
observations per transport matched the [UDP reference](resolver-validation-reference.json)
on DoT and DoH in both passes. Each request used a private fixture CA and
a signed synthetic chain. The [capture](../../tools/reference/capture_encrypted_forwarding.py)
checks the loaded assembly identities in the .NET runner, peer transport,
DO/CD intent, count and the normalized reply. The ordinary CI replay needs
no .NET installation.

The [daemon matrix](../../tools/reference/replay_daemon_dnssec.py) checks 23
rows twice. Each row compares cold, warm and checking-disabled (CD) replies
to the original, repeats the checked read after CD and sends a plain query.
The plain check covers ID, response code, clear AD, no OPT and warm silence.
Only the DO requests compare the complete normalized DNSSEC projection.
The [four-authority reference](resolver-iterative-reference.json) uses isolated
addresses. The daemon maps the four roles onto loopback peers.

| Cases | Client result | Daemon / original cold peer requests |
| --- | --- | --- |
| Valid signed chain | Authenticated address and signature | Iterative 11 / 9, forwarded 8 / 8 |
| Altered signature or mismatched DS | Checked SERVFAIL with EDE 6 or 9 alongside the peer EDE. CD can inspect the RRset without AD. The next checked read still fails. | Iterative 11 / 9, forwarded 8 / 8 |
| Authenticated denial of the child DS | Address without AD | Iterative 12 / 8, forwarded 9 / 7 |
| Validation disabled | No AD. No iterative signature. Forwarding with DO retains EDE 33. | Iterative 4 / 5, forwarded 1 / 1 |

Accept the counted differences for this workload. Hickory minimises with
NS queries and checks delegation data separately. Extra work consumes the
same deadline. The [adapter review](RESOLVER-CLIENTS.md) explains why the
wrapper retains bounded diagnostics. Only the validator can classify the proof as bogus. A DS comparison refines the diagnostic. The failure
cache is capped at five seconds. Unchecked fills cannot populate checked keys.

The independent mixed-algorithm controls use Ed25519 parents and a P-256
leaf. Corrupting the leaf or the signed NSEC denial must cause SERVFAIL.
Valid NODATA returns an SOA. This check covers disposition, not preservation
of all denial records or AD on authenticated negative replies. No equivalence
claim applies to untested key algorithms, arbitrary alias graphs or every
extended error.

The later [signed-negative reference](NEGATIVE-PROOF-REVIEW.md) measures full
NODATA and NXDOMAIN proof sections and AD/CD behavior in the pinned original.
Two [daemon replays](NEGATIVE-PROOF-REVIEW.md#rust-daemon-replay) each matched all 16 normalized client replies.
Q040 remains open for independent review of extra upstream requests on cold lookups.

## Integration reruns and discrepancies

- The [first integrated run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49905047099)
  rebuilt the peer with default features during the egress test. The signed
  replay could not start. The workflow now rebuilds with validation enabled
  immediately before replay. The daemon and reference data are unchanged.
- Q009 and Q010. RD-clear and unauthorized requests receive REFUSED without
  peer work. Overlapping cold lookups in two views exercise equal and
  distinct answers in both orders. Warm requests are isolated.
- Q031. [Source replay](../../tools/reference/daemon_egress.sh) checks fresh
  UDP, TCP and authenticated TLS over both IP families. Established streams
  are reused before removal. Fresh attempts with the removed address fail
  without fallback. Restoring it recovers the explicit source. A configuration
  change requires restart. The [S03 comparison](../s03/EGRESS-PAIRED.md)
  covers switching preferences with an existing connection. No claim is made
  that an established connection survives removal of its local address.
  The [post-integration namespace rerun](INTEGRATION-2026-12-17-EGRESS-REPLAY.md)
  passed twice on the later local candidate; S09 settings activation remains open.
- [First candidate](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49902256924)
  returned an extra RRSIG with iterative validation disabled.
  [Second candidate](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49902774773)
  exposed a bogus proof returned as a successful lookup without the paired
  diagnostic. The [corrected branch run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49904397418)
  and the reviewed build exercise both assertions.
- The [transport observer](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49903321383)
  assumed SNI on DoT. This conflicts with [observed Hickory behaviour](RESOLVER-SPIKE.md#encrypted-forwarding-transport).
  The [next observer](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49903919384)
  applied a TLS field to an iterative event. The corrected observer distinguishes
  the two transports. The daemon's DoT peer observes no SNI or ALPN, DoH
  observes the configured name and h2. Keep the certificate mismatch control.
  Exclude SNI-dependent DoT endpoints from the verified scope.

The later [native DoT SNI correction](DOT-SNI.md) uses a named-host-only
fixture and passed the daemon DNSSEC matrix twice. The paragraph above records
the historical reviewed build; its SNI exclusion does not describe the later
candidate. A follow-up original-server capture observed the configured name
in both DoT ClientHellos. S05/S06 integrated acceptance remains open.

### Additional historical records

| Scope | Reports |
| --- | --- |
| 17 December integration | [CI failures](CI-2026-12-17.md), [`9966a22`](INTEGRATION-2026-12-17-9966A22.md), [after DNSCrypt integration](INTEGRATION-2026-12-17-POST-DNSCRYPT.md) |
| 18 December integration | [`15444e6`](INTEGRATION-2026-12-18-15444E6.md), [`4df8ca3`](INTEGRATION-2026-12-18-4DF8CA3.md), [`7ff3ab1`](INTEGRATION-2026-12-18-7FF3AB1.md), [`a6211ab`](INTEGRATION-2026-12-18-A6211AB.md), [`b8bac9f`](INTEGRATION-2026-12-18-B8BAC9F.md), [`e4b2bcd`](INTEGRATION-2026-12-18-E4B2BCD.md), [`f682384`](INTEGRATION-2026-12-18-F682384.md) |
| Resolver CI | [`a2f7c6c`](PQ-DNSSEC-CI-RERUN-A2F7C6C.md), [`bd90384`](PQ-DNSSEC-CI-RERUN-BD90384.md) |
| Transport regressions | [Ingress recovery](INGRESS-RECOVERY.md), [direct TCP forwarding](RESOLVER-DIRECT-TCP.md) |

## Reproduction and handoff

Run from the repository root on Linux. Use the exact namespace setup and
unprivileged replay steps in [Verify](../../.github/workflows/verify.yml) and
[Resolver trial](../../.github/workflows/resolver-spike.yml). The signed fixture
feature is only for the loopback integration binary. Never package that binary.

```sh
git ls-files 'evidence/s05/resolver-*-inputs.json' 'evidence/s05/resolver-*-reference.json' | LC_ALL=C sort | xargs sha256sum | sha256sum
sha256sum Cargo.lock tools/resolver-spike/Cargo.lock
cargo +1.99.1 build --workspace --locked
cargo +1.99.1 test --workspace --locked --offline
python3 -B tools/reference/verify_evidence.py
```

For a separate original capture in a clean checkout, run these commands.

```sh
cargo +1.99.1 build --locked --manifest-path tools/resolver-spike/Cargo.toml --features validation --target-dir target
bash tools/reference/bootstrap.sh
bash tools/reference/capture_encrypted_forwarding.sh
```

The S06 implementer must repeat local dispatch, view, admission and forwarding
cases with real authority and native forwarder zones. S09 owns settings
activation and source changes. S15 owns performance, independent standards
checks and release MC/DC. No decision coverage percentage, release approval
or pilot readiness follows from these results. Reopen affected cases when
the upstream, adapter, transport, limits, clock, fixtures or comparators change.
