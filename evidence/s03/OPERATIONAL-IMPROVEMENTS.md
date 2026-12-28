# S03 operational improvements and evidence reuse

Plan baseline: `a8f7d2b57782c37454777f13b89c6b994ec7c05d`, confirmed on
`dev` on 23 December 2026. This is an implementation and verification backlog,
not an acceptance record. The [comparative matrix](../../technitiumdns-rs/Technitium-Comparative-Matrix.md)
supplies the recommendations; its linked trials retain their original scope.

Work proceeds in operational priority order. Reuse inputs, controlled peers and
observers where their contracts still apply. Keep functional results, independent
review, performance and measured structural coverage separate.

| Priority / case | Implementation and verification required | Evidence that can be shared |
| --- | --- | --- |
| P0 `S03-TRANSPORT-COUNTERS-001` | Bounded reason counters for admission, malformed inputs, frame and request deadlines, source selection and send failures. Expose a daemon snapshot without client or destination labels. Check exact deltas, successful controls, simultaneous listeners and cleanup. | Admission, cancellation, deadline and destination cases can validate operational counters and the test observer together. A measured counter is not an independence pair. |
| P0 `S03-UDP-DEST-002` | Preserve destination and interface through wildcard receive, deferred reply and listener policy. Reorder replies on two interfaces, including identical IPv6 link-local addresses. Check payload, source, port, interface, policy and counter deltas. | Extend `S03-UDP-DEST-001` and Q045 with the same isolated topology. The independent audit approved the scoped link-local deviation; measured structural coverage and slice acceptance remain separate. |
| P1 `S03-POOL-LIFECYCLE-001` | Per-upstream DoT, DoH and DoQ connection limits, idle expiry and maximum age, with bounded aggregate retention. Validate settings and isolation by view, source, trust and protocol; cancellation must not replay sent queries. | Extend Q031 and S05 forwarding cases with peer-observed connections, handshakes, refusals and expiry. Test one-slot peers, concurrent checkout, boundary expiry, rotation and recovery. |
| P1 `S03-CLIENT-FAIRNESS-001` | Separate connection and active-stream limits per client across encrypted listeners. Keep resolver-waiter limits distinct. Verify one busy client cannot consume another client's capacity, including multiple connections, cancellation and handshake stalls. | Reuse early-data/pressure fixtures and S05 waiter-cap controls. Admission ownership must use the authenticated socket peer or explicitly trusted proxy contract. |
| P1 `S03-PQ-TLS-006` | Use suitable upstream rustls support to select an offered classical share on the first flight while preserving TLS 1.2/1.3 P-384-only compatibility and required-hybrid rejection. Verify DoT and DoH, group, handshake kind and zero early dispatch. | Existing classical/hybrid negotiation controls prescribe the expected behavior. No weakening of required-hybrid policy or unsupported local cryptographic implementation. |
| P2 `S03-UDP-BATCH-001` | Evaluate bounded batching and reusable buffers on matched, isolated workloads. Record throughput, allocations, syscalls, CPU, RSS, loss and tail latency under low load, saturation and recovery. Retain the current implementation unless controlled evidence supports adoption. | Reuse the multi-interface topology and reason counters to detect reply-identity, fairness and loss regressions. Performance evidence does not substitute for functional or MC/DC evidence. |

## Structural coverage and review

The [admission-option campaign](client-admission-cli/README.md) reuses the
fresh inventory, ordinary daemon identity and retained isolated profiles to
supply four current-source CLI candidates. Its verifier is part of the main
evidence gate. Raw reconstruction, skipped-value proofs, independent review
and full critical coverage remain distinct obligations.

The historical six-scope ledger contains 265 candidates and 125 open slots,
including 67 egress and 37 early-data/admission slots. The transport supplement
has 66 candidates and 28 open slots. These are separate ledgers, not an overall
MC/DC percentage. The shared ledger has 102 candidates and 670 open slots across
multiple owners. Unsupported mappings and infeasibility proposals remain visible.

Each runtime change reopens affected assertions for the current candidate. Keep
the pinned historical binaries, mappings and profiles intact. Obtain a fresh
source/release inventory and source-matched decision observations for changed
code; never transfer compiled-copy coverage or infer skipped values. Reusing an
unchanged fixture reduces setup work, not the proof required for a new build.

Q045 semantic review, the ECS/EDNS feasibility proposals, mapping and observer
review, source-only/vendor classifications, counterless release functions and
the complete critical denominator remain acceptance obligations. Their review
cannot be replaced by implementation-agent approval. Record intentional
compatibility changes and reproduction gaps in the deviation register before
claiming acceptance.

## Execution status

The [transport counters](TRANSPORT-COUNTERS.md) implement the first P0 item;
its runtime regressions and evidence freshness obligations are recorded there.
The [two-interface UDP campaign](multi-interface-udp/README.md) validates existing
handling for the second P0 item, including identical IPv6 link-local addresses,
both reply completion orders and listener-policy isolation. The independent
audit approved the scoped link-local deviation; Q045 release coverage and S03
acceptance remain open. The remaining recommendations retain separate qualification obligations. [Lifecycle controls](POOL-LIFECYCLE.md) have candidate implementations
for explicit DoT/DoH/DoQ and opt-in native DoT/DoH, with socket and daemon
regressions. Original comparisons, current structural coverage and independent
qualification remain required.
Implementation records will name the tested source, configuration, commands,
actual observations and remaining gaps. S03 remains open.

The [encrypted client owner](CLIENT-FAIRNESS.md) implements separate shared
connection, request and resolver-waiter limits, including DNSCrypt. Socket,
daemon and release-pressure checks pass for the recorded modified candidate.
Original comparison, current structural coverage and independent review remain
open. TLS first-flight adoption and the UDP batching evaluation have the
separate dispositions below.

The [TLS first-flight assessment](TLS-FIRST-FLIGHT.md) confirms the latest
published rustls has no suitable server-selection policy. Upstream main exposes
a relevant API, but release availability and qualification remain prerequisites.
P-384 support and required-hybrid enforcement are retained. The candidate's four
TLS policy/identity tests pass; no policy adoption or new coverage is claimed.

The [bounded UDP prototype evaluation](udp-batch-evaluation/README.md) completed
24 matched processes. No variant met the predeclared paired throughput threshold.
Production batching/reusable-buffer integration is deferred; the daemon UDP
path is unchanged. The retained prototype, observations and verifier carry no
production, comparative-ranking or structural coverage acceptance.

The [reply batching follow-up](udp-reply-evaluation/README.md) compares five
adapter modes under shared and separate CPU allocation. Grouped sends reduced
send attempts. Throughput, p99 and loss results keep production adoption deferred.

The [1773846f inventory refresh](current-refresh-1773846f/README.md) covers the
changed lifecycle/admission runtime with a reproduced compiler build and retained
source inputs. All file records reconcile, while multiple CFG mappings and
counterless functions remain explicit. No historical pair transfers and no new
MC/DC acceptance follows. Source-matched isolated operational cases and the
complete critical denominator remain required.

The [client-admission native waiter replay](../s05/native-waiter-lifecycle-client-admission-refresh/README.md)
restores one integrated freshness cell: 26 fresh library processes, 2,128
snapshots, rebuilt stock/observer executables and a passing raw-overlay audit.
It preserves library callers without encrypted task-local scope. The
[other five declared campaign scopes](../s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
now also have qualified refreshes with exact versioned build parents and fresh
raw audits. Physical-ingress fairness, other integrated comparisons, measured
structural coverage and independent review retain their separate obligations.
