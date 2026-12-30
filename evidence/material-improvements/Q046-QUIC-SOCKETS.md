# Q046: registered QUIC UDP ownership

`S01-RESOURCE-QUIC-001` extends MI-073. Q046 and S01 remain open.

The transport now counts registered UDP sockets for DoQ and DoH3 listeners and
the project-managed DoQ client. An endpoint can multiplex many connections or
streams on one socket. Cloning an endpoint, monitor or pool domain does not add
a socket. A monitor retains only an atomic counter. It does not retain socket
IO, endpoint handles, connection pools or runtime drivers.

The accounting owner drops after the underlying IO. Each delegated Quinn
poller also retains the tracked wrapper and drops its underlying poller first:
a poller can otherwise retain the runtime socket after the wrapper disappears.
The count therefore follows registered IO through endpoint draining, independently
of connection reservations. It excludes the brief bind/setup interval before
runtime registration and any external or opaque socket implementation.

The client preserves Quinn 0.11.12's binding behavior, including the best-effort
IPv6 dual-stack request. The direct socket2 requirement resolves to the already
locked 0.6.5; the lockfile adds only the transport dependency edge. Its registry
manifest declares Rust 1.70 and MIT OR Apache-2.0. The development OSV lookup
returned no matching advisory IDs for 0.6.5; that is no defect-freedom or support
claim. Local acceptance is limited to this adapter and the tested Linux target.

With `--resource-report`, both signal-triggered and shutdown reports include
`project_quic_socket_ownership version=1` before `resource_budget`. It separately
reports DoQ listener sockets, DoH3 listener sockets and managed DoQ sockets.
Native and explicit-forwarder monitors sharing one managed domain are sampled
once. If neither managed domain exists, its count is `unavailable`. Missing
listeners have a measured zero in the configured listener inventory. Native
opaque QUIC and outbound DoH3 remain `unavailable`. These atomic samples are not
a cross-record transaction, a shutdown barrier, buffer residency or an FD budget.
A shutdown sample can retain a positive count during draining; process exit
and later port rebind are separate observations.

The explicit-forwarder quiescence check now also requires zero registered DoQ
sockets. A returned connection reservation alone cannot prove socket closure.
The existing version-3 reservation record and schema-7 Q046 comparison keep
their existing field meanings. The latter ignores the new record and does not
verify QUIC ownership.

## Functional regressions

Expectations are synthetic and fixed independently of daemon output.

| Regression | Observation asserted |
|---|---|
| `quic_resources/tests.rs`: poller lifetime | Real UDP send/receive, source and receive metadata, underlying platform segment/fragmentation capabilities, one count across aliases, occupied address after wrapper drop, zero and port rebind only after final poller drop. |
| Endpoint clones and setup failures | One count across endpoint clones; a failed same-address bind adds none; final driver destruction releases the socket; missing runtime registers no owner. |
| `pool_lifecycle.rs`: shared pools | An authenticated DoQ session reused through an Arc clone counts once; a second private scope counts twice; dropping the final pool leaves both counted until draining finishes; both peer sessions close and reservations recover. |
| Cancelled handshake | Observe the actual client datagram at a controlled UDP sink, cancel the pending handshake, require zero sockets and recovered capacity, then rebind its source address with the monitor still alive. |
| `encrypted.rs`: listener lifetime | Complete real TLS/QUIC handshakes for DoQ and DoH3, count each listener, stop serving, require zero and port rebind while retaining its monitor. |
| Daemon managed DoQ | Three distinct DNS requests reuse one peer session; reports show one managed UDP socket, matching the extra daemon-owned inode in Linux procfs; all recorded ports rebind after process exit. |
| Daemon listeners | A separate real daemon reports one DoQ and one DoH3 socket, with three process-owned UDP inodes including ordinary DNS; all ports rebind after exit. |

These are functional tests, not paired original/candidate resource captures or
independent review. The original socket-counter counterparts have not been
measured. There is no pre-change execution of this newly introduced telemetry
schedule; that reproduction gap remains explicit. No latency or throughput
conclusion follows from these tests.

## Verification scope

The [normalized verification record](quic-socket-verification.json) retains
source digests, actual build-base identities, commands, test names and failed-run
dispositions. The implementation commit is `906e1aba`; the merged runtime is
`f54c8fbb`, which includes native persistent-cache commit `48142894`.

Before integration, the transport library, encrypted and pool suites passed
89 tests with four existing ignored encrypted cases. The daemon pool suite
passed ten tests and the forwarder resource suite passed six. On the merged
runtime, the daemon pool and persistence suites passed twelve tests, forwarder
resource tests passed six, and the two new pool lifetime tests passed again.
Both new daemon cases also passed with the DNSCrypt feature enabled.
The source guard's 36 synthetic tests passed. The retained real-capture check
was run separately and rejected the stale source scope, as required.

The locked offline Rust 1.99.1 workspace build and workspace Clippy with all
targets and DNSCrypt enabled passed after retry. The build retry disabled
incremental caching to fit available disk; it kept the ordinary debug profile.
Rustfmt, migration-plan consistency and the local API-plan checks passed. The
API check did not compare the upstream server or optional client. The full
workspace test suite was not run in this increment.

These Cargo executions did not capture per-process executable digests or inodes
at execution. Their source and build logs support functional results; the socket
inode assertions do not substitute for lifecycle-capture producer qualification.

The failed compile, synthetic-fixture and shared-disk attempts remain recorded;
retries do not replace them. The pending-handshake regression allows six seconds
for Quinn draining after cancellation, avoiding a race with its initial PTO
drain period. This changes neither the request deadline nor runtime behavior.

## Source applicability and remaining work

`quic_resources.rs`, `quic.rs`, `doq_client.rs` and its pool lifetime owner are now
literal Q046 capture inputs. A synthetic regression changes the socket owner
in both the working tree and a committed revision and requires freshness
rejection. The [two ownership schedules](Q046-NATIVE-SOCKETS.md#current-schema-7-pair)
were recaptured at `ea0c373b` after QUIC integration. The subsequent
persistence change reopened both checks. The `b142287c` captures passed
at [`d5534219`](REQUALIFICATION-CHECKPOINT.md#baseline-update-at-d5534219).
These results cover the recorded schedules only.

Decision sites remain source-only and unsupported for accepted MC/DC: the
IPv6 binding condition, the new forwarder zero-socket condition, listener
protocol selection, managed-domain deduplication and unavailable/available
report branches. Map each actual compiled occurrence and review both outcomes
before claiming coverage. Shared-domain functional assertions are not coverage
pairs. Signed-cache residency, opaque native QUIC, outbound DoH3, broader
transport schedules, original counterparts, performance and independent review
remain open. No slice acceptance is granted by this increment.
