# Transport rejection and failure counters

`S03-TRANSPORT-COUNTERS-001` adds bounded process-lifetime counters to the
transport entry points and DNS decoder. Send `SIGUSR1` to the daemon to write
a version 1 snapshot to stderr. This local diagnostic operation requires no
management endpoint or client credentials. Snapshot reads do not reset counters.

The [implementation](../../crates/tdns-transport/src/counters.rs) has eight
transport rows and 26 event columns, with saturating atomic `u64` totals.
Memory use is fixed. There are no client, destination, name or configuration
labels. A snapshot reads each field independently; simultaneous traffic can
advance different fields during the read. Do not treat sums as a transaction
or infer packet-loss rates without an independently observed offered workload.

## Event meaning

| Events | Observation and limits |
| --- | --- |
| `received` | UDP datagrams consumed, including rejected ancillary metadata; complete valid TCP/DoT frames; accepted HTTP request streams or DoQ bidirectional streams. Malformed TCP framing can fail before a complete frame is counted. |
| `connection_accepted` | A TCP socket or QUIC incoming attempt reached application admission. It does not certify a completed TLS handshake. |
| `global_limit`, `peer_limit` | The admission check rejected work for aggregate or peer capacity. The aggregate check takes precedence when both limits are full. TCP stops accepting at global capacity; this backpressure does not fabricate a rejection count. |
| `stream_limit` | An accepted HTTP/2 or DoQ stream was refused for the connection's task limit. HTTP/3 and QUIC also apply library flow control; paused acceptance is not counted as a refusal. |
| `malformed`, `malformed_dns`, `http_rejected` | Transport-size/framing rejection, DNS decode failure, or rejected HTTP request/body respectively. DNS decode failures may receive FORMERR. An HTTP route or method rejection is not labeled malformed DNS. |
| `proxy_rejected` | An untrusted or malformed PROXY request was rejected. UDP combines those causes; the counters do not disclose the supplied address. |
| `source_selection_failure`, `receive_failure` | Missing/invalid wildcard packet information or local connection identity; socket/protocol receive failure. Rejected packet information also increments receive failure. |
| `frame_timeout`, `request_timeout`, `write_timeout` | Handshake/frame/body deadline, handler deadline, or reply-write deadline. Handler and write accounting share the original absolute request deadline. |
| `handshake_failure` | TLS/QUIC negotiation or mandatory ALPN failed before dispatch. It does not classify cryptographic internals. |
| `dispatched`, `no_reply`, `invalid_reply` | Entry to the application handler, its deliberate/failed absence of a reply, or a reply rejected by transport framing. A deliberate policy drop can increment `no_reply`; it is not necessarily a failure. |
| `send_failure`, `replied` | Reply transmission failed or the transport accepted the complete response. HTTP/2 counts successful body queueing; UDP and stream writes do not establish client receipt. |
| `cancelled`, `task_failure`, `accept_backoff` | Observed peer/task cancellation, handler-task failure, or a temporary TCP accept error requiring backoff. Normal listener shutdown is not classified as a failure. |
| `upstream_source_failure`, `upstream_connect_failure`, `upstream_timeout` | Explicit upstream socket bind/preflight failure, connect/authentication failure, or UDP/TCP/TLS connection deadline. Bind failure on a new socket can also increment connect failure. These do not replace resolver exchange outcomes. |

DNSCrypt uses the UDP/TCP socket entry points; socket events are attributed to
those outer transports. The DNS decoder can attribute malformed plaintext to
the DNSCrypt transport after decryption. Zero in another row is not evidence
that a path was exercised or that all failures in a dependency were observed.

## Verification

The [socket regression](../../crates/tdns-transport/tests/counters.rs) prescribes
exact deltas for short/oversized packets, handler drops and deadlines, invalid
replies, a kernel-rejected UDP send, distinct peer/global overload and recovery,
expired upstream attempts, a rejected TLS handshake and a successful DoT reply.
It also disables wildcard packet information after a successful control,
observes rejection before dispatch, restores it and verifies recovery.

The stream regression in [ingress](../../crates/tdns-transport/src/ingress.rs)
uses bounded duplex buffers to distinguish frame, handler and write deadlines
and a broken reply pipe. Saturation and snapshot-shape checks use local state
or read-only snapshots. The [daemon regression](../../crates/tdnsd/tests/transport_counters.rs)
runs two fresh processes, requires zero initial totals, checks FORMERR and
REFUSED replies alongside exact counters, rereads unchanged totals and verifies
normal shutdown after the signal.

At runtime source commit `33296bb2` (crates tree
`62b1b20fba39d47aede4d9816b184aaf7ba31d4e`), the locked offline MSRV workspace
suite passed 1,000 tests across 87 targets; 16 environment-specific tests were
ignored in that command. The source-bind control was then run twice in fresh
namespaces by the reproduction script, and the daemon snapshot regression also
passed with `dnscrypt` enabled. Workspace build, formatting and strict Clippy
passed, including all targets and all features for Clippy. The host was Linux
x86_64, rustc 1.99.1 `58cf8f9c3`, LLVM 23.1.1. Builds disabled incremental
compilation and development/test debug information to bound local disk use;
the host default toolchain and committed manifests were unchanged. Execution
preceded the source commit with identical runtime contents. These are functional
verification results, without instrumented decision-coverage credit.

Run the [reproduction script](../../tools/transport/check_counters.sh) for the
socket and daemon cases plus two source-bind trials in fresh network namespaces.
The source trials require a distinct namespace and loopback brought up. An
initial setup without loopback produced `NetworkUnreachable` instead of the
prescribed bind failure; the corrected setup produced `AddrNotAvailable` for
both UDP and TCP and exactly one source/connect failure each. This was an
environment correction, not a product fix.

## Evidence freshness

The change reopens source-bound transport, decoder and dispatcher coverage for
the current implementation. The historical [release ledger](current/README.md)
and its profiles remain unchanged at their recorded source. Running the current
evidence verifier against the changed working tree rejects the old release input
digest at `crates/tdns-transport/src/egress.rs`; that is expected fail-closed
freshness behavior. After the runtime change was committed, the complete-runtime
guard rejects the old integrated-forwarder source snapshot earlier in the
verifier. The subsequently merged S05 waiter-deadline positive-record
test also rejected its older complete-runtime snapshot on this changed runtime;
13 negative controls passed. The [paired-deadline refresh](../s05/waiter-deadlines-counter-refresh/README.md)
later repeats 32 processes on runtime `bd76b9df`, preserving the historical
record and enforcing current-runtime identity for the new report. Other
source-bound replay obligations remain open.
New measurements and independent review remain required.
No historical candidate pair, infeasibility proposal or Q045 disposition gains
credit from these operational counters.
