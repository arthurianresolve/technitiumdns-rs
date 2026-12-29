# Explicit-peer DoH/2 connection reuse

**Case `S05-FORWARD-003`; candidate evidence only.** The opt-in
`--forwarder-doh-reuse` path maintains an exclusive idle HTTP/2 session for an
explicit HTTPS forwarder. Its key retains the policy view and generations,
source selection, exact peer, URI, TLS name and trust digest. A matched route's
domain component is removed from the pool scope so sequential misses for
different names in the same view can reuse the connection. Other views remain
isolated. The idle pool is capped at 16 sessions, each idle for at most 10
seconds and at most 60 seconds old at checkout.

The daemon regression runs the same three sequential names with the option off
and on. It observes one connection per query with reuse disabled, one connection
across two names within a view with reuse enabled, a separate connection for a
second view, and no peer request for a warm answer. Client IDs and complete A
answers remain correct.

The [locked Rust 1.99.1 Verify run at `1b60960`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50863498108/job/156991262566)
passed the daemon regression for same-view reuse and other-view isolation.
Both trials sent four peer queries, and two subsequent warm queries added no
peer work. The regression also checks for four distinct connections with
reuse disabled and two with it enabled.

A [focused cancellation regression](../../crates/tdns-transport/src/doh_pool.rs)
checks out an idle HTTP/2 session, waits until the peer observes the request,
and cancels while the response is held. It verifies that the peer connection
closes without another request and that the pool has no idle lease to reuse.
This test drives the pool over an in-memory stream. At source commit `cd2bcac`,
the focused cancellation test, the full `tdns-transport` test suite, and the
daemon same-view reuse test passed under Rust 1.99.1. Daemon cancellation and
reconnect tests, a pinned-original connection count, dedicated-host load
measurements, and independent review remain open. Keep reuse opt-in.

## Live cancellation and peer idle close

At `a8413e1b216d5e7ceaaeaad50c0ed4e04705b25d`, the
[physical lifecycle regressions](../../crates/tdns-transport/tests/doh_pool_lifecycle.rs)
exercise the public pool against a controlled TLS/HTTP/2 peer on loopback.
Each endpoint permits one connection and one idle session. Each accepted
connection authenticates the synthetic `localhost` certificate, negotiates
`h2`, and retains the expected loopback client source.

- The cancellation schedule first completes a query and reuses that session.
  The peer receives the complete second POST and holds its response. Dropping
  the caller closes the peer session and returns all managed capacity before
  a recovery lookup opens the second TLS connection. The peer observes exactly
  three distinct questions; it cannot mistake a replay for the recovery query.
- The idle-close schedule completes a query, then the peer sends graceful
  GOAWAY while idle. After that connection terminates, the next query opens a
  second TLS connection. The peer observes exactly two distinct questions.

Both schedules verify the complete successful DNS answer, reject any extra
stream on a closing connection, and observe a 30 ms window with no additional
TCP connection after final pool shutdown. The managed reservation snapshot
must be quiescent after cancellation and final shutdown. The peer accepts a
normal HTTP/2 terminal result or a transport error at shutdown; it never
accepts an additional application request as closure.

Twenty independent executions of the committed two-test binary passed, giving
40 physical lifecycle trials. These assertions cover the transport pool, not
the daemon's separate rule for preserving an admitted resolver worker when a
client disconnects. Pinned-original connection counts, daemon cancellation
and reload races, dedicated-host measurements, integrated source-bound replay
and independent review remain open under `S05-DOH-REUSE`. The
[execution record](doh-pool-lifecycle-a8413e1b.json) retains the source and build
identity and the applicable checks. This adds no performance, MC/DC or slice
acceptance claim.

After reconciliation with `dev`, `e34b5985` again passed all 1,209 workspace
tests, workspace build, all-target Clippy and formatting. The incoming Q046
pair at `2254d3c6` passes its scoped current-source verifier on this merged
tree; all 19 comparator and five verifier regressions pass. The execution
record keeps both tested revisions and their Q046 results separate. The
earlier `a8413e1b` paired reports remain in commit `78fcf87e`.

Reproduce the focused schedules with the locked MSRV runner:

```sh
python3 -B tools/run_workspace_tests.py -- -p tdns-transport --test doh_pool_lifecycle
```

## Live daemon disconnect, reconnect and reload

The [daemon lifecycle module](../../crates/tdnsd/tests/forwarding_config/doh_lifecycle.rs)
extends `S05-FORWARD-003` through the real process, classic TCP/UDP listeners,
route reload task and opt-in DoH pool. A controlled TLS/HTTP2 peer publishes
each complete POST to the test before it may answer. Its admission snapshot
independently counts accepted connections and live streams. The daemon's
SIGUSR1 resource samples provide a separate observation of active work,
queued work, waiters and single flights.

Every upstream endpoint permits one connection and one idle session. The
fixtures authenticate ephemeral `localhost` certificates and check the
loopback source. They assert the exact sequence of peer question names,
client IDs, answers and diagnostic outcomes, and observe 50 ms quiet windows
for unwanted POSTs after positive peer controls.

| Schedule | Required observation |
|---|---|
| Sole TCP caller disconnects | The caller's waiter retires while one admitted worker and flight remain. A UDP client demonstrably joins that flight without another POST. Its result is cached; a distinct subsequent miss reuses the same TLS session. Three POSTs use one connection. |
| Peer closes an idle session | After a successful query, the peer's two-second idle timer releases its connection and stream ownership. A new miss succeeds on the second connection; a warm read remains silent. Two POSTs use two connections. Warm TTL bounds use independently observed elapsed time. |
| Reload with an old response held | Two worker seats allow old and new generations to overlap, each with a separate one-connection endpoint. Both flights are observed simultaneously. The new response completes first, the old TCP client still receives its original answer, and later reads retain the new generation's answer. Two POSTs at each endpoint use one connection per endpoint. |
| Reload with one worker seat | The new-generation lookup queues behind the held old worker. Its caller receives SERVFAIL and EDE 0, `Waiting for resolver. Please try again.` The queued worker survives caller expiry. Releasing the old worker starts the new POST; a new UDP caller joins it and receives the new answer, which remains cached. Each endpoint receives one POST and one connection. |

The initial reload fixture used one worker while expecting concurrent old/new
completion. It received SERVFAIL, as bounded admission requires. The concurrent
schedule now declares two worker seats, and the separate pressure schedule
verifies the one-worker queue and recovery contract explicitly. This was a
fixture-capacity correction, not a product regression or a relaxed response
oracle. The original failing log digest is retained in the execution record.

After completed work, SIGTERM must exit successfully, emit an explicitly
labelled shutdown report with `quiescent=true`, and leave each peer with zero
connection, stream and resolver-waiter ownership. The earlier unlabelled
shutdown assertion was strengthened before final verification; its passing
preliminary run retains its own source identity in the execution record.

At `9ca2dcd5ad61384f548929a30d48f74b3632dd21`, all four schedules passed
20 independent executions of fixed test and daemon executables: 80 schedule
executions, with both executable hashes checked after every run. Twenty
ordinary Cargo-runner executions also passed. All 1,215 default workspace
tests passed, with zero failures and 16 ignored checks, alongside workspace
build, all-target Clippy and formatting on Rust 1.99.1. The
[execution record](doh-daemon-lifecycle-9ca2dcd5.json) retains source, toolchain,
lockfile, executable and log identities and the preliminary fixture failure.
Only normalized synthetic metadata is committed; raw logs and temporary
certificates remain outside Git.

These are Rust candidate process regressions. They do not measure immediate
FIN handling independently of the listener deadline, a reset racing a POST,
trust rotation, pinned-original connection counts, matched-load performance
or independently accepted MC/DC. Those requirements and integrated S05 review
remain open under `S05-DOH-REUSE`, Q033 and the shared-waiter timing decision.

```sh
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_lifecycle
```

## POST resets and same-endpoint trust rotation

The [session regressions](../../crates/tdnsd/tests/forwarding_config/doh_sessions.rs)
use a [controlled HTTP/2 peer](../../crates/tdnsd/tests/forwarding_config/doh_raw_peer.rs)
at a stable loopback endpoint. The fixture can reset a received POST, hold a
valid DNS response before HTTP completion, and rotate the certificate used by
future TLS connections. It counts TCP accepts, successful handshakes, failed
handshakes and live connection owners independently of the daemon's managed
reservation report.

| Schedule | Required observation |
|---|---|
| Reset after the complete POST, before response headers | The reused session is retired, the caller receives SERVFAIL, and no automatic POST follows. An explicit new caller retries on the second connection, succeeds, and supplies a silent warm read. Three POSTs use two authenticated connections. |
| Reset after a valid DNS payload without END_STREAM | A byte observer first witnesses DATA accepted by TLS; a subsequent PING/PONG proves that DATA preceded the acknowledgement. The caller and flight remain pending, and a 50 ms UDP window contains no reply. Reset then yields SERVFAIL. The explicit retry and warm answer use the declared OLD address, so the valid-looking NEW payload cannot have entered cache. |
| Replace the client CA at an unchanged endpoint | CA-only reload publishes a new generation; the next lookup retires the idle old lease before reauthentication. With the peer still presenting the old certificate, the next attempt fails before any POST with SERVFAIL and EDE 23. Rotating the peer to the new certificate permits recovery and a fresh lookup of an old-generation name. Three TCP attempts comprise two successful and one rejected handshake; three POSTs are accepted. |
| Rotate trust while old work owns the only connection slot | Two worker seats permit both generations to exist, but the new worker waits for the one endpoint reservation. No new handshake or POST occurs before release. The old TCP caller receives its old-policy answer, then the new generation authenticates a fresh session and publishes its own answer. A warm read retains the new answer. |

The DATA witness observes actual writes below HTTP/2 scheduling. A queued
PING alone could overtake queued DATA, so it is sent only after the observer
has counted the entire DNS payload. Its fragmented-frame self-test excludes
SETTINGS, PING and all frame headers, counting only five declared DATA bytes.
Peer receipts, pending daemon ownership and the UDP quiet window provide
additional controls before the reset is released.

Every schedule retains the one-connection endpoint ceiling and requires a
labelled, quiescent daemon shutdown and zero peer connection owners. The
[shared fixture module](../../crates/tdnsd/tests/forwarding_config/doh_peer.rs)
now owns daemon startup, sampling, configuration and reply assertions for both
the existing lifecycle and new session schedules.

These observations qualify the specified reset boundaries and CA-reload
paths. Earlier request-write/reset boundaries, TLS resumption and native-route
permutations, pinned-original connection counts, matched-load evidence,
integrated replay and independent review remain open under `S05-DOH-REUSE`.
They grant no independent compatibility, performance, MC/DC or slice acceptance.

```sh
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_sessions
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_
```

At committed candidate `4dfe8d36`, all four schedules passed 20 independent
executions of fixed daemon/test artifacts: 80 passing schedule executions,
with unchanged executable hashes checked after every run. The broader `doh_`
filter passed 12 tests, including the four earlier daemon schedules and the
DATA-witness control. All 1,220 default workspace tests passed with zero
failures and 16 ignored checks; locked/offline workspace build, all-target
Clippy and formatting passed on Rust 1.99.1. Q046's scoped-source verifier and
its five scope regressions also pass without recapture. The
[normalized execution record](doh-session-retirement-4dfe8d36.json) binds the
source, runtime snapshot, executable and log digests to these results. Raw
logs and temporary keys remain outside Git. No campaign baseline advances;
28 of 29 campaign inputs still require requalification. These candidate
regressions grant no original parity, performance, MC/DC, independent-review
or slice-acceptance credit.

After merging the incoming shared-NAT fairness regression, integration source
`e69252ba` also passed all 1,220 workspace tests, with 16 ignored checks, and
all-target Clippy. The first merged run at `fe6ef0f6` failed when an unrelated
transport-counter fixture's UDP read returned `Interrupted`. Its unchanged
focused rerun passed. The fixture now retries interruptions within its
original timeout; all seven counter tests and the final full suite pass.
The execution record preserves both runs and the lack of a deterministic
signal reproduction. Production source did not change after the fixed-artifact
DoH candidate; Q046 still passes and no campaign baseline advances.

## Resets before POST body completion

Two additional [daemon schedules](../../crates/tdnsd/tests/forwarding_config/doh_sessions.rs)
exercise `S05-FORWARD-003` while the POST body remains blocked by stream flow
control. The controlled peer first completes a priming exchange. It then
withholds stream credit on the second POST on that same authenticated
connection:

| Request-write boundary | Required observation and result |
| --- | --- |
| Headers with zero DATA bytes | The peer lowers the stream window to zero, witnesses the complete SETTINGS frame accepted by TLS, then receives a later PING acknowledgement before completing the prime. The next POST contains headers with a positive declared body length and no DATA. |
| One DATA byte | The peer advertises a one-byte stream window and receives exactly `[0]`, the first byte of the normalized DNS ID. It withholds WINDOW_UPDATE, so the remaining DNS header and question cannot arrive. |

Both schedules observe one worker, flight, waiter and endpoint reservation
while the body is incomplete, and a 50 ms UDP window contains no response.
The controlled reset yields SERVFAIL with no answers. The daemon releases its
worker, flight, waiter and connection reservation; the peer observes zero live
TCP owners. No automatic POST follows. A new caller explicitly retries on
connection two, receives the declared synthetic answer, and warms the cache.
Each schedule accepts three POST headers but only two complete DNS bodies
across two successful TLS connections. Shutdown retains those counts and
releases all owners.

The [HTTP/2 actions](../../crates/tdnsd/tests/forwarding_config/doh_raw_peer/stream.rs)
now live separately from peer startup, byte observation and owner accounting.
The SETTINGS witness counts a frame only after its complete payload was
accepted by TLS and excludes ACK frames; a byte-fragmented control checks both
properties. The earlier DATA witness still checks five payload bytes while
excluding framing and control traffic. Witnessing the SETTINGS write before
queueing PING prevents the acknowledgement from overtaking the configuration
change. A complete prime can precede the initial SETTINGS acknowledgement, so
the fixture first drives that acknowledgement before publishing another
window setting. The initial fixture run omitted that wait and failed with
`SendSettingsWhilePending`; its observation and source digests are retained
in the execution record rather than attributed to the daemon.

Reproduce the session schedules and their wider fixture controls with:

```sh
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_sessions::
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_
```

These are candidate functional regressions. Immediate FIN, other socket-write
failure boundaries, native/resumed TLS variants, original connection counts,
matched load and independent review remain open. No campaign baseline,
performance, MC/DC or slice-acceptance credit is granted.

At committed candidate `62763f96`, the two new write-boundary schedules and
four retained reset/trust schedules passed 20 executions of fixed test/daemon
artifacts: 120 schedule executions, including 40 at the new boundaries. Both
executable hashes remained unchanged after every execution. The wider `doh_`
filter passed 15 tests, including both byte-witness controls and the earlier
lifecycle regressions. All 1,223 default workspace tests passed with zero
failures and 16 ignored checks; locked/offline workspace build, all-target
Clippy and formatting passed on Rust 1.99.1. Q046's scoped-source verifier and
five scope regressions pass without recapture. The
[normalized execution record](doh-request-write-boundaries-62763f96.json)
retains source, runtime, toolchain, executable and log identities, including
the initial fixture failure. No registered campaign baseline advances;
28 of 29 campaign inputs still require requalification.

## Pinned-original sequential connection comparison

The [new paired observation](doh-reuse-original-comparison/README.md) runs the
pinned original with Advanced Forwarding, Rust default and Rust opt-in reuse
against the same controlled authenticated HTTP/2 peer. Two fresh processes
per mode execute four distinct cold names across two configured client groups
and four warm reads. The original uses one TLS connection, Rust default four,
and Rust reuse two. All modes make four POSTs, warm reads add none, and peer
TLS ownership reaches zero after process shutdown. All 48 parsed replies
match the declared client fields within bounded TTL aging.

The original shares its connection across these groups; Rust retains its
per-view separation. This narrows the original-count evidence gap without
claiming a connection or latency advantage over the original. The
[execution record](doh-reuse-original-comparison/execution.json) pins the
producer, binaries, loaded/available reference identities, environment and
observations. Its comparator and 24 mutation controls pass. This remains a
sequential functional comparison; native/resumed-session permutations,
matched load and independent review remain open under `S05-DOH-REUSE`.

The [qualification at `80925c08`](doh-reuse-original-comparison/current-80925c08/README.md)
retains the two original observations unchanged and refreshes four Rust
processes after incoming API documentation edits. Its complete source snapshot,
new standalone binary and all recorded client/work/ownership checks pass.
The original/default/reuse count difference remains 1/4/2. Documentation
tests, all-target Clippy, formatting and Q046 checks pass on that candidate;
the earlier full suite remains separately bound to `aaf22e8c`.

## TLS 1.3 resumption and native pooled-route recovery

The [resumption schedules](../../crates/tdnsd/tests/forwarding_config/doh_resumption.rs)
use a TLS-1.3-only peer and observe rustls's actual handshake kind after each
authenticated connection. A peer issuing two tickets yields a full handshake
followed by a resumed handshake after session retirement. With ticket issuance
disabled, the same reconnect path performs two full handshakes. Connection
counts alone do not supply this distinction.

| Schedule | Assertions |
| --- | --- |
| Explicit reuse, tickets enabled | A valid DNS DATA payload with NEW address remains HTTP-incomplete without END_STREAM. The caller stays pending until reset, then receives SERVFAIL. No automatic POST follows. An explicit retry resumes TLS on connection two, returns OLD, and supplies a silent warm read. Three POSTs use two connections. |
| Explicit reuse, tickets disabled | The same incomplete-body, retirement, retry and warm-cache assertions hold, but connection two authenticates with a full handshake. |
| Native pooled default, conditional and named routes | Each route completes the same incomplete-response reset through its configured `connection_pool`. One worker, flight and waiter remain pending before reset. SERVFAIL has no EDE and enters a declared one-second failure cache. The immediate repeated question is suppressed without peer traffic. A distinct cold question resumes TLS on connection two and caches NEW. After failure expiry, the failed question is fetched on that connection and caches OLD. Four POSTs use two connections; positive cache entries progress from one to three. Positive-controlled UDP guards at the HTTPS peer port and unused route observe no fallback. |
| Native pooled default route, tickets disabled | The same native failure suppression, independent-key recovery, expiry and cache assertions hold with a second full handshake. |
| Explicit CA reload after an observed resumed handshake | After full connection one and resumed connection two, a CA-only reload publishes a new generation. The old certificate is rejected before POST with SERVFAIL and EDE 23. Rotating the peer to the new certificate permits a fresh full handshake on TCP attempt four. An old-generation cached name is fetched again and returns NEW; its warm read stays silent. Four POSTs accompany three successful handshakes and one rejected handshake. |

Every schedule preserves a one-connection endpoint ceiling and requires a
labelled shutdown report, quiescent managed ownership and zero live peer TCP
owners. Native reports use their own version-4 worker/flight/cache counters;
legacy forwarding uses its version-3 report. Both positive and SERVFAIL reply
helpers now check response type, correlation, recursion flags and absence of
AD/TC or unexpected sections. Native reset EDE is explicitly checked empty;
explicit reset EDE is outside these assertions except the CA-rejection case.

The DATA/PING witness established in the earlier reset schedules is retained.
Native tests use Linux's platform-verifier `SSL_CERT_FILE` input with a fresh
synthetic trusted certificate. They do not disable certificate validation.
The named case goes through a native authority forwarder zone; conditional
and named cases retain an unused UDP route as a fallback control. All native
cases additionally watch UDP on the actual HTTPS peer port. Each guard first
receives and consumes an injected datagram with the expected source and payload;
TCP/UDP port collisions are resolved before the daemon starts. No native
live-configuration reload is implied by these immutable setup fixtures.

These are candidate functional regressions under `S05-FORWARD-003` and support
`S03-POOL-LIFECYCLE-001` and `S05-FAILURE-001`. Their original reset/resumption
counterparts were not captured; the separate pinned-original sequential count
comparison remains unchanged. Unpooled native routes, TLS 1.2 resumption,
ECS/cross-view variants, native trust lifecycle, immediate FIN, other socket
write failures, matched load, independent review, MC/DC and slice acceptance
remain open.

```sh
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_resumption::
python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config doh_
```

At committed candidate `d30a3e5b`, all seven schedules passed 20 executions of
fixed daemon/test artifacts: 140 passing schedule executions, with unchanged
executable hashes checked after every run. All 1,231 default workspace tests
passed with zero failures and 16 ignored checks; locked/offline workspace
build, all-target Clippy and formatting passed on Rust 1.99.1. Q046's refreshed
pair and all six scope regressions pass. The
[execution record](doh-native-resumption-d30a3e5b.json) binds these results to
the source, actual handshake assertions, resource/cache states, binaries and
log digests. It retains the earlier observer-coverage gap explicitly: the
initial fixture watched only the unused UDP route. The final source adds a
positive-controlled guard at the HTTPS peer's UDP port as well. No unsupported
zero is credited to the earlier source.

The candidate includes the incoming shared-reply cache optimization; the
seven schedules and full workspace suite were rerun after merging it. No
registered campaign baseline advances; all 29 registered input sets require
requalification at this recorded candidate. Independent review and the
remaining variants above remain open.

The [sequential connection-count refresh](doh-reuse-original-comparison/current-d30a3e5b/README.md)
also uses four new Rust processes from a separately built default-feature
daemon. Both original observations remain byte-identical to the frozen
`aaf22e8c` pair. All client, POST and ownership checks pass; connection counts
remain 1/4/2. The comparator and all 24 rejection controls pass. This separate
count case supplies neither original reset/resumption parity nor load evidence.

## Unpooled native reset and idle close

Four additional Linux schedules omit `connection_pool` on native default,
conditional and named authority-forwarder HTTPS routes. This selects Hickory's
HTTP/2 adapter; it can retain sessions without using project-managed pool
reservations. The shared fixture exercises both adapters without assuming their
ownership lifetimes are identical.

Each unpooled schedule sends a complete NEW DNS payload without HTTP
END_STREAM. A DATA/PING witness precedes a 50 ms no-reply window. The report
must show one worker, flight and waiter, one native TCP owner, no pending TCP
connect, no native UDP socket and zero managed reservations. A stream reset
yields SERVFAIL with no answers and empty EDE. The one-second failure entry
suppresses an immediate repeated question without another POST.

Hickory marks the session failed and prunes it at the next connection acquire
in `vendor/hickory-resolver/src/name_server.rs`. Its TCP owner can remain after
the failed stream; the next distinct cold lookup authenticates on connection
two and the failed owner retires. The test checks that only one peer TCP owner
remains, serves NEW, and observes a silent warm repeat. It then drops that
healthy peer connection between queries and observes zero peer/native TCP
owners without eager replay. After the failure interval, an explicit caller
opens connection three, fetches OLD for the formerly failed question and caches
it. The four complete POSTs map to connections `1, 1, 2, 3`.

With tickets enabled, the server observes TLS 1.3 handshakes
`Full, Resumed, Resumed`. The ticket-disabled default-route control requires
`Full, Full, Full`. Managed schedules retain their existing two-connection
mapping. Both adapters require three final positive entries, no failure entry,
silent warm reads and empty positive-controlled UDP guards at the HTTPS port
and unused route. Native shutdown checks now require both the managed resource
report and the separate native socket report to be quiescent after the labelled
shutdown phase. A peer-side zero independently confirms transport retirement.

Resource sampling consumes each report through its `process_descriptors`
trailer before requesting another signal sample. This prevents a native socket
sample from using fields left over from an earlier resource report. Shutdown
observation skips running reports before checking the shutdown records.

Original reset and idle-close/resumption counterparts remain uncaptured.
Immediate FIN during an active request, other socket-write boundaries, TLS 1.2,
ECS/cross-view and native trust variants, matched load, MC/DC, independent review
and acceptance remain separate work. The idle peer drop does not classify the
wire-level close as FIN versus RST.

At `95232e6b`, all eleven schedules passed twenty fixed-artifact processes:
220 schedule executions, with test and daemon hashes checked unchanged after
each process. All 1,235 workspace tests passed with zero failures and 16 ignored
checks. Locked/offline build, all-target Clippy and formatting passed on Rust
1.99.1. Q046 and six verifier scope tests pass. The
[execution record](doh-native-unpooled-95232e6b.json) binds the source, asserted
transitions, binaries, commands and log digests. The
[fresh sequential count comparison](doh-reuse-original-comparison/current-95232e6b/README.md)
retains frozen originals, matches 48 client replies and preserves counts of
1/4/2. All 24 comparator rejection controls pass.

An earlier fixed run at `60218123` passed 219 schedule executions and failed
one explicit-route no-reply assertion on process twenty. That helper did not
retain the socket result or DNS payload, so the cause cannot be classified
retrospectively. The diagnostic change prints both on any recurrence. Sixty
focused explicit processes and fifty-five eleven-schedule diagnostic processes
passed before filesystem-capacity checks stopped their batches. A separate
diagnostic batch encountered ENOSPC during setup; its failures remain recorded
as environment failures. These diagnostic runs used source contents matching
`95232e6b`, compiled before that commit, and remain separate from its clean
committed qualification. The intermittent assertion remains an open reproduction
gap; passing reruns do not establish its cause or a product fix.

The [later interrupted-read correction](#interrupted-udp-observations) fixes a
separately reproduced fixture defect while retaining that original outcome gap.

The record also retains the initial fixture's incorrect assumptions about
Hickory's retirement timing and cross-prefix report sampling. No campaign
baseline advances; all 29 registered input sets require requalification at this
candidate. Independent review and the remaining work above stay open.

## Interrupted UDP observations

At published source `b0c51037`, a diagnostic run failed the same explicit-route
schedule while receiving its reset SERVFAIL. The socket returned OS error 4,
`Interrupted`; this was not an observed premature DNS answer. The old fixture
unwrapped positive reads and treated an interrupted no-reply read as an
assertion failure. The [execution record](doh-udp-observation-9962a029.json)
identifies that run's test/daemon artifacts separately from the earlier fixed
qualification artifacts.

`doh_peer::recv_for` now retries interrupted reads against one absolute
deadline. Each blocking receive gets the remaining budget. At expiry, a final
nonblocking receive checks for an already queued packet before a zero
observation is possible. The helper restores the caller's socket timeout.
Positive reply reads, SERVFAIL reads, 50 ms no-reply windows and positive UDP
guard probes use it. Production daemon code and frozen original expectations
are unchanged.

Three Linux controls exercise the observer through actual sockets. Two use
Python's standard-library `ctypes` and `tgkill` to direct SIGUSR2 to the receiving
Rust thread after observing its socket syscall argument in procfs. They check
Tokio's signal reception separately. One requires a declared 250 ms window to
end during repeated interruptions; a receive policy that restarts its timeout
instead accepts the controller's late packet. The positive control returns an
exact payload and source after three signals. A third control checks an already
queued packet with zero budget, then requires WouldBlock once drained. Socket
timeouts are restored, and controller handshakes and shutdown are bounded.
Python is already required by Linux MSRV CI; no additional Cargo dependency,
reference runtime or optional capture environment is required.

Against the committed controls, the old one-shot policy fails both real-signal
cases with EINTR. A deliberately broken full-timeout retry policy fails the
deadline case by accepting the late packet. The source and both fixed-artifact
hashes were restored after these rejection controls. At `9962a029`, all 29
DoH-focused tests passed twenty fixed-artifact processes: 580 test executions.
All 1,238 workspace tests passed with zero failures and 16 ignored checks.
Locked/offline build, all-target Clippy and formatting passed on Rust 1.99.1.
Q046 and six scope tests pass. The
[fresh sequential comparison](doh-reuse-original-comparison/current-9962a029/README.md)
matches all 48 client replies, preserves 1/4/2 connection counts and passes all
24 comparator rejection controls.

This corrects the confirmed EINTR handling defect. The original `60218123`
no-reply assertion did not retain its receive outcome, so its exact cause
remains unclassified. Neither this correction nor passing reruns retroactively
prove that it was EINTR or establish original/candidate parity. Original
reset/resumption counterparts, TLS 1.2, further active-close/trust variants,
matched load, MC/DC, independent review and acceptance remain open. No campaign
baseline advances; all 29 registered input sets require requalification at this
candidate.

## TLS 1.2 stateful and stateless resumption

Nineteen Linux schedules extend `S05-FORWARD-003` / MI-003 using the
[shared resumption drivers](../../crates/tdnsd/tests/forwarding_config/doh_resumption.rs)
and [controlled TLS peer](../../crates/tdnsd/tests/forwarding_config/doh_raw_peer.rs).
The peer requires TLS 1.2 and HTTP/2 ALPN, then records the actual negotiated
protocol and rustls handshake kind after successful authentication. Production
TLS policy, DNS behavior, dependencies and frozen original expectations are
unchanged.

| Peer configuration | Schedules | Resumption witness |
| --- | ---: | --- |
| Eight-entry stateful session cache; stateless tickets disabled | 8 | Full then Resumed, using session IDs |
| No server session cache; stock rustls aws-lc stateless ticketer enabled | 8 | Full then Resumed, using tickets |
| Neither session cache nor tickets | 3 | Full on every successful authentication |

Each positive mechanism covers explicit reset/retry, native managed and
unpooled default/conditional/named routes, and explicit CA reload after an
observed resumption. The three shared full-handshake controls cover explicit,
managed-native default and unpooled-native default paths. They do not add
conditional/named or CA-reload controls with resumption disabled.

Reset schedules retain the DATA/PING witness and 50 ms no-reply window: valid
NEW DNS DATA without HTTP END_STREAM cannot publish. Reset yields SERVFAIL;
a later caller fetches OLD and its warm repeat is silent. Explicit POSTs use
connections `1, 1, 2`. Native managed POSTs use `1, 1, 2, 2`, with one-second
failure suppression, distinct-key recovery and expired failed-key refetch.
Unpooled POSTs use `1, 1, 2, 3`: the failed Hickory session retires on a later
cold acquire, then an idle peer close requires another connection. Its
successful handshake kinds are Full/Resumed/Resumed, or Full/Full/Full in the
disabled control. Native tests retain separate managed/native socket accounting,
positive-controlled UDP guards at the HTTPS port and unused route, cache
transitions and labelled shutdown quiescence.

The explicit trust schedule first authenticates Full then Resumed. After a
CA-only reload, the old certificate fails before POST on TCP attempt three
with EDE 23. Peer rotation permits Full on attempt four, refetches an
old-generation cached name as NEW and supplies a silent warm read. Its four
complete POSTs use connections `1, 1, 2, 4`. The initial reset in this trust
schedule occurs after the POST and before response DATA; the incomplete-DATA
witness belongs to the separate reset schedules. Native fixtures use immutable
platform trust setup; they supply no native trust-reload evidence.

At merged candidate `dd714f96`, all 48 DoH-focused tests passed twenty processes
of fixed integration-test and daemon artifacts: **960 passing executions**,
with hashes checked after each process. The locked offline Rust 1.99.1 workspace
passed **1,263 tests, zero failures and 16 ignored checks**. Build, all-target
Clippy and formatting passed. The [execution record](doh-tls12-resumption-dd714f96.json)
pins source objects, scenarios, artifacts, log digests and both completed
preliminary qualifications at `8df3b0bd` and `c8ea4065`. The final run includes
incoming `4c827355` and `26a2b3ee`; the latter splits native socket tests without
changing the production UDP projection. No old execution is relabelled.

The first merged workspace run at `f6bb6db6` passed 1,214 tests, failed the
resource fixture
`s01_resource_001_explicit_forwarder_reports_shared_work_cache_and_shutdown`,
and stopped with 16 ignores. Its direct negative receive returned an error
other than WouldBlock/TimedOut; the kind was not printed and remains
unclassified. The record preserves that failed run, its log digest and the
post-failure retained test artifact without claiming a pre-run hash guard.

The final source extracts the existing `recv_for` body unchanged into
[shared test support](../../crates/tdnsd/tests/support/udp_observation.rs).
[Resource-counter fixtures](../../crates/tdnsd/tests/transport_counters.rs) now
use it for all blocking UDP reads and three 100 ms no-datagram windows,
restoring the previous timeout afterward. Unexpected observations include the
error or received bytes. The separate immediate nonblocking check remains.
A one-shot policy with timeout restoration fails both real-signal controls
with kernel EINTR; the restored shared helper passes all three controls.
An initial mutant failed first at timeout restoration and is retained without
EINTR credit. These controls demonstrate a fixture weakness; they do not
classify the unlogged workspace error. The final candidate also passes
**140 resource-counter test executions across twenty fixed-artifact processes**.

The plan checker exposed incoming Q046 and Q047 probe edits without revision
increments. Their revisions are corrected from 21 to 22 and 3 to 4, respectively;
both remain open. The record retains the failing-source and failure-log digests.
The corrected plan/API checks, Q046 verifier, seven Q046 scope tests, five runtime
source tests and two incoming S04 source-check tests pass.

The [fresh sequential comparison](doh-reuse-original-comparison/current-dd714f96/README.md)
retains both frozen originals and four new default-feature Rust processes;
counts remain original/default/reuse = 1/4/2. All 24 comparator rejection
controls pass. This does not provide original TLS 1.2 reset/resumption or
resumed CA-reload counterparts. The historical `60218123` receive outcome stays
unclassified. Active-request immediate FIN, other socket-write boundaries,
ECS/cross-view/native trust lifecycle variants, original lifecycle comparisons,
matched load, MC/DC, independent review and slice acceptance remain open.
All 29 registered campaigns require requalification; no baseline advances.

## Active TCP FIN during an incomplete response

Twenty-seven [Linux FIN schedules](../../crates/tdnsd/tests/forwarding_config/doh_resumption/tcp_fin.rs)
extend `S05-FORWARD-003` / MI-003 and support `S03-POOL-LIFECYCLE-001` and
`S05-FAILURE-001`. Q033 revision 31 stays open. Shared drivers retain every
existing reset/resumption assertion; the FIN test matrix lives in its own
module. Production code, TLS policy, retry policy and dependencies are unchanged.

The [controlled peer](../../crates/tdnsd/tests/forwarding_config/doh_raw_peer.rs)
first sends a full valid NEW DNS payload without HTTP END_STREAM. A DATA/PING
witness and a 50 ms no-reply window establish that it remains unpublished.
The FIN-only peer retains a duplicate read owner, drops its HTTP/2 task,
then calls `TcpStream::shutdown(Write)` and acknowledges success. It invokes
neither TLS shutdown nor an HTTP/2 stream reset. The read owner drains input
until the daemon closes or resets its side, avoiding an unread-data close by
the fixture at initiation. No packet capture classifies subsequent close flags;
the FIN initiation witness is the successful kernel write-half shutdown.

| Configuration | Schedules | Successful handshake kinds |
| --- | ---: | --- |
| TLS 1.3 tickets | 7 | Full, then Resumed on later connections |
| TLS 1.2 stateful IDs with tickets disabled | 7 | Full, then Resumed |
| TLS 1.2 stateless tickets with server cache disabled | 7 | Full, then Resumed |
| TLS 1.3 tickets disabled / TLS 1.2 cache and tickets disabled | 6 | Full on every connection |

Each positive mechanism covers explicit forwarding and native managed/unpooled
default, conditional and named routes. Disabled controls cover explicit,
managed-native default and unpooled-native default paths in both protocols.
Actual server-side negotiated protocol, HTTP/2 ALPN and rustls handshake kind
are asserted separately from TCP counts.

Explicit and managed-native routes fail without an automatic replay. Their
POST mappings remain `1, 1, 2` and `1, 1, 2, 2`, respectively. Explicit failure
must occur within 2,000 ms of dispatch, below its configured 3,000 ms caller
deadline. Native failure must occur within 1,500 ms, below the configured
2,000 ms caller and 3,000 ms worker deadlines. Removing only the FIN operation
while retaining the peer read owner makes the explicit control fail at the
before-deadline assertion (2.751914704 s). A timeout alone cannot qualify.

The unpooled adapter preserves Hickory's existing one-reconnect policy in
[`NameServer::send_inner`](../../vendor/hickory-resolver/src/name_server.rs).
After FIN on the reused connection, the peer witnesses exactly one replay on
connection two. It again sends NEW DATA without END_STREAM, witnesses that
boundary and sends FIN on the fresh connection. Failure must arrive before
the same 1,500 ms bound, with no third automatic connection or POST. Both
failed TCP owners retire. Independent-key recovery then uses connection three;
an idle peer close followed by failed-key refetch uses connection four. Five
POSTs map to `1, 1, 2, 3, 4`. This differs from the older application-reset
schedule, which retains a native TCP owner until the next acquire.

Native schedules retain one-second failure suppression, positive cache entries
1→3, failure entries 1→0, explicit OLD refetch and silent warm reads. Positive
UDP guards at the HTTPS peer port and unused route stay empty. Labelled
shutdown requires both managed and native ownership to quiesce, with zero
peer TCP owners.

The first fixture incorrectly applied the managed no-replay expectation to
unpooled routes: 16 tests passed and 11 failed after leaving the replay
unanswered. A diagnostic returned EDE 0, Waiting for resolver, at 2.00264063 s.
The corrected fixture follows the pre-existing source policy and exercises
the replay and its bound. This is a fixture-model correction; it changes no
production behavior. The [record](doh-tcp-fin-89252587.json) retains both failure
logs, their uncommitted-source/artifact gap, the corrected runs and no-FIN
control. It also retains a diagnostic command error in which no tests ran.
The earlier `60218123` and `f6bb6db6` unlogged receive errors remain unclassified.

At merged candidate `89252587`, **1,500 DoH test executions** passed across
twenty processes: 540 new FIN executions and 960 existing schedules. Test and
daemon hashes were checked after each process; immutable copies are retained
outside Git. The locked offline Rust 1.99.1 workspace passed **1,290 tests,
zero failures and 16 ignores**; formatting, build and all-target Clippy passed.
The merge includes `3bec03e0`, `8b00ac85` and `07edaaf8`. Current Q046, 19 Q046
scope tests, five runtime-source tests, three S04 source tests and plan/API
consistency checks pass.

The [fresh sequential comparison](doh-reuse-original-comparison/current-89252587/README.md)
retains the frozen originals and four new default-feature Rust processes;
counts remain original/default/reuse = 1/4/2. All 48 client replies match and
all 24 comparator rejection controls pass for this cohort. Original active-FIN
counterparts remain uncaptured. FIN before response DATA or during POST writes,
other close/write boundaries, client TCP FIN versus deadline (MI-009),
ECS/cross-view/native trust lifecycle, matched load, MC/DC, independent review
and acceptance remain open. No campaign baseline advances; all 29 campaigns
require requalification.


## Pinned-original active FIN comparison

The [paired explicit-route cohort](doh-fin-comparison-74dd6c9e/README.md)
adds four pinned-original and eight Rust captures, each in a fresh isolated
process. Original observations were committed at `74dd6c9e` before candidate
capture. Across TLS 1.2/1.3, the verifier checks 72 replies, 48 POSTs, 12 raw TCP
write-half shutdown commands and 24 silent warm reads. All modes withhold
valid NEW DATA without END_STREAM, fail before the 2,000 ms bound and recover
OLD answers. Three positive entries remain per process; shutdown owners are
measured zero. Original and reuse POSTs use connections 1/1/2/2; default uses
1/2/3/4. Full then Resumed is observed for the original; no TLS 1.2 mechanism
claim follows from this OpenSSL fixture.

**Diagnostic compatibility remains open:** the original FIN failure returns
EDE 0 with its content-copy exception and EDE 13 with the held question. Both
Rust modes return no EDE. All eight differences are visible in
[comparison.json](doh-fin-comparison-74dd6c9e/comparison.json); no diagnostic
fix or approved deviation is claimed. Q033 revision 32 remains open. The
separate sequential count exception remains pending independent review.

[Execution metadata](doh-fin-comparison-74dd6c9e/execution.json) distinguishes
capture source `74dd6c9e` from unchanged daemon build `89252587` and reuses the
latter's recorded Rust qualification without claiming new suite executions.
Eight comparator tests pass, including immutable-original and completeness
controls. Both exploratory no-FIN mutants fail the deadline assertion; their
unrecorded early source/artifact identities are explicit limitations.

This narrows the original-FIN gap to the explicit route in this profile.
Native-route FIN, reset and CA-reload original counterparts, other active-close
and write boundaries, MI-009 client FIN, ECS/cross-view/native trust variants,
load, MC/DC, independent review and acceptance remain open. Earlier campaign
counts above describe their recorded revisions, not the current registry.


## Corrected response-body failure diagnostics

The [new paired cohort](doh-fin-comparison-d6285f09/README.md) fixes the missing
EDE finding recorded at `74dd6c9e`. At regression commit `4b6030c2`, explicit
and unpooled native FIN each failed the expected EDE 0/13 assertion. At
`d6285f09`, eight fresh Rust processes match the unchanged frozen originals:
72 replies, 48 POSTs, 12 FIN commands, 24 silent warm reads and **zero diagnostic
differences**. This is a compatibility correction, not a new deviation.

A typed HTTP body-read marker preserves the source error without exposing it
to the client. One resolver helper renders the original's EDE pair for explicit
and native paths, including native failure-cache hits. The vendored H2 body
variant preserves the existing close/retry classification and metric label.
The phase guard rejects unmarked errors, spoofed text and deadline failures.
All 27 FIN profiles retain their prior send/ownership rules; 75 DoH schedules
and 1,292 workspace tests pass, with zero failures and 16 ignores. Formatting,
locked offline Rust 1.99.1 builds and Clippy pass. These are new executions,
recorded in [qualification](doh-body-diagnostics-d6285f09.json).

The runtime change initially invalidated Q046. Two fresh resource captures now
match all 13 mapped fields and reject 43 controls; the old pair is archived.
Q033 revision 33 and Q046 revision 23 stay open. The measured explicit FIN
diagnostic omission is corrected, while original native/H1/reset/trust
counterparts, other boundaries, matched load, MC/DC, independent review and
slice acceptance remain open. The historical mismatch records above are
preserved at their original revisions.

The [body diagnostic decision sites](doh-body-diagnostics-decisions-d6285f09.json)
identify source guards for compiled-occurrence reconciliation. They carry zero
accepted pair credit; the release denominator and independent MC/DC review
remain open.


## Native default FIN counterpart at `ca372bd6`

The [native cohort](native-doh-fin-ca372bd6/README.md) adds four independently
frozen original default-forwarder runs and eight native Rust runs, across TLS
1.2 and 1.3. All 84 client replies, EDE 0/13 diagnostics, warm reads, expiry and
recovery match. The [explicit requalification](doh-fin-comparison-ca372bd6/README.md)
adds eight Rust processes against the unchanged four explicit originals.

The native unpooled path makes one extra replay and omits the non-default port
from HTTP authority. Both native Rust modes set DO where the original clears
it. These upstream differences remain open; see the [adjudication queue](COMPATIBILITY-ADJUDICATION.md#native-default-fin-findings-at-ca372bd6).
The earlier original-native FIN gaps above describe their historical scope;
conditional/named native routes, H1/reset/trust, other write/close boundaries,
matched load, MC/DC and independent review remain open. Q033 is revision 34.
