# Upstream connection lifecycle controls

`S03-POOL-LIFECYCLE-001` has candidate implementations for explicit DoT, DoH
and DoQ forwarders and opt-in native DoT/DoH routes. Functional verification
and independent qualification are distinct; S03 acceptance remains open.

## Explicit forwarding configuration

Add `connectionPool` to a TLS, HTTPS or QUIC named forwarder in `--forwarding-config`:

```json
{
  "name": "private-peer",
  "forwarderProtocol": "tls",
  "forwarderAddresses": ["tls://dns.lab.example.com:8853 (192.0.2.53:8853)"],
  "dnssecValidation": false,
  "connectionPool": {
    "maxConnections": 4,
    "maxIdle": 2,
    "idleTimeoutMs": 5000,
    "maxAgeMs": 60000
  }
}
```

The enclosing forwarding file still supplies network/group rules. DoH uses the
same object on an HTTPS forwarder. DoH retention remains opt-in through
`--forwarder-doh-reuse`; connection capacity also applies when retention is off
and when the peer negotiates HTTP/1.1. DoT retains complete correlated streams
by default. `maxIdle: 0` disables idle retention.

| Setting | Default | Accepted values and meaning |
| --- | --- | --- |
| `maxConnections` | 64 | 1–256 connection seats for the canonical protocol/socket endpoint, shared across views, TLS names, source preferences and trust sets. Seats include connection setup, cached connections and HTTP driver teardown. A seat can be reserved while waiting for aggregate capacity. |
| `maxIdle` | min(16, `maxConnections`) | 0–64 and no larger than `maxConnections`. Multiple complete connections in the same private view may be retained. |
| `idleTimeoutMs` | 10000 | 1–86400000 ms after a completed lease is returned. Idle expiry runs without another query. |
| `maxAgeMs` | 60000 | 1–86400000 ms from the connection attempt. Expiry prevents further reuse; an admitted exchange may finish. Activity does not extend maximum age. |

The shared explicit encrypted-forwarder budget has 256 connection seats. Each
protocol's idle cache retains at most 16 connections by default, increasing up
to 64 when an explicitly larger idle limit is used. Upstream registration is
bounded at 256 entries; unused entries can be reclaimed. Existing resolver work,
queue and waiter limits continue to apply independently.

Nested unknown fields, invalid values and duplicate aliases are rejected.
Snake-case aliases are accepted. Conflicting settings for endpoint aliases,
including IPv4-mapped aliases, fail before daemon readiness. Configuration is
immutable within a published forwarder; a new configuration needs a new owner.

The imported `connectionPool` extension rejects UDP and TCP
forwarders. Native `--resolver-config` supports the opt-in form described below.
General legacy outer-field handling is unchanged.

## Ownership and isolation

The [validated settings](../../crates/tdns-config/src/connection_pool.rs) are
shared with the transport implementation. [Capacity ownership](../../crates/tdns-transport/src/connection_pool.rs)
is separate from [idle reuse](../../crates/tdns-transport/src/connection_pool/exclusive.rs).
Connections can be reused only for an equal private scope, source snapshot,
peer, TLS name, trust digest and, for DoH, URI. Capacity is shared by aliases of
the same protocol/socket endpoint. An idle connection in another view is retired
when its capacity is needed; its connection is never borrowed by that view.

Failed or cancelled setup returns reserved seats. HTTP/2 and HTTP/1.1 socket
drivers retain ownership until their futures are destroyed, including an abort
before the first poll. Idle reapers hold weak pool references and wake at the
next applicable deadline. Expiry, capacity pressure and pool destruction close
idle resources. A connection-acquisition deadline increments the existing
`upstream_timeout` transport event.

The pool may replace a closed idle connection before a query starts. It does
not replay a failed exchange. DoH returns a connection only after its caller
accepts the complete correlated response. Source preflight and certificate
checks remain required on their existing paths.

## DoQ lifecycle extension

[DoQ pooling](../../crates/tdns-transport/src/doq_client/pool.rs) now uses the
same validated policy and shared aggregate capacity. `--forwarder-doq-reuse`
remains opt-in; its disabled path also reserves connection capacity. An enabled
pool multiplexes simultaneous streams within one complete private key. Idle
expiry starts after the last active exchange ends. An idle limit of zero
prevents idle retention without serializing concurrent admitted streams.

A maximum-age boundary prevents new reuse but preserves admitted sibling
exchanges. Retirement releases the cache handle; the last exchange releases the
session. The endpoint then closes, and its capacity stays reserved until Quinn's
`Endpoint::wait_idle()` completes its draining period. A connection close reason
alone does not return the reservation. Failed and cancelled handshakes use the
same cleanup path. Cleanup uses the endpoint's saved runtime handle so dropping
a pool outside the runtime does not call `tokio::spawn` without a runtime.

The DoQ registry holds at most 256 keys. Its idle retention defaults to 16 and
can increase to 64 under configured per-upstream limits. Reapers observe expiry,
last-lease release and shared capacity pressure. They retain weak pool handles.
A retired idle session already draining satisfies capacity pressure before
another usable idle session is closed. Separate promoted-owner accounting avoids
mistaking a semaphore seat assigned to a waking waiter for another occupied
connection. The returned seat remains unavailable until draining finishes.

The controlled peer refuses excess connections. Daemon cases now exercise DoQ
view rotation at a one-slot upstream with retention enabled and disabled, zero
idle retention, idle expiry and maximum age. Direct socket cases check per-peer
idle limits, warm reuse, shared pressure across two pool owners and mapped IPv4
aliases. The multiplexed case holds two streams beyond maximum age, times out
a second view without sending its question, cancels one stream, completes the
sibling, reconnects before sending the next question, and checks that draining
retains capacity after a close reason is available. Internal tests bound pending
keys and check identity partitioning, cancellation cleanup and seat handoff.

A new socket regression initially observed an additional usable idle session
being closed while an old session was draining. Promoted-owner and draining
accounting corrected that behavior. The test requires the two most recently used
private sessions to remain open; replacing the evicted view must create exactly
one new connection. Raw failing and corrected logs stay under `.reference`.

DoQ-inclusive verification used Rust 1.99.1, the committed lockfile and offline
dependencies with the same no-debug/no-incremental build settings below:

- Workspace: 1,021 passed, zero failed, 16 ignored across 89 targets.
- Eight real socket pool cases and all 34 transport unit cases passed.
- All three daemon cases passed in default and DNSCrypt-enabled builds; their
  schedules contain 42 prescribed replies, fifteen successful daemons and four
  rejected DoT/DoQ alias configurations with calibrated positive controls.
- Workspace build, strict all-target/all-feature Clippy, formatting and API-plan
  consistency passed. External API-source comparisons were not run.

These runs do not refresh the source-pinned S05 integrated evidence or structural
coverage. Per-upstream idle limits apply within each protocol cache owner;
connection seats span all owners sharing the budget. The opt-in native implementation shares these cache owners across routes and
keeps each provider identity distinct.

## Native route configuration

Add `connection_pool` (alias `connectionPool`) to a TLS or HTTPS target in
`--resolver-config`, including default, conditional and named targets:

```json
{
  "mode": "tls",
  "address": "192.0.2.53:8853",
  "tls_name": "dns.lab.example.com",
  "validate": false,
  "connection_pool": {
    "maxConnections": 4,
    "maxIdle": 2,
    "idleTimeoutMs": 5000,
    "maxAgeMs": 60000
  }
}
```

An empty object enables the shared settings defaults. Omitting the field retains
the established Hickory multiplexed path. Enabled routes use exclusive DoT and
HTTP/2 leases and the existing one-shot HTTP/1.1 fallback. A burst can therefore
use more connections than the default native multiplexed path, within configured
limits. Compare the intended workload before selecting this opt-in behavior;
no native performance advantage is claimed.

All enabled routes in one setup share a 256-seat budget and the protocol idle
caches. These limits apply to the configured lifecycle pools. Default Hickory
connections remain outside this budget. Per-endpoint policy registration rejects
conflicting settings, including a mixture of enabled and default native aliases
or mapped IPv4 aliases, before readiness. Plain transports reject the new field.
The existing setup limit of 64 routes also bounds policy registration.

[Native ownership](../../crates/tdns-resolver/src/backend/encrypted.rs) is shared
across views, CD/validation variants and ECS routes. Each immutable provider
receives a distinct TLS configuration identity, preserving those private reuse
boundaries. Eviction from an ECS client registry does not make an old session
interchangeable with a new provider. Idle retention and capacity remain bounded.
TLS configuration wrapping preserves platform certificate verification, protocol
versions and key-exchange policy; it sets SNI/ALPN and disables early data. The
opaque configuration identity is process-local, not a persistent CA digest.

Explicit native source binding includes loopback peers. The original legacy
forwarder loopback exception stays scoped to that path. The source assertion in
the native TLS policy suite reproduced and detected the initial adapter mismatch;
it passes with the corrected route-specific source policy. Both configured and
default schedules check default, conditional and named routes, capped ECS,
required-hybrid enforcement, classical/TLS 1.2 controls, wrong names, untrusted
certificates, warm cache behavior and absence of plain fallback.

`S03-POOL-LIFECYCLE-002` ages native opt-in DoH record TTLs using HTTP `Age`,
including saturating subtraction. The shared DoH parser validates the header;
correlation still checks response ID, opcode and questions. Candidate unit
regressions cover aging and rejected correlation. Six fresh daemon/socket
cases additionally check HTTP/2 and HTTP/1.1 at prescribed ages 0, 10 and 60
seconds against an A-record TTL of 30: observed TTLs are 30, 20 and 0. Each
case requires one upstream query and checks complete DNS data and connection
closure. A matched original HTTP-Age capture remains an explicit evidence gap. Native
HTTP/1.1 fallback also has candidate socket tests and a pending original
comparison. These extensions receive no independent acceptance credit.

Native implementation commit: `fceaca8f`.

Native-inclusive validation on Rust 1.99.1 passed with locked offline
dependencies and the same no-debug/no-incremental settings:

- Workspace: 1,025 passed, zero failed, 16 ignored across 89 targets.
- The five pool daemon tests and native TLS policy tests passed again with the
  DNSCrypt feature enabled. The pool schedule checks 66 prescribed replies from
  24 successful daemons, plus six rejected alias configurations and their
  calibrated positive socket controls.
- Build, strict all-target/all-feature Clippy, formatting and API-plan
  consistency passed. External API-source comparisons were not run.

The initial loopback-source mismatch was detected before publication. Local
before/after logs are `.reference/native-pool-existing-tls.log` and
`.reference/native-pool-existing-tls-corrected.log`; the final default/opt-in
schedules are in `.reference/native-pool-targeted-final.log`. The transient
failing adapter tree was uncommitted, so an independently frozen failing-source
reproduction remains a gap. These candidate results do not grant MC/DC or
independent approval, and do not refresh the earlier source-pinned S05 captures.

The HTTP-Age socket follow-up passed all six pool daemon tests with default
and DNSCrypt-enabled builds, all eight shared transport pool socket cases,
formatting and strict all-target/all-feature Clippy. Production runtime inputs
remain those of `fceaca8f`; this follow-up changes the synthetic peer and daemon
tests only. The earlier complete workspace result remains 1,025 tests; it does
not include the added HTTP-Age daemon test. The age follow-up's six daemon probes
are separate from the 66-reply lifecycle schedule above. Logs remain local in
`.reference/native-pool-http-age.log` and `.reference/native-http-age-*.log`.

## Verification and remaining proof

The [transport socket cases](../../crates/tdns-transport/tests/pool_lifecycle.rs)
use real authenticated peers with one or two admission slots. They check private
view rotation at a one-slot upstream, cancellation/deadline recovery, idle and age
retirement, per-upstream idle counts, HTTP/1.1 fallback, and two concurrent waves
in one view. The wave cases require only two accepted connections across both
waves. [Shared-core tests](../../crates/tdns-transport/src/connection_pool/tests.rs)
check independent clocks, cross-pool pressure, bounded registries, aggregate idle
retention, partial reservation cancellation and socket-driver destruction order.

The [daemon cases](../../crates/tdnsd/tests/connection_pool.rs) check 42 prescribed
DNS replies from fifteen successful child daemons across DoT, HTTP/2, HTTP/1.1 and DoQ. They exercise
both private views, retention enabled and disabled, zero idle capacity and both
expiry settings. Four invalid DoT/DoQ alias configurations must terminate before readiness.
A calibrated successful transport connection after each rejection proves that the
socket observer can see any earlier connection.

Initial explicit DoT/DoH validation at `d66c0185` on Rust 1.99.1 with the committed lockfile and offline dependencies:

- Workspace tests: 1,019 passed, zero failed, 16 ignored across 89 targets.
- Workspace build and strict all-target/all-feature Clippy passed.
- The three daemon pool tests also passed with the `dnscrypt` feature enabled.

Builds used `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0` and
`CARGO_PROFILE_TEST_DEBUG=0`. Raw logs remain outside Git under `.reference`.

These are functional tests. Independent pinned-original comparison, configuration
review, current release mapping and measured condition pairs remain open. The
new settings validation, native policy selection, opaque TLS identities, source
binding, connection budgets, cancellation, pressure, expiry, HTTP aging and driver
ownership decisions belong to critical S03 egress coverage. Historical
`b83dc4c1` pair counts do not cover the new implementations or generic copies.
The compatibility register retains the new extension as pending review.

Explicit DoT/DoH implementation commit: `d66c0185`. DoQ and promoted-owner/
draining accounting implementation commit: `0929a981`. Reconciliation with remote `dev` at
`7f9d550e` changed evidence and checkers, with no additional runtime changes.
Formatting and the API-plan consistency check passed after reconciliation.
The imported waiter evidence tests reject their earlier runtime snapshot: 36
tests ran with three failed mutation assertions and two source-freshness errors.
The assertions encounter the freshness guard before the mutated field. This
requires source-pinned replay after the transport implementation stabilizes;
it does not justify replacing report hashes or bypassing the guard. The main
evidence verifier now stops first at the imported waiter-retry runtime snapshot;
the older integrated-forwarder snapshot also remains stale.

Complete the original comparisons and independent review. Repeat the one-slot, trust/source rotation,
concurrent, idle/age and cancellation schedules through each adapter. Requalify
source-bound evidence after the final runtime change. Q045, independent source
and mapping dispositions and the complete critical denominator remain open.

## Native DoH resumption after an incomplete HTTP response

The [MI-003 TLS 1.3 schedules](../s05/DOH-CONNECTION-PROFILE.md#tls-13-resumption-and-native-pooled-route-recovery)
exercise opt-in native default, conditional and named HTTPS targets through
real loopback peers. They observe full-to-resumed handshake transitions,
retirement after valid DNS DATA without HTTP END_STREAM, declared one-second
failure suppression, unrelated-key recovery and post-expiry cache publication.
A ticket-disabled default-route control requires full-to-full authentication.
All routes enforce one endpoint connection seat, retain warm-cache silence
and drain at shutdown. Positive-controlled UDP guards at the HTTPS peer port
and unused route detect fallback. These are native
candidate regressions, with Linux platform trust enabled. Unpooled native
paths, TLS 1.2, ECS/cross-view variants, native trust lifecycle, original
counterparts and independent qualification retain their separate gaps.

## Native DoH without a managed pool

The [unpooled native schedules](../s05/DOH-CONNECTION-PROFILE.md#unpooled-native-reset-and-idle-close)
exercise default, conditional and named HTTPS routes with `connection_pool`
omitted. They distinguish retained native TCP owners from managed reservations,
which remain zero. A reset does not admit the incomplete DNS response; the next
cold lookup replaces the failed session. A later idle peer close releases the
native owner and the next caller reauthenticates. TLS 1.3 handshake kinds and a
ticket-disabled control distinguish resumed authentication from full handshakes.
Both native socket and managed resource reports must be quiescent after the
shutdown phase, alongside independent peer ownership. Active-request close and
other transport-boundary permutations remain open.

The [interrupted UDP observer correction](../s05/DOH-CONNECTION-PROFILE.md#interrupted-udp-observations)
adds real-signal controls for the shared development fixture. EINTR retries use
the remaining observation budget; an expired budget still checks queued data.
The native and managed DoH schedules are included in its 580 passing test
executions. This changes neither production pool ownership nor acceptance.

## Native DoH TLS 1.2 mechanisms

The [TLS 1.2 qualification](../s05/DOH-CONNECTION-PROFILE.md#tls-12-stateful-and-stateless-resumption)
extends the same native managed/unpooled default, conditional and named route
drivers to stateful session IDs and stateless tickets independently. Default
controls disable both mechanisms and require full authentication. Incomplete
HTTP bodies remain unpublished, failure suppression and cache recovery persist,
and both socket accounting domains quiesce at shutdown. The separate CA-reload
schedules cover explicit forwarding only. At `dd714f96`, all 960 DoH executions
and 1,263 workspace tests pass. Original lifecycle counterparts, native trust
reload, broader variants, load, MC/DC and independent review remain open; this
adds no S03 acceptance or campaign-baseline credit.

## Active upstream FIN and bounded native replay

The [active TCP FIN schedules](../s05/DOH-CONNECTION-PROFILE.md#active-tcp-fin-during-an-incomplete-response)
witness valid DNS DATA without HTTP END_STREAM before a kernel TCP write-half
shutdown. Managed routes fail without replay. Unpooled native routes preserve
one automatic replay when a reused connection closes; a second FIN on the fresh
connection must fail before the caller/worker deadlines without another replay.
Both failed native TCP owners retire, unlike the application-reset schedule's
lazy retained owner. Recovery, silent warm reads, UDP guards and labelled
shutdown quiescence remain checked. TLS 1.3 and both TLS 1.2 mechanisms have
independent handshake witnesses and disabled controls. At `89252587`, all
1,500 DoH executions and 1,290 workspace tests pass. This adds candidate
coverage for S03/S05; original comparisons, other boundaries, independent review,
MC/DC and acceptance remain open. Client TCP FIN in MI-009 is a separate case.

The subsequent [paired explicit-route original FIN cohort](../s05/doh-fin-comparison-74dd6c9e/README.md)
verifies answer/work/ownership behavior across TLS 1.2/1.3, with measured zero
peer owners after exit. All eight Rust FIN failures omit the original EDE 0/13,
which remains an open compatibility finding. This does not supply original
native-route counterparts or change the native unpooled retry policy.

The [body-read diagnostic correction at `d6285f09`](../s05/doh-fin-comparison-d6285f09/README.md)
retains EDE 0/13 through managed and unpooled native failures and native failure
cache hits. The unpooled H2 error variant retains its old connection-close
predicate, transport classification and metric label. All 27 FIN profiles,
75 DoH schedules and the full 1,292-test workspace pass. The explicit paired
cohort has zero diagnostic differences; original native-route diagnostic
counterparts and independent review remain open.
