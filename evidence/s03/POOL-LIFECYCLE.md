# Upstream connection lifecycle controls

`S03-POOL-LIFECYCLE-001` is **partially implemented**. Explicit DoT, DoH and DoQ
forwarders now accept per-upstream settings. Native resolver-route integration
remains open; the full P1 recommendation is not closed.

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
forwarders. Native `--resolver-config` does not yet accept lifecycle settings.
These are explicit remaining implementation obligations, rather than accepted
settings with no runtime effect. General legacy outer-field handling is unchanged.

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
connection seats span all owners sharing the budget. Native integration must
keep shared idle retention and private route identities explicit.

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
new settings validation, connection budgets, cancellation, pressure, expiry and
driver ownership decisions belong to critical S03 egress coverage. Historical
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

Apply the same policy to native encrypted routes. Repeat the one-slot, trust/source rotation,
concurrent, idle/age and cancellation schedules through each adapter. Requalify
source-bound evidence after the final runtime change. Q045, independent source
and mapping dispositions and the complete critical denominator remain open.
