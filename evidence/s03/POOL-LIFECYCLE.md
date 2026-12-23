# Upstream connection lifecycle controls

`S03-POOL-LIFECYCLE-001` is **partially implemented**. Explicit DoT and DoH
forwarders now accept per-upstream settings. DoQ lifecycle controls and native
resolver-route integration remain open; the full P1 recommendation is not closed.

## Explicit forwarding configuration

Add `connectionPool` to a TLS or HTTPS named forwarder in `--forwarding-config`:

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

The shared explicit stream-forwarder budget has 256 connection seats. Each
protocol's idle cache retains at most 16 connections by default, increasing up
to 64 when an explicitly larger idle limit is used. Upstream registration is
bounded at 256 entries; unused entries can be reclaimed. Existing resolver work,
queue and waiter limits continue to apply independently.

Nested unknown fields, invalid values and duplicate aliases are rejected.
Snake-case aliases are accepted. Conflicting settings for endpoint aliases,
including IPv4-mapped aliases, fail before daemon readiness. Configuration is
immutable within a published forwarder; a new configuration needs a new owner.

The imported `connectionPool` extension currently rejects UDP, TCP and DoQ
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

## Verification and remaining proof

The [transport socket cases](../../crates/tdns-transport/tests/pool_lifecycle.rs)
use real authenticated peers with one or two admission slots. They check private
view rotation at a one-slot upstream, cancellation/deadline recovery, idle and age
retirement, per-upstream idle counts, HTTP/1.1 fallback, and two concurrent waves
in one view. The wave cases require only two accepted connections across both
waves. [Shared-core tests](../../crates/tdns-transport/src/connection_pool/tests.rs)
check independent clocks, cross-pool pressure, bounded registries, aggregate idle
retention, partial reservation cancellation and socket-driver destruction order.

The [daemon cases](../../crates/tdnsd/tests/connection_pool.rs) check 28 prescribed
DNS replies from ten child daemons across DoT, HTTP/2 and HTTP/1.1. They exercise
both private views, retention enabled and disabled, zero idle capacity and both
expiry settings. Two invalid alias configurations must terminate before readiness.
A calibrated successful TLS connection after each rejection proves that the
socket observer can see any earlier connection.

Validation on Rust 1.99.1 with the committed lockfile and offline dependencies:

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

Implementation commit: `d66c0185`. Reconciliation with remote `dev` at
`7f9d550e` changed evidence and checkers, with no additional runtime changes.
Formatting and the API-plan consistency check passed after reconciliation.
The imported waiter evidence tests reject their earlier runtime snapshot: 36
tests ran with three failed mutation assertions and two source-freshness errors.
The assertions encounter the freshness guard before the mutated field. This
requires source-pinned replay after the transport implementation stabilizes;
it does not justify replacing report hashes or bypassing the guard. The main
evidence verifier also continues to reject its old integrated-forwarder snapshot.

Complete DoQ's multiplexed and closing-session ownership, then apply the same
policy to native encrypted routes. Repeat the one-slot, trust/source rotation,
concurrent, idle/age and cancellation schedules through each adapter. Requalify
source-bound evidence after the final runtime change. Q045, independent source
and mapping dispositions and the complete critical denominator remain open.
