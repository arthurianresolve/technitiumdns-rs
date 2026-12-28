# Q048 pinned-original destination-view source gap

## Case and decision

This source check supports `Q048`, `S06-LOCAL-001/002` and the pending
`S06-AUTHORITY-VIEWS` compatibility record. It records a narrow feature gap in
the pinned Technitium 15.6.2 core authority path. It does not claim that
Technitium applications cannot implement other client-dependent behavior, and
it does not establish wire-level parity or general superiority.

The intended Rust extension selects an immutable authoritative namespace by
destination prefix first and client prefix second. A view without destination
selectors can still serve all local destinations. A matched view remains
isolated from the default namespace, and publication changes all views as one
generation. The extension gives operators destination-scoped local authority
alongside client-scoped views without changing DNS wire semantics.

## Pinned original source observation

The source is the accepted S00 `DnsServer` snapshot at
[`9c16176002f17d88a255180d2668169411dc39e7`](https://github.com/TechnitiumSoftware/DnsServer/tree/9c16176002f17d88a255180d2668169411dc39e7).
The captured files in the local reference checkout match these Git blobs:

| Source | Pinned blob | Relevant path |
| --- | --- | --- |
| `DnsServer.cs` | `315c9da00051e43b7412759d1e694423b971dc9e` | [`ProcessQueryAsync`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2933-L2950) and [`AuthoritativeQueryAsync`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3921-L3929) |
| `AuthZoneManager.cs` | `290f0d69d3857ceab49a928f5aa2a15fb0a03c23` | [`QueryAsync`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L3280-L3290) and [`Query`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L3293-L3300) |

`ProcessQueryAsync` passes the request and remote endpoint into
`ProcessAuthoritativeQueryAsync`. `AuthoritativeQueryAsync` selects one of
two `AuthZoneManager` methods: the normal DNS path calls `QueryAsync` with
`remoteEP.Address`; its no-remote-endpoint path calls `Query`. `QueryAsync`
resolves the question against the manager's single zone tree, applies the
zone's query-access check to that remote client IP, then produces the answer
from that same authority tree. Neither method accepts the packet's local
destination address or a destination-selected namespace. `DnsServer` stores
configured listener endpoints, but that listener configuration is not passed
to the core authority query.

Therefore this pinned core source cannot express two local authoritative
namespaces selected by the destination IP on the same query path. Its
per-zone client access check can permit or refuse a client; it is not evidence
of a separately selected client view. The original source has no comparable
destination-prefix result to replay. This is the explicit evidence gap for
the additive destination-view behavior.

## Rust implementation and regression evidence

Rust selects through [`Snapshot::for_ingress`](../../crates/tdns-authority/src/zone.rs)
and supplies both client and local destination from the daemon's typed
[`Ingress`](../../crates/tdnsd/src/authority.rs). Library regressions cover
IPv4/IPv6 selectors, mapped identities, precedence, reversed declaration
order, equal-selector rejection, unknown destinations, and view publication.
The Linux daemon regression
[`s06_local_001_destination_precedence_then_client_prefix_is_applied_by_daemon`](../../crates/tdnsd/tests/authority.rs)
now checks both declaration orders against a real wildcard UDP listener,
including destination-first precedence, client-prefix tie breaking, an empty
matched view, no-match default selection, a recursive miss against a controlled
peer, its warm reuse, and a wildcard TCP listener. Separate IPv6 wildcard UDP
checks cover actual destination selection and reply source. The existing QUIC
ingress test checks per-connection destination preservation.

The tests prove candidate behavior only. They do not close Q048's remaining
publication, recursive peer-work, permission, integrated-candidate or
independent-review checks. Keep `S06-AUTHORITY-VIEWS` pending until those
decisions and the broader S06 gate are reviewed.

Focused candidate checks:

```sh
cargo +1.99.1 test --locked -p tdns-authority --test views
cargo +1.99.1 test --locked -p tdnsd --test authority s06_local_001_destination_precedence_then_client_prefix_is_applied_by_daemon -- --exact
cargo +1.99.1 test --locked -p tdnsd --test authority s06_local_001_authority_views_select_by_ipv6_wildcard_destination -- --exact
cargo +1.99.1 test --locked -p tdns-transport --test encrypted doq_wildcard_listener_reports_each_connection_destination -- --exact
```
