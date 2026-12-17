# Operational resilience checks

**Revision 0.10 · Q029–Q033** · The [Q031 transport review](../evidence/s03/EGRESS-PAIRED.md) covers the S03 scope. Keep the S05 resolver and S09 settings reruns separate.

The [S05 review](../evidence/s05/EXIT.md) records IPv4 and IPv6 source removal and recovery, encrypted connection reuse, rule precedence and original DoT and DoH comparisons. The [Q033 native rerun](../evidence/s06/EXIT.md#view-isolation-and-signed-forwarding) covers the S06 forwarding scope. Repeat Q031 through settings activation in S09.

[Slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) · [Behaviour questions](Technitium-Rust-Behaviour-Questions.tsv) · [Decision scope](Technitium-Rust-Decision-Scope.tsv) · [API matrix](Technitium-Rust-API-Contracts.tsv)

The operator needs to know which settings are active, which survive restart and what a client actually receives. Record all three independently. The linked pfSense and OPNsense guides suggest scenarios. Establish the compatibility baseline with the pinned Technitium server and library.

During Q030 promotion repeat the [catalogue ownership check](Technitium-Rust-Authority-Checks.md#q034-zone-publication) on the secondary. During Q031 and Q033 reruns, preserve the original source and peer observations. Run [independent DNSSEC diagnostics](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks) on clean instances so extra queries cannot warm the measured cache. In S14 pair Q029 rollback and Q030 checkpoint recovery with the [key restore checks](Technitium-Rust-Authority-Checks.md#q041-signing-key-recovery).

## Test environment and evidence

Use disposable instances on an isolated network with no public upstream, production cluster or LAN DHCP access. Run each variant twice from clean reference state and replay against Rust. For Q030 use a primary and secondary in each independent run. Use the same synthetic inputs and separate state directories. Apply the [verification protocol](Technitium-Rust-Architecture.md#6-behavioural-verification).

| Checkpoint | Evidence to keep |
|---|---|
| Before change | Case and variant IDs, build, topology, effective settings, persisted state digest, successful DNS and administration probes |
| During change | Request and result, intended fields, time-ordered worker events, externally observed listeners, DNS answers and peer calls |
| After completion | Actual endpoints and protocols, independent state read, saved fields and digest after pending writes, measured interruption and recovery time |
| After cold start | State loaded before automatic reconciliation, repeated client probes, then outcome after retry or rollback |

Use event barriers and a declared deadline. A missed interruption point, unavailable peer observer or pending save leaves the affected assertion unverified. Do not equate an HTTP response with completed activation. Compare logical fields across implementations and use byte digests to identify each implementation's own artefacts. Retain sanitised evidence only. Each **control** mutates a disposable result. Require rejection at the stated assertion.

## Q029 · Listener activation and rollback

**S09, repeat with the installed service in S14.** [OPNsense configuration history](https://docs.opnsense.org/manual/backups.html) distinguishes reverting settings from restarting services. Trace Technitium's [settings response](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceSettingsApi.cs#L1761-L1785), [deferred save](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L407-L416), [restart](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L1575-L1625), [recovery sequence](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L1654-L1711) and [startup](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L2962-L2970).

- `S09-REVERT-001`. Start with a working private management endpoint and a local DNS marker. Move the endpoint to a free port with POST `/api/settings/set`. Check the original and new endpoints, protocol, certificate identity where applicable, `/api/settings/get` and authoritative answers during the transition. Repeat after a cold start.
- `S09-REVERT-002`. Restore the initial state and occupy only the proposed port with a test fixture. Observe the actual fallback and saved addresses and ports. In a separate run make the previous endpoint unavailable during recovery too. Record any wider bind or change to HTTP-only mode. Repeat cold startup with the conflict present and after removing it. Verify the responding service's identity so the fixture cannot be mistaken for recovery.

**Rust design.** Keep the last working private binding and TLS policy. If neither endpoint can start safely, report the failure through local diagnostics. Do not silently widen access or downgrade transport. Review a difference from the reference through the [discrepancy procedure](Technitium-Rust-Architecture.md#resolving-a-discrepancy).

**Control.** Keep a successful API result and replace the observed private address with a wildcard. Fail the listener check.

## Q030 · Selective cluster replication

**S13, repeat recovery in S14.** Adapt [OPNsense's secondary recovery scenario](https://docs.opnsense.org/manual/hacarp.html). Technitium separates [node and shared fields](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L663-L715), [DNS configuration writes](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L606-L628) and [cluster checkpoint writes](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L272-L309). Follow the [restore and checkpoint order](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1713-L1755).

- `S13-SYNC-001`. Give the nodes distinct server names, listeners and IPv4/IPv6 source addresses. Change only the primary's [default record TTL](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceSettingsApi.cs#L558-L562) from 120 to 300 seconds. Verify the secondary's shared TTL, retained local values and actual peer-observed source addresses after sync and restart. Exercise an omitted-TTL write on a writable test zone, using controlled promotion if needed. Observe zone transfer separately from settings replication.
- `S13-SYNC-002`. Interrupt the copy before restore. In a separate run stop the secondary after `dns.config` is replaced but before `cluster.config` is replaced. Record [reported sync time](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceClusterApi.cs#L139-L145), both saved states and served records. Hold automatic contact with the primary through the initial restart read. Resume normal sync, then retry and check convergence without duplicate effects. Exercise [forced resync](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1629-L1638) only from a separate snapshot because it resets the checkpoint.

**Control.** Substitute the primary's listener on the secondary while keeping the TTL and sync time correct. Fail the node-specific comparison.

## Q031 · Outbound source selection

**S03 transport gate, S05 resolver and S09 settings reruns.** [pfSense distinguishes listening and outgoing interfaces](https://docs.netgate.com/pfsense/en/latest/services/dns/resolver-config.html). Compare the [source settings](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceSettingsApi.cs#L552-L556), [UDP pool changes](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs#L443-L530) and [TCP connection reuse](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/TcpClientConnection.cs#L136-L185).

- `S03-EGRESS-001`. Hold the inbound listener and peer fixed. Give the node two usable addresses A and B on a non-loopback test network. With no proxy, switch the selected source from A to B. Send unique uncached questions over UDP and a persistent TCP connection, then open a fresh connection. Repeat separately for IPv4 and IPv6 with the family enabled. Check the peer's observed source address, connection identity and time of change. Repeat with an encrypted transport and record whether a connection was reused.
- `S03-EGRESS-002`. Remove the preferred address, try a new connection, restore the address and retry. Compare with an explicitly unset preference. Record failure, fallback or recovery, including source and listener after restart. In S09 drive the change through `dnsServerIPv4SourceAddresses` and `dnsServerIPv6SourceAddresses` and compare read-back with actual traffic.

**Control.** Preserve the configured value B but change the source on the fresh connection in a copied trace. Require a mismatch against the reviewed observation.

## Q032 · DHCP reservations and DNS ownership

**S11.** Use [pfSense's distinction between reservation and first use](https://docs.netgate.com/pfsense/en/latest/services/dhcp/kea-settings.html). Trace [reservation changes](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/Scope.cs#L1478-L1499), [release and expiry](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/Scope.cs#L1365-L1419), [named reservation handling](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/DhcpServer.cs#L752-L789) and [dynamic overwrite checks](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/DhcpServer.cs#L860-L891).

- `S11-RESERVATION-001`. Enable DNS updates on an isolated IPv4 scope. Add a named reservation before the first request. Check the reservation, active lease, authoritative A and PTR records independently before use, after restart, on acquisition and renewal, and after release. Repeat with expiry instead of release. Finally remove the reservation explicitly and restart. Compare with a dynamic lease for a different client.
- `S11-RESERVATION-002`. Seed a static A record with a different address and a matching PTR. Request the same name dynamically with `DnsOverwriteForDynamicLease` off and on from separate snapshots. Inspect both reverse owners, the forward record, TTL and lease after assignment, release and restart. Include DNS updates disabled as a control variant. Record which records predated the lease.

**Control.** Retain correct forward data while changing one reverse owner in the captured result. Fail the PTR comparison.

## Q033 · Forwarding precedence and validation

**S04 policy preparation, S05 resolver gate, S06 authority rerun.** Use [OPNsense forwarding and TLS scenarios](https://docs.opnsense.org/manual/unbound.html). Check Technitium's [domain matching](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L481-L518), [rule selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L413-L438), [native authority dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3921-L3974), [forwarder validation](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5722-L5748) and [extended errors](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3885-L3900).

- `S05-FORWARD-001`. Configure separate Advanced Forwarding entries for `*`, `*.lab.example.com` and `x.lab.example.com`. Use different peers returning identical data. Query the apex, the exact name and a sibling. Reverse declaration order, then vary the client group. Record the matched rule, route, actual peer and cache view on cold and warm runs. In S06 overlay a native forwarder zone and a complete local answer in separate variants. Check local and remote calls independently.
- `S05-FORWARD-002`. Use one peer per route. Hold the route fixed while changing DNS over TLS to DNS over HTTPS. Separately vary forwarder validation with global DNSSEC enabled. Serve controlled valid and invalid signed data with a test trust anchor. Compare the actual transport, peer, validation result, response code, AD flag, EDE with and without EDNS, and warm cache behaviour. Record any fallback. A successful TLS connection alone says nothing about DNSSEC validation.
- For the UDP-to-TCP variant of `S05-FORWARD-002`, make the UDP peer set TC and answer the same question fully over TCP. Compare the client answer, peer identity, question and ID, ECS echo, cache admission and a warm read. Reject a mismatched or still-truncated TCP response and bound the whole attempt by the original caller deadline.

**Control.** Swap the observed peers while keeping both answers identical. Fail route attribution. For Q031 and Q033 require a successful control lookup at each intended peer before interpreting silence. Use the [isolated DNS fixtures](Technitium-Rust-DNS-Checks.md#how-to-run-the-cases).
