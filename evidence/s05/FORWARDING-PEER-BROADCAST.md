# IPv4 limited-broadcast forwarding peer

17 December 2026. `S05-PEER-BROADCAST` is a deliberate safety difference in
`S05-FORWARD-002`. The pinned Advanced Forwarding app accepts
`255.255.255.255:53` in a UDP forwarder definition and selects it for a
matching question. The Rust daemon rejects the same address during
configuration, before it publishes readiness. No reference packet was sent
to the broadcast address; the measured original behavior covers
configuration and route selection only.

[Exact inputs](forwarding-peer-broadcast-inputs.json) ·
[normalized paired reference](forwarding-peer-broadcast-reference.json) ·
[deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)

The original path is
`Apps/AdvancedForwardingApp/App.cs:875-891` through
`TechnitiumLibrary.Net/Dns/ResourceRecords/DnsForwarderRecordData.cs:69-100`
and `TechnitiumLibrary.Net/Dns/NameServerAddress.cs:477-484`.
The source revisions are TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db` and DnsServer
`9c16176002f17d88a255180d2668169411dc39e7`.
The runner checked the S00 build manifest and the SHA-256 digests of all
four loaded assemblies. It used isolated network namespaces, .NET
10.0.405, runtime 10.0.16 and `en-US` culture.

Two independent invocations of
`bash tools/reference/capture_forwarding.sh --peer-broadcast` each spawned
two fresh .NET processes. The first pair was 2826650 and 2826663; the second
was 2827292 and 2827305. All four emitted a selected UDP route with
`forwarder=255.255.255.255:53`, `validation=false`, zero local-zone probes
and no public ECS option. The unicast control selected
`127.0.0.1:55301`. The two normalized comparison files matched byte for
byte. Each run rejected a substituted unicast route and duplicated process
provenance. Raw JSONL captures and build logs stay under ignored
`.reference/forwarding-runs/`.

The Rust regression
`forwarding_config_rejects_unavailable_route_capabilities_before_readiness`
uses the same broadcast endpoint and checks nonzero exit, no readiness line
and the concrete-unicast error. `tdnsd::forwarding::parse_peer` and direct
UDP peer construction also reject it. This prevents a misconfigured
forwarder from generating broadcast DNS traffic. It is not a DNSCrypt or
DNSSEC algorithm decision.

Reproduce the reference with the capture command above, then run
`python3 -B tools/reference/verify_evidence.py` for the committed normalized
record and `cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config forwarding_config_rejects_unavailable_route_capabilities_before_readiness`
for the daemon. The reference capture does not establish how the original
server behaves after it attempts an outbound broadcast. Independent
adjudication and integrated S05/S06 acceptance remain open.
