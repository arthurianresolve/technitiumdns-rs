# S07-XFR-001: original AXFR, IXFR and TSIG policy observations

This is preparatory original-server evidence for Q038. It does not accept S07
or authorise the Rust transfer implementation while S05/S06 integrated review
remains open. The [synthetic inputs](zone-transfer-inputs.json) and
[normalized paired reference](zone-transfer-reference.json) are separate from
the existing [UPDATE capture](UPDATE-PERMISSION.md). The raw JSONL, build logs,
zone state and failure-control output remain under ignored
`.reference/zone-transfer-runs/`.

The runner checked the S00 source manifest and clean pinned checkouts before
building against .NET 10.0.405. The source revisions are DnsServer
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`. It checked the actual
loaded assemblies: DnsServerCore 15.6.2.0 SHA-256
`7ad006125926ecd437bc4c6ba7ba1be5b9a293b22c0d75553c8c198198d31178`,
TechnitiumLibrary.Net 15.2.1.0 SHA-256
`222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f`,
and DnsServerCore.ApplicationCommon 10.2.0.0 SHA-256
`414ec1cae26154f247bed39a20f11eb3f492a67f0f7573de0687994ee87b45bc`.
The two `en-US` reference processes, 2269415 and 2269543, ran in distinct
fresh loopback-only network namespaces (`net:[4026532642]` and
`net:[4026532697]`). The first namespace remained live while the second
process captured its replies, so the recorded identities cannot reflect
sequential inode reuse. The build had zero warnings and errors,
and both normal stderr files were empty. A separate disposable process rejected
an intentionally false expected DnsServerCore digest before capture.

| TCP request | Original reply | Observed state |
| --- | --- | --- |
| AXFR with zone transfer denied | REFUSED, zero answer records | Serial 100, no added A |
| AXFR after allowing transfer | NOERROR, SOA/NS/A/SOA | Serial 100 |
| IXFR at current serial 100 | NOERROR, one current SOA | Serial 100 |
| IXFR at absent serial 99 | NOERROR, full AXFR record sequence | Serial 100 |
| IXFR without authority SOA | FORMERR, zero answer records | Serial 100 |
| IXFR at serial 100 after adding A | NOERROR, current SOA, old SOA, new SOA, A, current SOA | Serial 101, eight journal records |
| Same IXFR after restart | Exact same reply and records | Serial 101, same eight journal records |
| Unsigned AXFR with a required transfer key | REFUSED, zero answer records | Serial 101 |
| AXFR signed by an authenticated but unlisted key | Signed REFUSED, zero answer records | Serial 101 |
| AXFR signed by the listed key | Signed NOERROR, SOA/NS/A/A/SOA | Serial 101 |
| Unsigned AXFR with zone Deny and required TSIG, before global allow-list | REFUSED, zero answer records | Serial 101 |
| Unsigned AXFR with zone Deny and required TSIG, but a global allowed network | NOERROR, same five records as signed AXFR | Serial 101 |

The comparator independently checks query IDs, question types and classes,
framing, reply flags, RCODE and count consistency, and each IXFR request's
authority SOA fields. It compares all exact synthetic query and reply bytes,
typed records and durable state across the two processes. The two signed
requests use distinct timestamps and MACs. The comparator independently
reconstructs the unsigned DNS messages and verifies both HMAC-SHA256 request
and response MACs with public synthetic keys; the original .NET client also
verified both responses in each capture. Twelve disposable mutations change
reply status, serial, case count, query and reply bytes, policy bindings,
assembly identity and individual request and response MAC bits; all are
rejected. The original seven-case observation remained byte-for-byte equal
after projecting away the new fields; its canonical SHA-256
`989f6e7c77c13f50c7f6049c8b61fe5dea6005fbbfa1ee8e087279d10a25a7bd`
is enforced by the comparator. The current normalized review JSON SHA-256 is
`4596467c56681f4c586637bf1776b9c8f801c5b324255262cf448444586da618`.

The pinned [server transfer path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3640-L3769)
checks zone transfer policy and TSIG, then delegates to the
[zone manager's AXFR and IXFR selectors](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2547-L2665).
This capture covers one small primary zone and one TCP frame per reply. The
global allowed-network control shows an **unsigned AXFR succeeds** despite
per-zone Deny and a listed TSIG key. The immediately preceding matched request
was refused before the global network was set. The pinned source bypasses both checks
for that network. Treat this as a compatibility-risk observation: a stricter
Rust policy would be an intentional, reviewable deviation when implemented,
with a matching Rust regression and register entry. No Rust transfer path
exists yet. Multiple frames, interrupted transfer recovery, downstream
secondary reconciliation and the Q021
signed-size rerun remain open under S07-XFR-001 and Q038.

Reproduce on a host with the S00 isolated .NET reference environment:

```sh
bash tools/reference/capture_zone_transfer.sh
python3 -B tools/reference/compare_zone_transfer.py verify
python3 -B tools/reference/verify_evidence.py
```
