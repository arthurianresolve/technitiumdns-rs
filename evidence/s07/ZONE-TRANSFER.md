# S07-XFR-001: original AXFR and IXFR baseline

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
The two `en-US` reference processes, 2264799 and 2264868, ran in distinct
fresh loopback-only network namespaces. The build had zero warnings and errors,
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

The comparator independently checks query IDs, question types and classes,
framing, reply flags, RCODE and count consistency, and each IXFR request's
authority SOA fields. It compares all exact synthetic query and reply bytes,
typed records and durable state across the two processes. Six disposable
mutations independently change a response code, a restarted serial, a case
count, a reply wire, a query wire and an assembly digest; all are rejected.
The normalized observation also matched the earlier exploratory pair on every
behaviour field after the runner and comparator were tightened. The current
review JSON SHA-256 is `ee20553872de672b213f41a0841129a8b1fb22318a252be154216d3c3cf069b4`.

The pinned [server transfer path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3640-L3769)
checks zone transfer policy and TSIG, then delegates to the
[zone manager's AXFR and IXFR selectors](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2547-L2665).
This capture covers one small, unsigned primary zone and one TCP frame per
reply. It does not establish authenticated TSIG transfer, multiple frames,
interrupted transfer recovery, downstream secondary reconciliation, global
allow-list precedence, or the Q021 signed-size rerun. Those remain open under
S07-XFR-001 and Q038. A global allowed network bypasses the per-zone policy
and TSIG checks in the pinned source; any Rust policy choice needs a separate
synthetic wire observation and a reviewed compatibility-deviation record.

Reproduce on a host with the S00 isolated .NET reference environment:

```sh
bash tools/reference/capture_zone_transfer.sh
python3 -B tools/reference/compare_zone_transfer.py verify
python3 -B tools/reference/verify_evidence.py
```
