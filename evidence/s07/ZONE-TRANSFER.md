# S07-XFR-001: original AXFR, IXFR, TSIG policy and multi-frame observations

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
The two `en-US` reference processes, 2303653 and 2303793, ran in distinct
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
| AXFR after setting a nondefault SOA | NOERROR, SOA/NS/A/A/SOA with custom fields | Serial 102, nondefault SOA persisted |
| Same AXFR after another restart | Exact same five records and SOA fields | Serial 102, journal unchanged |
| AXFR after adding 400 synthetic A owners | NOERROR, 405 answers across two TCP frames | Serial 502, custom opening and closing SOA |

The custom SOA input uses primary `other-ns.transfer.example.com`, mailbox
`admin.transfer.example.com`, TTL 240, serial 102, refresh 7200, retry 600,
expire 172800 and minimum 180. Both TCP AXFR replies encode those exact
names and five numbers in each opening and closing SOA. The original library's
typed `ResponsiblePerson` property presents the same mailbox as
`admin@transfer.example.com`; the wire and record presentation use the DNS
name form. The runner reads the typed fields and complete zone state before
and after restart. This is evidence for an eventual configurable SOA schema,
not an implementation or S07 acceptance.

For the large transfer, the runner added `bulk-0000` through `bulk-0399`
under the same synthetic zone after the custom SOA restart. Both isolated
reference processes returned two length-prefixed TCP messages: 354 answers
in 9,254 bytes, followed by 51 answers in 1,378 bytes. Only the first frame
contained the question. The complete sequence starts and ends with the
custom SOA at serial 502; between them are the apex NS, the two earlier A
records and all 400 new owners. The SOA serial increased from 102 to 502
across the 400 additions. The comparator parses each frame's wire
independently, checks header correlation, section counts, names, TTLs and A
RDATA, and reconciles typed records with the wire. It requires the complete
expected record set and a closing SOA; it does not use a socket timeout as
evidence that transfer finished.

The comparator independently checks query IDs, question types and classes,
framing, reply flags, RCODE and count consistency, and each IXFR request's
authority SOA fields. It compares all exact synthetic query and reply bytes,
typed records and durable state across the two processes. The two signed
requests use distinct timestamps and MACs. The comparator independently
reconstructs the unsigned DNS messages and verifies both HMAC-SHA256 request
and response MACs with public synthetic keys; the original .NET client also
verified both responses in each capture. Eighteen disposable mutations change
reply status, serial, case count, query and reply bytes, policy bindings,
assembly identity, custom SOA fields and individual request and response MAC
bits, frame completeness, a later frame's wire and the large-zone record
count; all are rejected. The original seven-case observation remained
byte-for-byte equal after projecting away the new fields; its canonical SHA-256
`989f6e7c77c13f50c7f6049c8b61fe5dea6005fbbfa1ee8e087279d10a25a7bd`
is enforced by the comparator. The extended normalized observation SHA-256
is `cee7b65e80e115eb70cfdefbab0b69e20a2159c77ce392cd25ae6ca477e1030a`.
The current frozen review JSON SHA-256 is
`eb65c3bfe93de0e4cd2843239e93f145cbce2e9aa412b1a19bf929a372c41b38`.

The first extended capture in ignored `run.T2c7RA` completed in two independent
processes, but the new comparator initially rejected the mailbox property
because it assumed DNS-name presentation. After correcting that assumption,
the preserved report passed all fifteen controls. A second full run in ignored
`run.WHSmqz` passed the capture script and independent assembly-digest
rejection; its normalized observation SHA-256 matched the first. Both failure
and corrected observations remain local for regression review.

The first multi-frame capture in ignored `run.uMc8IK` passed its initial
comparator. A stronger apex NS assertion then failed because the comparator
assumed TTL 300 and omitted the presentation trailing dot; the observed NS
uses TTL 14,400 and prints `ns.transfer.example.com.`. After correcting that
observer error, the preserved paired capture passed the strengthened checks
and eighteen controls. A second full run in ignored `run.rRBBpT` passed the
same checks and independent digest rejection. Both runs have the same
normalized observation digest above; their distinct process and namespace
identities remain in the local raw logs.

The pinned [server transfer path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3640-L3769)
checks zone transfer policy and TSIG, then delegates to the
[zone manager's AXFR and IXFR selectors](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2547-L2665).
The first fourteen observations cover one small primary zone and one TCP frame
per reply; the large-zone extension covers two frames. The
global allowed-network control shows an **unsigned AXFR succeeds** despite
per-zone Deny and a listed TSIG key. The immediately preceding matched request
was refused before the global network was set. The pinned source bypasses both checks
for that network. Treat this as a compatibility-risk observation: a stricter
Rust policy would be an intentional, reviewable deviation when implemented,
with a matching Rust regression and register entry. No Rust transfer path
exists yet. Interrupted transfer recovery, downstream
secondary reconciliation and the Q021
signed-size rerun remain open under S07-XFR-001 and Q038.

Reproduce on a host with the S00 isolated .NET reference environment:

```sh
bash tools/reference/capture_zone_transfer.sh
python3 -B tools/reference/compare_zone_transfer.py verify
python3 -B tools/reference/verify_evidence.py
```
