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
The two `en-US` reference processes in the frozen observer run, 2310780 and
2311089, ran in distinct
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
| AXFR from a fresh secondary to a downstream client | Byte-identical 405-answer, two-frame transfer | Secondary serial 502, 405 records |
| Same downstream AXFR after secondary restart | Byte-identical transfer | Secondary serial, record count and transfer policy persisted |
| IXFR from serial 502 after replacing `bulk-0000` on the primary | NOERROR, current SOA, old SOA, old A, new SOA, new A, current SOA | Primary serial 503 |
| IXFR from the refreshed secondary to a downstream client | Byte-identical six-record delta | Secondary serial 503, changed A `192.0.2.21` |
| Same downstream IXFR after secondary restart | Byte-identical delta | Serial, changed A and transfer history persisted |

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

A second server at `127.0.0.11:54067` created an empty secondary zone with
the primary at `127.0.0.10:54066` as its sole explicit source. After refresh,
the secondary held serial 502, 405 transfer records, the original A and the
last synthetic A. It served the complete two-frame AXFR to a downstream TCP
client. The runner saved the secondary zone, restarted that server, read its
zone state before starting network work, and obtained the same downstream
transfer. The secondary's `Allow` transfer policy and zone state survived
restart. In both independent processes, the downstream query, every reply
frame and all typed records were byte-identical to the primary transfer.
The paired comparator checks the full raw secondary wire during capture;
the reviewed fixture stores only per-frame SHA-256 digests and answer counts
for those duplicate messages. The raw JSONL remains ignored locally. This
baseline does not measure interrupted IXFR or secondary reconciliation after
a failed transfer.

The runner then replaced `bulk-0000.transfer.example.com` on the primary from
`192.0.2.20` to `192.0.2.21`. The primary advanced from serial 502 to 503 and
served a six-record IXFR delta to a downstream client. The secondary's public
refresh trigger was invoked; after its serial advanced to 503, its changed A
record and 405-record transfer set matched the primary. It served the exact
same six-record IXFR bytes to a downstream client before and after the
secondary was saved and restarted. The comparator independently parses the
query authority SOA and each reply record, including the old and new A values
and all custom SOA fields. It compares all three reply packets and the
post-restart secondary state. The runner did not capture the secondary's own
upstream request in the earlier run, so that run alone could not distinguish
its internal IXFR choice from AXFR.

The follow-up routed only the synthetic secondary's upstream TCP traffic
through `127.0.0.12:54068` in the same private namespace. The observer
forwarded framed DNS requests and responses without modifying their bytes.
Each of four independent reference processes sent five requests to the
primary: SOA, SOA, AXFR, SOA, then IXFR. The final IXFR request carried a
custom authority SOA at serial 502; no later AXFR request appeared before
the secondary reached serial 503 and served its downstream delta. The
comparator parses every question and OPT record and the IXFR authority SOA.
It checks the complete query bytes across the processes after validating and
normalizing only the randomized DNS IDs. The frozen report retains each
process's IDs and SHA-256 digests of its original request bytes. This
establishes the successful refresh's **upstream IXFR request**, but does not
exercise an interrupted IXFR or a retry after failure.

The comparator independently checks query IDs, question types and classes,
framing, reply flags, RCODE and count consistency, and each IXFR request's
authority SOA fields. It compares all exact synthetic query and reply bytes,
typed records and durable state across the two processes. The two signed
requests use distinct timestamps and MACs. The comparator independently
reconstructs the unsigned DNS messages and verifies both HMAC-SHA256 request
and response MACs with public synthetic keys; the original .NET client also
verified both responses in each capture. Twenty-nine disposable mutations change
reply status, serial, case count, query and reply bytes, policy bindings,
assembly identity, custom SOA fields and individual request and response MAC
bits, frame completeness, a later frame's wire and the large-zone record
count, secondary state, downstream frame digest, changed A, update serial,
typed delta, downstream IXFR wire, upstream request and its ID and digest;
all are rejected. The
original seven-case observation remained
byte-for-byte equal after projecting away the new fields; its canonical SHA-256
`989f6e7c77c13f50c7f6049c8b61fe5dea6005fbbfa1ee8e087279d10a25a7bd`
is enforced by the comparator. The extended normalized observation SHA-256
is `276778972db8df0e83eff93ee9770f5adcdaa1b180ae884420eca8d822182cda`.
The current frozen review JSON SHA-256 is
`4599a7dd99ace0e8cd19c5f13a77dd85f7e6247768372cab011d1c9efb4d28ef`.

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
pre-secondary normalized observation digest
`cee7b65e80e115eb70cfdefbab0b69e20a2159c77ce392cd25ae6ca477e1030a`;
their distinct process and namespace
identities remain in the local raw logs.

The first secondary capture in ignored `run.aa0Su1` completed both processes
and downstream exchanges but initially failed the comparator's frozen
seven-case projection because it still included the new secondary field.
After excluding that field and adding secondary-state, restart and
downstream-wire checks, the preserved raw capture passed twenty-one controls.
A fresh full capture in ignored `run.iiT0au` produced the same normalized
observation SHA-256
`a8b97ab7b0c4f336f9780aac66830253aaa25cae7089b0430ffdcdb3f99c0ec9`
and rejected the independent assembly-digest
control. Both normal stderr files were empty and the build reported zero
warnings and errors.

The first changed-record capture in ignored `run.CuboMW` passed the earlier
twenty-one controls, which did not yet inspect the new update fields. After
adding explicit state, typed-record and wire checks, the preserved report
passed twenty-six controls. A fresh full capture in ignored `run.KP7N8r`
passed those controls and the independent assembly-digest rejection. The two
paired runs have the same normalized observation SHA-256
`b9d7cb085760e864f9ff39421e91d6420b03e3bde2b718f682958f0baea5f941`.
Both builds
reported zero warnings and errors and all four normal stderr files were empty.

The first upstream-observer run in ignored `run.vPhKkh` completed both
reference processes, but the paired comparator initially rejected their
random DNS transaction IDs. After validating each raw request and retaining
per-process IDs and digests, its preserved observations passed twenty-nine
controls. A fresh full capture in ignored `run.S5xeYw` passed the strengthened
comparator and independent assembly-digest rejection. The two paired runs
have the same normalized observation digest above. Both builds reported zero
warnings and errors and all four normal stderr files were empty.

The pinned [server transfer path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3640-L3769)
checks zone transfer policy and TSIG, then delegates to the
[zone manager's AXFR and IXFR selectors](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2547-L2665).
The first fourteen observations cover one small primary zone and one TCP frame
per reply; the primary and secondary large-zone extensions cover two frames.
The changed-record primary and downstream IXFR replies each fit one frame.
The
global allowed-network control shows an **unsigned AXFR succeeds** despite
per-zone Deny and a listed TSIG key. The immediately preceding matched request
was refused before the global network was set. The pinned source bypasses both checks
for that network. Treat this as a compatibility-risk observation: a stricter
Rust policy would be an intentional, reviewable deviation when implemented,
with a matching Rust regression and register entry. No Rust transfer path
exists yet. Interrupted transfer recovery, downstream reconciliation after a
failure, upstream fallback after a rejected IXFR, and the Q021
signed-size rerun remain open under S07-XFR-001 and Q038.

Reproduce on a host with the S00 isolated .NET reference environment:

```sh
bash tools/reference/capture_zone_transfer.sh
python3 -B tools/reference/compare_zone_transfer.py verify
python3 -B tools/reference/verify_evidence.py
```
