# S07-UPDATE-001: original UPDATE permission and prerequisite sequence

This is preparatory original-server evidence for Q038, not S07 acceptance. The
tested Rust candidate remains at `9855b62e84747fce1268a4c45584c2e94c13f45d`;
no Rust UPDATE path was implemented. S05/S06 integrated acceptance remains open.

The [synthetic inputs](update-permission-inputs.json) create one primary zone
with an existing A record and SOA serial 100. A loopback-only original server
process sends four UPDATE packets through its real UDP listener, probes the
added name after each packet, saves the zone and restarts the server. Two fresh
network namespaces and two distinct .NET processes yielded identical exact
wire packets and typed state. The [normalized reference](update-permission-reference.json)
retains the exact requests, replies and probe responses, journal entries,
RRsets, policy and serial before and after restart. The comparator checks the
pinned source manifest, three actual loaded assembly SHA-256 digests, culture,
runtime and process independence. Raw logs and zone files remain under ignored
`.reference/update-permission-runs/`.

| Step | Policy | Missing-name prerequisite | UPDATE RCODE | SOA serial | Added A | Journal entries |
| --- | --- | --- | --- | ---: | --- | ---: |
| Initial | Deny | — | — | 100 | absent | 5 |
| denied-add | Deny | no | REFUSED | 100 | absent | 5 |
| denied-missing-prerequisite | Deny | yes | NXDOMAIN | 100 | absent | 5 |
| allowed-missing-prerequisite | Allow | yes | NXDOMAIN | 100 | absent | 5 |
| allowed-add | Allow | no | NOERROR | 101 | `192.0.2.10`, TTL 60 | 8 |
| Restart | Allow | — | positive A probe | 101 | `192.0.2.10`, TTL 60 | 8 |

The denied missing-name prerequisite returns NXDOMAIN even though updates are
denied. The pinned source checks prerequisites before
`IsUpdatePermittedAsync` in `DnsServerCore/Dns/DnsServer.cs` lines 3160–3279;
the packet capture confirms that order. This may disclose name existence to a
client without UPDATE permission. Any later Rust choice to authorise before
evaluating prerequisites must be recorded as a separately reviewed privacy
deviation, with regression cases for permitted and denied clients.

Reproduce on a host with the S00 pinned source and isolated .NET 10 reference
build already installed:

```sh
bash tools/reference/capture_update_permission.sh
python3 -B tools/reference/compare_update_permission.py verify
python3 -B -m unittest discover -s tools/reference -p 'test_compare_update_permission.py' -v
python3 -B tools/reference/verify_evidence.py
```

The paired comparator rejected seven mutation controls: changed denied reply,
removed prerequisite, changed denied serial, changed denied journal, lost
restart record, wrong loaded assembly digest and reused process identity. An
earlier harness run failed while saving because its empty zone-file directory
had not been initialised; that failed run is retained under ignored
`.reference/update-permission-probe/` and was corrected by loading the empty
zone store before first startup.

Q038 remains **open**. This capture has no TSIG, authenticated key-to-zone
binding, TTL-only update, notification, transfer or downstream consumer. S07
production implementation must await the integrated S05/S06 gates.
