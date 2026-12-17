# S07-UPDATE-001: original UPDATE permission, prerequisite and TSIG rejection sequence

This is preparatory original-server evidence for Q038, not S07 acceptance. The
first four observations were captured from local `dev` at `9855b62`; the
TTL-only extension was captured from local `dev` at `73287d1`; the unsigned
TSIG-policy extension was captured from local `dev` at `0f46a15`; and the
invalid-TSIG extension was captured from local `dev` at `dc68e40`. No Rust
UPDATE path was implemented. S05/S06 integrated acceptance remains open.

The [synthetic inputs](update-permission-inputs.json) create one primary zone
with an existing A record and SOA serial 100. A loopback-only original server
process sends nine UPDATE packets through its real UDP listener, probes the
added name after each packet, saves the zone and restarts the server. Each of
two paired runs used fresh network namespaces and distinct .NET processes.
All four processes yielded identical exact wire packets and typed state. The
[normalized reference](update-permission-reference.json)
retains the exact requests, replies and probe responses, journal entries,
RRsets, policy and serial before and after restart. The comparator checks the
pinned source manifest, three actual loaded assembly SHA-256 digests, culture,
runtime and process independence. The paired runs are retained under
ignored `.reference/update-permission-runs/run.pf7h9r/` (processes `2213962`
and `2214023`) and `run.Uijocv/` (processes `2214282` and `2214345`). Both
normalized reports have SHA-256
`25e139369bd5538bcee3e3cd96c80cde2b96bcaafc7f817771bacacf010898e5`.
Raw logs and zone files remain under ignored
`.reference/update-permission-runs/`.

| Step | Policy | Missing-name prerequisite | UPDATE RCODE | SOA serial | Added A | Journal entries |
| --- | --- | --- | --- | ---: | --- | ---: |
| Initial | Deny | — | — | 100 | absent | 5 |
| denied-add | Deny | no | REFUSED | 100 | absent | 5 |
| denied-missing-prerequisite | Deny | yes | NXDOMAIN | 100 | absent | 5 |
| allowed-missing-prerequisite | Allow | yes | NXDOMAIN | 100 | absent | 5 |
| allowed-add | Allow | no | NOERROR | 101 | `192.0.2.10`, TTL 60 | 8 |
| denied-ttl-only | Deny | no | REFUSED | 101 | `192.0.2.10`, TTL 60 | 8 |
| allowed-ttl-only | Allow | no | NOERROR | 103 | `192.0.2.10`, TTL 90 | 14 |
| unsigned-tsig-required | Allow + TSIG policy | no | REFUSED | 103 | `192.0.2.10`, TTL 90 | 14 |
| unknown-tsig-key | Allow + TSIG policy | no | NOTAUTH, BADKEY | 103 | `192.0.2.10`, TTL 90 | 14 |
| bad-tsig-mac | Allow + TSIG policy | no | NOTAUTH, BADSIG | 103 | `192.0.2.10`, TTL 90 | 14 |
| Restart | Allow | — | positive A probe | 103 | `192.0.2.10`, TTL 90 | 14 |

The denied missing-name prerequisite returns NXDOMAIN even though updates are
denied. The pinned source checks prerequisites before
`IsUpdatePermittedAsync` in `DnsServerCore/Dns/DnsServer.cs` lines 3160–3279;
the packet capture confirms that order. This may disclose name existence to a
client without UPDATE permission. Any later Rust choice to authorise before
evaluating prerequisites must be recorded as a separately reviewed privacy
deviation, with regression cases for permitted and denied clients.

The TTL-only operation is a single RFC 2136 UPDATE with class NONE deleting
the existing A RDATA followed by class IN adding the same RDATA at TTL 90.
The permitted packet changed the served TTL from 60 to 90 and advanced the
SOA serial **twice**, from 101 to 103. Its journal grew by six entries and
records intermediate SOA serial 102. The denied packet changed neither
serial, RRset nor journal. Both process captures and the post-restart probe
agree. A Rust implementation that advances once per atomic UPDATE would be a
compatibility difference; decide that with downstream IXFR and notification
evidence before implementing S07. The two new observations extend the
previous four-step capture in local commit `d94f15e`:
after omitting the new `operation` and typed probe TTL fields, the original
four step objects and initial state are byte-for-byte equal to the old report.

For the seventh step, the zone still permits UPDATE from the loopback client
but requires a named TSIG key for the added A owner and type. The unsigned
request contains no TSIG record. A test key is generated in memory for the
subsequent invalid-MAC control; its secret is absent from committed evidence.
The request repeats the preceding permitted delete-and-add operation with TTL
90, differing only in its DNS ID and the installed security policy. The original returns
REFUSED with no TSIG response record; serial 103, the served RRset and the
14-entry journal remain fixed. The policy key, A owner and allowed type
survive restart, and the post-restart probe still returns the TTL-90 A. This
isolates an unsigned request's policy denial. After omitting the
new `security`, `security_keys` and `security_bindings` fields, the first six
observations match the preceding frozen report on their common fields.

The eighth and ninth packets contain TSIG records with a fixed historical
timestamp and a 32-byte zero MAC. The unknown key returns NOTAUTH/BADKEY;
the configured key returns NOTAUTH/BADSIG. Each error reply carries a TSIG
record with the corresponding error code and an empty MAC. Both errors occur
before timestamp validation in the pinned source. The independent comparator
reconstructs the exact request and reply bytes, including key name, algorithm,
timestamp, MAC length, original ID and error code. Neither request changes
serial, RRsets or journal, and both are followed by a positive TTL-90 probe.
All seven preceding observations match the previous frozen report after the
new `signature` and `tsig_error` fields are omitted. These invalid-signature
cases do not prove successful authentication or signed response verification.

Reproduce on a host with the S00 pinned source and isolated .NET 10 reference
build already installed:

```sh
bash tools/reference/capture_update_permission.sh
python3 -B tools/reference/compare_update_permission.py verify
python3 -B -m unittest discover -s tools/reference -p 'test_compare_update_permission.py' -v
python3 -B tools/reference/verify_evidence.py
```

The paired comparator rejected seventeen mutation controls: changed denied reply,
removed prerequisite, changed denied serial, changed denied journal, lost
restart record, changed TTL-only query RDATA, changed denied TTL, lost one
serial increment, changed intermediate journal serial, changed probe TTL,
removed TSIG policy key, changed allowed record type, mutated denied journal,
changed BADKEY reply, changed invalid MAC request, wrong loaded assembly digest
and reused process identity. The first 15-control run caught the changed
intermediate serial at the new denied-step journal
equality check, before the test's expected sequence check. The corrected
mutation changes the same retained history in the permitted, denied and
restart snapshots; it now reaches and fails the intended sequence check. An
earlier harness run failed while saving because its empty zone-file directory
had not been initialised; that failed run is retained under ignored
`.reference/update-permission-probe/` and was corrected by loading the empty
zone store before first startup. The first six-step run under
`.reference/update-permission-runs/run.rsz41i/` exited at the old four-step
comparator; both raw process captures were complete and passed the updated
comparator. The first nine-step run under
`.reference/update-permission-runs/run.pf7h9r/` exited at the old seven-step
comparator; its complete raw captures passed the extended comparator. The
later paired run passed directly.

Q038 remains **open**. This capture has no valid signed TSIG request, authenticated
key-to-zone binding, notification, transfer or downstream consumer. S07
production implementation must await the integrated S05/S06 gates.
