# S07-UPDATE-001: original UPDATE permission, prerequisite and TSIG sequence

This is preparatory original-server evidence for Q038, not S07 acceptance. The
first four observations were captured from local `dev` at `9855b62`; the
TTL-only extension was captured from local `dev` at `73287d1`; the unsigned
TSIG-policy extension was captured from local `dev` at `0f46a15`; and the
invalid-TSIG extension was captured from local `dev` at `dc68e40`. The valid
signed extension was captured from local `dev` at `1707728`. The
authenticated-unlisted-key extension was captured from local `dev` based on
`7ff4166`. The disallowed owner and type extension was captured from local
`dev` based on `1eda592`. The signed post-restart extension was captured from
local `dev` based on `a0b56f7`. No Rust UPDATE path was implemented. S05/S06
integrated acceptance remains open.

The [synthetic inputs](update-permission-inputs.json) create one primary zone
with an existing A record and SOA serial 100. A loopback-only original server
process sends thirteen UPDATE packets through its real UDP listener, probes the
added name after each packet, saves the zone and restarts the server. It then
sends one signed UPDATE, probes again, and checks durability after a second
restart. Each of two paired runs used fresh network namespaces and distinct
.NET processes.
All four processes agreed on the typed state and first nine exact wire pairs.
The five signed requests and responses carry process-specific time and
MAC values; all ten exact pairs from the frozen capture remain in
`signed_runs`. The [normalized reference](update-permission-reference.json)
retains the exact requests, replies and probe responses, journal entries,
RRsets, policy and serial before and after restart. The comparator checks the
pinned source manifest, three actual loaded assembly SHA-256 digests, culture,
runtime and process independence. The paired runs are retained under
ignored `.reference/update-permission-runs/run.JGne70/` (processes `2228961`
and `2229041`) and `run.7kKhoL/` (processes `2229190` and `2229270`). The
normalized observations and provenance match across both pairs. The frozen
second report has SHA-256
`b6889b1a96ba452d07ef4c0de552f8e5b2fed878718b030b9cd4fe73fbefedac`.
Both builds had zero warnings and errors, and all four process stderr files
were empty.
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
| authenticated-unlisted-key | Allow + TSIG policy | no | REFUSED, signed | 103 | `192.0.2.10`, TTL 90 | 14 |
| signed-unlisted-owner | Allow + TSIG policy | no | REFUSED, signed | 103 | `192.0.2.10`, TTL 90 | 14 |
| signed-unlisted-type | Allow + TSIG policy | no | REFUSED, signed | 103 | `192.0.2.10`, TTL 90 | 14 |
| valid-tsig-ttl-only | Allow + TSIG policy | no | NOERROR, signed | 105 | `192.0.2.10`, TTL 120 | 20 |
| First restart | Allow + TSIG policy | — | positive A probe | 105 | `192.0.2.10`, TTL 120 | 20 |
| signed-after-restart-ttl-only | Allow + TSIG policy | no | NOERROR, signed | 107 | `192.0.2.10`, TTL 150 | 26 |
| Second restart | Allow + TSIG policy | — | positive A probe | 107 | `192.0.2.10`, TTL 150 | 26 |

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
request contains no TSIG record. The server uses a deliberately public,
all-zero synthetic HMAC key for the later signed control. No confidential key
or deployment configuration appears in the committed evidence.
The request repeats the preceding permitted delete-and-add operation with TTL
90, differing only in its DNS ID and the installed security policy. The
original returns REFUSED with no TSIG response record; serial 103, the served RRset and the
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

The tenth request uses a second configured HMAC-SHA256 key whose name is absent
from the zone's UPDATE security policy. Its public synthetic key bytes are
32 repetitions of `0x01`; the listed key uses 32 zero bytes. The independent
comparator verifies the complete signed request and REFUSED response with the
second key, including both MACs, DNS IDs, timestamps, TSIG fields and exact
unsigned DNS messages. The original server therefore authenticated the key
but denied its zone policy access. Serial 103, the TTL-90 RRset and the
14-entry journal remain fixed. The later listed-key request uses the
same operation and requested TTL, isolating the key-policy decision.

The eleventh and twelfth requests use the listed key, but try to add an A
record for `other.lab.example.com` and an AAAA record for
`added.lab.example.com`, respectively. The zone policy lists only A at
`added.lab.example.com`. Both signed replies are REFUSED; neither request
changes serial, journal, the listed A RRset, the unlisted owner's A count or
the listed owner's AAAA count. The comparator reconstructs the exact signed
messages and verifies their request and response HMACs. The C# runner also
verifies both signed responses. These controls distinguish the owner's and
type's policy checks from key authentication. The pinned
`DnsServerCore/Dns/DnsServer.cs` lines 3116–3147 check each UPDATE record
against the authenticated key's owner and type policy.

The thirteenth request uses the listed key and HMAC-SHA256 with a current
timestamp and a five-minute fudge. The original verified it, returned a
signed NOERROR response, changed the served TTL from 90 to 120 and advanced
the SOA serial twice, from 103 to 105. The journal added six records,
including intermediate serial 104. After restart the policy binding, serial,
RRset and TTL-120 response remain. The C# runner verifies the signed response;
the Python comparator independently reconstructs the unsigned DNS messages
and verifies both HMACs using the public test vector. The frozen report keeps
all ten exact signed packet pairs and checks their process identities. A
changed request MAC, response MAC or resulting serial is rejected by separate
controls for each signed case.
The first nine observations match the prior frozen fields after omitting the
new zero-valued unlisted-owner and AAAA counts from their state snapshots.
The test vector is public and unsuitable for deployment.

After the first restart, the zone still permits UPDATE from loopback and
retains the listed key's A owner/type policy. The runner explicitly reinstalls
the public synthetic key in the new server process; this captures zone-policy
recovery and authenticated UPDATE, not independent persistence of the server's
global TSIG key store. A valid signed delete-and-add changes the served A TTL
from 120 to 150, advances the serial from 105 to 107, and appends six journal
entries with intermediate serial 106. The original's reply is signed NOERROR.
The C# runner verifies it and the Python comparator independently reconstructs
both HMACs. A second restart retains serial 107, the 26-entry journal, the
policy binding and the TTL-150 A answer. The first thirteen observations,
first-restart state and first-restart probe match the prior frozen report.

Reproduce on a host with the S00 pinned source and isolated .NET 10 reference
build already installed:

```sh
bash tools/reference/capture_update_permission.sh
python3 -B tools/reference/compare_update_permission.py verify
python3 -B -m unittest discover -s tools/reference -p 'test_compare_update_permission.py' -v
python3 -B tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

A fresh capture has new process IDs, signing times and MACs. To compare its
stable observation with the frozen report, use the directory printed by the
capture script:

```sh
record_dir=$(ls -td .reference/update-permission-runs/run.* | head -n 1)
python3 - "$record_dir/review.json" <<'PY'
import json
from pathlib import Path
import sys

fresh = json.loads(Path(sys.argv[1]).read_text())
frozen = json.loads(Path('evidence/s07/update-permission-reference.json').read_text())
assert fresh['observation'] == frozen['observation']
assert fresh['provenance'] == frozen['provenance']
print('stable UPDATE observation and provenance match')
PY
```

The paired comparator rejected thirty-two mutation controls: changed denied
reply, removed prerequisite, changed denied serial, changed denied journal, lost
restart record, changed TTL-only query RDATA, changed denied TTL, lost one
serial increment, changed intermediate journal serial, changed probe TTL,
removed TSIG policy key, changed allowed record type, mutated denied journal,
changed BADKEY reply, changed invalid MAC request, changed valid request MAC,
changed valid response MAC, lost signed serial increment, changed unlisted-key
request MAC, changed unlisted-key response MAC, changed denied serial, wrong
loaded assembly digest, reused process identity, changed signed owner request
MAC, changed signed type response MAC, published unlisted A, published
unlisted AAAA, changed post-restart request MAC, changed post-restart response
MAC, lost post-restart serial, changed intermediate journal serial and lost
the second-restart TTL. The first
15-control run
caught the changed intermediate serial at the new denied-step journal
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
first ten-step run under `.reference/update-permission-runs/run.646U3b/`
exited at the old nine-step comparator; its complete raw captures passed the
extended comparator. The first thirteen-step raw pair under
`.reference/update-permission-runs/run.gsyubw/` failed the comparator's
two-record assumption for signed UPDATEs. The raw one-record add attempts
were complete and passed after the comparator used the operation's record
count. The second thirteen-step pair passed directly. Both post-restart
capture pairs passed directly with zero build warnings, zero build errors and
empty process stderr. The updated comparator's 32 mutation controls and the
204-test offline evidence verifier passed. The upstream API plan checker
reported 287 consistent method/path pairs.

Q038 remains **open**. Global TSIG key-store persistence, notification,
transfer and downstream consumer outcomes are missing.
S07 production implementation must await the integrated S05/S06 gates.
