# HTTP/2 and HTTP/3 DNS size decisions

The [72 observations](report.json) in `S03-HTTP-PHYSICAL-001` distinguish both
physical copies of [validate_dns_size](../../../crates/tdns-transport/src/doh.rs#L226).
They support three candidate pairs across two source conditions. Accepted
credit remains zero pending independent review. The upper bound on the
completed POST body still lacks a true observation.

The resolver changes in `02bb63aa` changed the daemon runtime after capture.
The observations are historical. The default check requires a current
runtime match. Use the explicit archive option for the measured build.

Each case ran twice on each protocol, each time in a fresh ordinary process
and a separate instrumented process. Both executables use runtime source
`1773846f0769d4642aa1a82e06cb0e51c7d38d47`. The [fixtures](../../../tools/reference/s03_http_cases.py)
define the requests, statuses, headers and exact response bytes. The authority
input remained unchanged and all 72 processes exited cleanly. The minimum
and maximum inputs deliberately contain malformed DNS, so HTTP 200 carries
DNS FORMERR. The HTTP 400 and 413 responses have empty bodies.

| Request | HTTP | Record 11908, header or URI | Record 4800, complete stream |
|---|---:|---|---|
| GET 11 bytes | 400 | true, skipped | no entry |
| GET 12 or 4,096 bytes | 200 | false, false | no entry |
| GET decoded 4,097 bytes | 413 | false, true | no entry |
| POST 11 bytes | 400 | no entry | true, skipped |
| POST 12 or 4,096 bytes | 200 | no entry | false, false |
| POST streamed 4,097 bytes | 413 | no entry | no entry |
| POST declared 4,097 bytes | 413 | false, true | no entry |

The columns give the lower and upper comparisons in evaluation order.
Pair 11 with 12 in each copy and 4,096 with 4,097 for GET. Compare within
the same protocol and repetition. Each decision has one condition. The
[HTTP/2](../../../crates/tdns-transport/src/doh.rs#L251) and
[HTTP/3](../../../crates/tdns-transport/src/doh3.rs) readers bound each
chunk before appending. The streamed 413 supplies no evidence for either
copy. The declared 413 exercises the header copy. No exclusion or transfer
between copies is proposed.

The raw reader checks the pinned LLVM 23 header, build ID, data and names,
then resolves record offsets and counter expressions against the
[mapping dispositions](../current-refresh-1773846f/MAPPING-DISPOSITIONS.md).
All 36 retained raw profiles were reconstructed separately and checked with
`llvm-profdata show` before merging. The offline verifier checks submitted
digests, process identities, fixture outcomes, counters and skipped branches.
It rejects twelve mutations. The raw archives and ephemeral keys stay outside
Git. Reproduction requires the pinned images, LLVM tools, h2 4.3.0 and
aioquic 1.3.0. Use a fresh directory for capture. The raw audit checks the
archived campaign against its submitted hashes.

```sh
python3 tools/decision-coverage/s03_http_physical.py "$WORK" --instrumented "$COVERED" --ordinary "$ORDINARY"
python3 tools/reference/verify_s03_http_physical.py --archived --work "$RETAINED_WORK"
python3 tools/reference/verify_s03_http_physical.py --archived
PYTHONPATH=tools/reference python3 -m unittest test_s03_http_physical
```
