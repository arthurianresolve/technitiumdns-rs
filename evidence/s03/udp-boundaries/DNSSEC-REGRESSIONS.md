# MI-006 signed DNSSEC encoder regressions

Candidate-only supplemental qualification for `S03-UDP-002` at
`4193568736efb2e8474baf8bb83c450f7cd27cc2`. The paired Technitium replay
remains the unsigned 109-case comparison in
[`requalification-e982e839`](requalification-e982e839/README.md).

The regression uses the two public synthetic ML-DSA-44 wire replies already
checked against BIND in the Hickory wire tests:

| Fixture | Query | TCP wire length | SHA-256 |
| --- | --- | ---: | --- |
| `mldsa44_bind_dnskey.wire` | `example.test. DNSKEY` | 7,625 | `31d937c25be02a3fd716817b3c16733669f58dcd75c1b7ffe44f2d9ee86aea74` |
| `mldsa44_bind_a.wire` | `www.example.test. A` | 7,486 | `c13499a11d8932ec1c6800b118504d2a04e2cefb5b9f6e385be52c3912226e17` |

The UDP-budget test target decodes both replies and confirms each has RRSIG
records. With a 65,535-byte negotiated request budget, the public UDP encoder
preserves every section and emits the same bytes as the public full encoder.
With a 1,232-byte server cap, it emits a parseable TC response within budget,
keeps the query, and omits complete answer, authority and additional sections.
A separate TSIG control confirms the encoder rejects a transaction-signed
message instead of rewriting its authenticated wire image. The test does not
claim an actual signed UDP/TCP socket exchange or a matched Technitium result.

The public fuzzer materializes the 109 unsigned boundary fixtures, three
retained compression regressions and these two DNSSEC replies (114 seeds in
total). Source-bound executions at this commit completed 10,000 MSRV and
100,000 AddressSanitizer runs. All four binary and completed-log digests were
verified by [`fuzz-runs.json`](requalification-41935687/fuzz-runs.json).
The run report also binds both signed fixture files, their manifest, fuzzer
source, workspace and fuzz lockfiles, runtime source trees and candidate
commit. These bounded runs are crash checks, not exhaustive safety proof.

Focused checks:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py --fuzz-only \
  --report evidence/s03/udp-boundaries/requalification-41935687/fuzz-runs.json
```

The unsigned comparison still has 27 EDE-priority and two no-EDNS glue
differences pending independent compatibility review. This supplemental
candidate evidence does not close the pinned-original signed and transfer
Q021 rerun assigned to S07, the deviation reviews or S03 acceptance.
