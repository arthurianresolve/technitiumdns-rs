# MI-006 signed DNSSEC UDP qualification

The public-encoder regression at candidate `4193568736efb2e8474baf8bb83c450f7cd27cc2`
checks signed DNSKEY and A responses, complete-fit and oversized UDP budgets,
and rejects rewriting a transaction-signed message. The two public synthetic
ML-DSA-44 fixtures are covered by Hickory wire tests:

| Fixture | Query | TCP wire length | RRSIG records | SHA-256 |
| --- | --- | ---: | ---: | --- |
| `mldsa44_bind_dnskey.wire` | `example.test. DNSKEY` | 7,625 | 2 | `31d937c25be02a3fd716817b3c16733669f58dcd75c1b7ffe44f2d9ee86aea74` |
| `mldsa44_bind_a.wire` | `www.example.test. A` | 7,486 | 3 | `c13499a11d8932ec1c6800b118504d2a04e2cefb5b9f6e385be52c3912226e17` |

The [source-current paired socket requalification](requalification-d023ef45/README.md)
adds real loopback UDP and TCP exchanges through two fresh pinned Technitium
processes and one Rust process at candidate `d023ef45652352b1754b0d7faed0edb5b4c28c2b`.
Each fixture was tested with UDP budgets 1,232, 4,095 and 4,096 bytes. All six
UDP responses were byte-identical across the two originals and Rust. They were
valid minimal TC responses of 41 bytes for DNSKEY and 45 bytes for A. All six
TCP responses contained the complete signed fixture bytes; both original runs
and Rust matched the fixture-derived oracle exactly.

The same source-bound [fuzz record](requalification-d023ef45/fuzz-runs.json)
covers 109 boundary seeds, three retained SVCB/HTTPS compression regressions,
and the two signed fixtures (114 seeds total). The Rust 1.99.1 run completed
10,000 executions and the pinned nightly AddressSanitizer run completed
100,000 executions without a crash or sanitizer report. All four binary and
completed-log digests were verified.

Reproduce the tracked qualification checks:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-d023ef45/fuzz-runs.json \
  --comparison evidence/s03/udp-boundaries/requalification-d023ef45/comparison.json
```

The 27 unsigned EDE-priority and two no-EDNS glue differences in the same
paired run remain pending independent compatibility review. The paired signed
cases close this MI-006 comparison gap for these two fixtures and three UDP
budgets; they do not close broader S07 transfer coverage, S03 acceptance or
the independent review.


## Focused TSIG preservation regression at `14b1cc7a`

After the test-fixture correction in commit `c0c951ab`, the focused
`S03-UDP-002` regression passed on candidate
`14b1cc7aa9244baf7498d4831168d51ba8771c29` with Rust 1.99.1:

```sh
cargo +1.99.1 test --locked -p tdns-transport --test udp_budget \
  s03_udp_002_transaction_signed_reply_is_not_rewritten -- --exact
```

This pass covers the transaction-signed reply preservation regression. It does
not refresh the paired 109 unsigned boundary seeds, six signed UDP/TCP pairs,
or the fuzz run above; those remain bound to `d023ef45`. Independent
compatibility review and S03 acceptance remain open.
