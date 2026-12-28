# MI-006 source-current UDP boundary requalification

This replay binds `S03-UDP-002` to candidate
`d023ef45652352b1754b0d7faed0edb5b4c28c2b`. The source-bound
[`comparison.json`](comparison.json) records runtime and harness source
identities, two pinned-original process IDs, the Rust toolchain and executable
digests, all named boundary outcomes, and the signed DNSSEC results.

Two fresh pinned-original processes and one Rust process replayed the same
109 unsigned synthetic responses over UDP and TCP. All 109 TCP responses
matched complete bytes. Every Rust UDP response stayed within its negotiated
budget; 80 matched the pinned original byte for byte. The remaining 27
EDE-priority and two no-EDNS glue results are named compatibility differences
pending independent review. The paired socket summary is preserved in
[`socket-summary.json`](socket-summary.json).

The same two pinned originals and Rust candidate then exercised two signed
DNSSEC response fixtures at UDP budgets 1,232, 4,095 and 4,096 bytes. All six
UDP and TCP results matched the pinned originals and the fixture-derived
oracle. The oversized replies were valid minimal TC responses within budget;
TCP returned the complete signed fixture.

The pinned reference runner build succeeded with zero warnings and errors.
The initial run timed out because the synthetic zone's delayed save had no
`zones` directory. The harness now creates that directory before startup and
uses a two-minute exchange deadline with a three-minute outer process timeout.
The corrected full replay completed both fresh reference runs and the Rust
candidate comparison. This environment failure and correction are retained in
the external run workspace; no raw captures are committed.

The [source-bound fuzz report](fuzz-runs.json) binds the same candidate and
the 114 generated seeds (109 boundary, three retained compression and two
signed DNSSEC seeds). The Rust 1.99.1 run completed 10,000 executions and the
pinned nightly AddressSanitizer run completed 100,000 executions without a
crash or sanitizer report. All four binary and completed-log digests were
verified before private artifacts were removed.

Reproduce the tracked checks with:

```sh
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-d023ef45/fuzz-runs.json \
  --comparison evidence/s03/udp-boundaries/requalification-d023ef45/comparison.json
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
```

This replay does not close independent review of the two unsigned compatibility
decisions, S03 acceptance or the S07 transfer portion of Q021.
