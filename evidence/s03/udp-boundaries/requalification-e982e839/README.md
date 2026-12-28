# MI-006 source-current UDP boundary requalification

This replay binds `S03-UDP-002` to candidate
`e982e839e4d1c0cd008fa0c67187482d8cf921aa`. Two fresh processes using the
pinned Technitium assemblies and one Rust process replayed the same 109 named
synthetic responses over UDP and TCP. [`comparison.json`](comparison.json)
records runtime source identities, assembly digests, process IDs, executable
digests and per-case wire results.

All 109 TCP responses matched complete bytes. Every Rust UDP response stayed
within its negotiated budget; 80 matched the pinned original byte-for-byte.
The remaining 27 EDE-priority and two no-EDNS glue results are named
compatibility differences, not parity. The two original runs agreed on the
case schedule and expected responses.

The fuzz replay covered the same 109 boundary seeds plus three retained
SVCB/HTTPS compression regressions. The Rust 1.99.1 run completed 10,000
executions and the pinned nightly AddressSanitizer run completed 100,000
executions without a crash or sanitizer report. All four binary and completed
log digests were verified before the private artifacts were removed from the
workspace. See [`fuzz-runs.json`](fuzz-runs.json) for source and toolchain
identities. These bounded runs are crash checks, not proof over every input.

Reproduce the tracked checks:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-e982e839/fuzz-runs.json \
  --comparison evidence/s03/udp-boundaries/requalification-e982e839/comparison.json
```

The two compatibility deviations remain pending independent review. S03
acceptance remains open, and Q021's signed-response and transfer rerun remains
assigned to S07 outside MI-006's unsigned-response scope.
