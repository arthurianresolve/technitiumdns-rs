# MI-006 source-current candidate requalification

This `S03-UDP-002` record binds the public response encoder to candidate
`0b2a9628d61a74293511b5b969f881af416d707e`. Two fresh pinned Technitium
processes and one Rust process replayed the same 109 named synthetic responses
over UDP and TCP. The [comparison](comparison.json) binds the source inventory,
runtime trees, pinned assemblies, process IDs and executable digests.

All 109 TCP responses matched complete bytes. Every Rust UDP response stayed
within the negotiated client/server budget, and 80 matched the pinned original
byte-for-byte. The remaining 27 EDE-priority and two no-EDNS glue outputs are
separately named compatibility differences; they are not counted as parity.
The two fresh original runs agreed on the complete case schedule and expected
responses. The current candidate reproduced the same 29 differences as the
previous `a4cabdf6` qualification.

The corpus contains 109 boundary seeds plus three retained minimized
SVCB/HTTPS compression regression seeds. Their complete fitting answers and
glue remain covered by the real-socket regression. The source-bound fuzz record
covers all 112 generated seeds: a Rust 1.99.1 run completed 10,000 executions,
and a pinned nightly AddressSanitizer run completed 100,000 executions without
a crash or sanitizer report. All four private fuzzer binary and completed-log
digests were verified during capture. These bounded runs are crash checks, not
proof over every response.

Reproduce the tracked checks from this source revision:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-0b2a9628/fuzz-runs.json \
  --comparison evidence/s03/udp-boundaries/requalification-0b2a9628/comparison.json
```

Raw captures, run logs and fuzzer binaries remain outside Git. Their recorded
digests and the pinned source inputs are in the comparison and fuzz records.

The candidate implementation and unsigned boundary qualification are complete
for this corpus. Independent compatibility review of the 29 differences and
S03 acceptance remain open. Q021's signed-response and transfer rerun remains
assigned to S07 and is outside MI-006's unsigned-response scope.
