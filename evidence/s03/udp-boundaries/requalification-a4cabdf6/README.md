# MI-006 source-current candidate requalification

This `S03-UDP-002` record binds the public response encoder and its generated
fuzz corpus to candidate `a4cabdf668569c15fc149242db9ecc8e3397b9c4`. Two fresh
pinned Technitium processes and one Rust process replayed the same 109 named
synthetic boundary responses over UDP and TCP. The [schema 2 comparison](comparison.json)
binds the source inventory, runtime trees, reference assemblies, process IDs
and executable digests.

All 109 TCP responses matched complete bytes. Every Rust UDP response stayed
within its negotiated budget, and 80 matched the pinned original byte-for-byte.
The 27 EDE-priority and two no-EDNS glue differences are separately named in
the comparison and remain pending independent compatibility review; they are
not counted as parity.

The fuzz corpus also contains three minimized synthetic SVCB/HTTPS responses
retained from public-encoder fuzzing. Their compressed full responses fit the
512-byte budget, and the transport regression verifies byte-for-byte
preservation of the answer and all glue records. These three inputs are fuzz
seeds, not extra pinned-original socket cases. The campaign therefore covers
109 boundary seeds plus three retained regression seeds.

The [fuzz record](fuzz-runs.json) binds the two Cargo lockfiles, all 112
generated seed files, candidate/runtime source, toolchain and native compiler
identities, executable digests and complete-run log digests. The Rust 1.99.1
run completed 10,000 executions with no target failure. A separate pinned
nightly AddressSanitizer run completed 100,000 executions without a sanitizer
report. These bounded crash checks do not prove correctness over every DNS
response.

Reproduce the tracked checks from a clean checkout at the recorded source:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-a4cabdf6/fuzz-runs.json \
  --comparison evidence/s03/udp-boundaries/requalification-a4cabdf6/comparison.json
```

The verifier accepts `--artifact LABEL=PATH` for all four locally retained
binary and completed-log files; raw captures, run logs and fuzzer binaries
remain outside Git. Q021's unsigned S03 answer is current for this corpus.
The signed-response and transfer rerun remains assigned to S07. The 29 UDP
differences, independent review and S03 acceptance remain open.
