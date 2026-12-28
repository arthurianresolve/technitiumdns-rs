# MI-006 source-current candidate requalification

This `S03-UDP-002` run uses candidate
`78143bbec14ab664671726261031454e82540d96`. The [socket comparison](comparison.json)
records two fresh pinned Technitium processes and Rust over 109 named synthetic
wire cases. The [fuzz record](fuzz-runs.json) binds the run to the current
source commit, both Cargo lockfiles, all seed cases, the native compilers,
fuzzer executable digests and complete-run log digests.

The corpus includes one-byte-below, exact and one-byte-over limits; absent and
varied EDNS offers; 511/512/513-byte MX, SRV, SVCB and HTTPS responses; EDE
removal; SOA, NXDOMAIN and prior-TC authority data; complete multi-record
answers; removable glue; and compressed-name retry sizing. The frozen corpus
is independently rebuilt and checked before execution.

All 109 TCP responses matched complete bytes in both pinned original runs and
Rust. Rust UDP responses stayed within the negotiated payload size in all
109 cases. Eighty UDP responses matched the original byte-for-byte. The 27
EDE-priority and two no-EDNS glue differences are named in the comparison and
remain pending independent compatibility review.

The fixed-seed MSRV run completed 10,000 executions with no target failure.
The separate nightly AddressSanitizer run completed 100,000 executions with
no sanitizer report. These bounded runs are crash checks, not proof over every
possible DNS response. Raw process logs, fuzzer logs and executables remain
outside Git under `.reference/`.

Reproduce the tracked checks with:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp*.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py \
  --report evidence/s03/udp-boundaries/requalification-78143bbe/fuzz-runs.json
```

Q021's unsigned S03 answer is current for this corpus. Its signed-response
and transfer rerun remains assigned to S07, which has no Rust transfer
implementation yet. The 29 UDP differences, independent review and S03
acceptance remain open.
