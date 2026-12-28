# MI-006 candidate requalification at 32c54850

This `S03-UDP-002` replay binds the public response encoder to candidate
`32c54850f895853cfb0eb3c15c54a74017d6d552`. Two fresh pinned Technitium
processes and one Rust process replayed the same 109 named synthetic responses
over UDP and TCP. The [comparison](comparison.json) binds the relevant source
files, runtime trees, reference assemblies, process IDs and executable digests.

All 109 TCP responses matched complete bytes, and all Rust UDP replies stayed
within their effective negotiated budget. Eighty UDP replies matched the
original byte-for-byte. The 27 EDE-priority and two no-EDNS glue differences
remain named compatibility decisions pending independent review; they are not
counted as parity.

The [fuzz record](fuzz-runs.json) binds both Cargo lockfiles, all 109 seeds,
the candidate source and runtime trees, Rust and native compiler identities,
and the fuzzer executable and complete-run log digests. The Rust 1.99.1 run
completed 10,000 executions with no target failure. The separate pinned nightly
AddressSanitizer run completed 100,000 executions without a sanitizer report.
These are bounded crash checks, not proof over every DNS response. The run
logs, fuzzer binaries and raw socket captures remain outside Git under the
local `.reference` directory or the temporary build volume.

Reproduce the tracked checks with:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp*.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py
```

The build used one job, disabled incremental compilation and omitted release
debug information. AddressSanitizer build output was directed to a temporary
external target directory to fit the constrained workspace filesystem; the
path is intentionally not recorded. Artifact checks can include the four
private binary and log paths with `--artifact LABEL=PATH`.

Q021's unsigned S03 answer is current for this corpus. Its signed-response and
transfer rerun remains assigned to S07. The 29 UDP differences, independent
review and S03 acceptance remain open.
