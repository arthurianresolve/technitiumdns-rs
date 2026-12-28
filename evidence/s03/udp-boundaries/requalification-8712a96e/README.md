# MI-006 current candidate requalification

This run binds the `S03-UDP-002` check to candidate
`8712a96ed13d5e62486d610c16c2f48db6b06434`. The [socket comparison](comparison.json)
records two fresh pinned Technitium processes and one Rust process over the
same 109 synthetic wire cases. The [fuzz record](fuzz-runs.json) binds both
fixed-seed runs to the current source, the public encoder target, both Cargo
lockfiles, seed corpus, Rust and native C/C++ toolchains, executable digests
and captured log digests.

The checked-in [`udp-budget.tsv`](../../../../fuzz/udp-budget.tsv) contains
109 named, independently rebuilt examples. TXT cases sit one byte below, at,
and one byte above the effective limit for absent EDNS and eight advertised
size/server-cap combinations. Additional cases exercise 511/512/513-byte
service replies for MX, SRV, SVCB and HTTPS, EDE removal, SOA and negative
authority preservation, complete multi-record answers, removable glue and
compressed-name retry sizing. The seed generator rejects any mismatch between
the frozen examples and the independent packet builder.

All 109 TCP responses matched the complete original response bytes in both
reference processes and Rust. Rust UDP replies stayed within the effective
budget in all cases. Eighty UDP replies matched the pinned original. The 27
EDE-priority and two no-EDNS glue differences are precisely named in the
comparison and remain pending independent compatibility review; they are not
counted as parity.

The MSRV run completed 10,000 executions with no target failure. The separate
nightly AddressSanitizer run completed 100,000 executions without a sanitizer
report. These bounded runs are crash checks, not proof over all DNS messages.
The raw capture logs and binaries remain outside Git under `.reference/`.

The current-source test and comparison checks are:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B fuzz/udp_budget_cases.py
python3 -B tools/reference/verify_udp_fuzz_run.py --report evidence/s03/udp-boundaries/requalification-8712a96e/fuzz-runs.json
```

Q021's unsigned S03 answer is current for this corpus. Its signed and transfer
rerun remains assigned to S07, which has no Rust transfer implementation yet.
S03 acceptance and independent review remain open.
