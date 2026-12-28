# MI-006 UDP boundary replay

The [paired replay at `1ae0e49c`](requalification-1ae0e49c/README.md) repeats
the socket comparison and 110,000 fuzz executions with all 114 seeds.
The original observations and later runs below retain their own source pins.

## Initial comparison

This replay implements the MI-006 recommendation for `S03-UDP-002`. The
candidate at `26504c2d3c0c852b87a98d08db473a23f0f8100a` was exercised through
the public encoder and real loopback UDP and TCP sockets. A fixed synthetic
corpus covers 109 wire cases, including exact and one-byte-over budgets,
absent and varied EDNS offers, compressed names, whole RRsets, EDE, service
glue, SOA authority data, NXDOMAIN and an already-set TC bit.

Two fresh pinned Technitium processes ran the same corpus. The report binds
the observations to the three pinned assemblies, Rust 1.99.1, the candidate
source inputs and both executable digests. Every TCP response matched the
fixture bytes exactly in both original runs and Rust: 109 of 109. Rust UDP
replies stayed within the negotiated budget in every case. Eighty UDP replies
also matched byte-for-byte. The remaining 29 are explicit compatibility
decisions, not unclassified failures:

| Cases | Pinned original | Rust candidate | Disposition |
| --- | --- | --- | --- |
| 27 EDE boundary cases: six per MX, SRV, SVCB and HTTPS, plus SOA marker, NXDOMAIN and prior-TC cases | In several cases the original removes service glue before considering EDE; in others it returns a 35-byte minimal TC reply after the retry still exceeds the limit. | The public encoder drops EDE first, sets or preserves TC, and retains complete answer and authority data when the remaining wire image fits. | Intentional EDE-priority and whole-record preservation policy. EDE is supplemental diagnostic data under RFC 8914. Pending independent compatibility review. |
| `compressed-retry-511` and `compressed-retry-512` | With no client EDNS, the original's glue-removal retry retains the additionals and falls back to a 55-byte minimal TC response. | Rust removes glue and returns the complete MX answer and authority section at 511 or 512 bytes, with no OPT and TC clear. | Intentional correction of the no-EDNS glue retry behavior. Pending independent compatibility review. |

The exact per-case lengths and TC values, source pins, process IDs, and framed
wire digests are in [`comparison.json`](comparison.json). The synthetic input
corpus is [`fuzz/udp-budget.tsv`](../../../fuzz/udp-budget.tsv); the independent
fixture builder and the overrun, missing-case, ordering, TC and TCP corruption
controls are under `tools/reference/`.

The socket regression `s03_udp_002_public_fuzz_corpus_over_both_sockets`
compares each UDP reply with the frozen independent oracle and each TCP retry
with the complete input response. It includes focused semantic assertions for
EDE removal and the no-EDNS compressed glue retries. The public encoder also
completed 10,000 fixed-seed MSRV fuzz executions and 100,000 AddressSanitizer
executions without a crash or sanitizer report at the recorded candidate
revision. The [fuzz run record](fuzz-runs-26504c2d.json) binds the source inputs,
toolchains, corpus and executable digests. These bounded fuzz results
supplement the case replay; they are not exhaustive proof over all inputs.

Reproduce the tracked comparison and focused checks with:

```sh
python3 -B tools/reference/verify_udp_fuzz_run.py
python3 -B -m unittest discover -s tools/reference -p 'test_udp_boundaries.py'
python3 -B -m unittest discover -s tools/reference -p 'test_udp_fuzz_run.py'
python3 -B fuzz/udp_budget_cases.py
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget
```

Q021's S03 answer is current for this unsigned corpus and for the two signed
fixtures at three UDP budgets recorded in the latest paired replay. Transfer
coverage and any broader signed Q021 schedule remain assigned to S07. S03
acceptance and independent review remain open. The two compatibility decisions are recorded in the
[deviation register](../../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).

## Current candidate requalification

The [source-bound schema 2 requalification at `a4cabdf6`](requalification-a4cabdf6/README.md)
repeats the 109-case two-original/Rust socket schedule and both bounded fuzz
campaigns against that candidate. It includes the three retained SVCB/HTTPS
compression regression seeds in both fuzz runs and binds the workspace and
fuzz lockfiles, seed corpus, comparison sources, native compiler, executable
and completed-run log digests. Results are 109/109 exact TCP responses, 80/109
exact UDP responses, and the same 27 EDE-priority plus two no-EDNS glue
differences. The 112-seed fuzz corpus completed 10,000 MSRV and 100,000
AddressSanitizer executions, and all four private binary/log digests verified.
Independent compatibility review, S03 acceptance and the separate S07
signed/transfer Q021 follow-up remain open.

The newer [source-current requalification at `d023ef45`](requalification-d023ef45/README.md)
repeats that unsigned schedule, adds six paired signed DNSKEY/A response
boundaries, and refreshes the 114-seed fuzz campaign at the same candidate.
All six signed UDP and TCP results match across the two pinned originals, Rust
and the fixture oracle. The 109 unsigned TCP responses match; 80 unsigned UDP
responses match, with the same 27 EDE-priority and two no-EDNS glue differences.
Independent compatibility review and S03 acceptance remain open; S07 transfer
coverage and broader signed Q021 cases remain assigned to that slice. The
[earlier `e982e839` run](requalification-e982e839/README.md) and
[`0b2a9628` run](requalification-0b2a9628/README.md) remain historical.

[`78143bbe` comparison](requalification-78143bbe/README.md) and
[`8712a96e` run](requalification-8712a96e/README.md) remain retained as
historical source-bound candidate records.
