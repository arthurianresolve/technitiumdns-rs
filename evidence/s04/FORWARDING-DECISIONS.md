# S04 forwarding decisions

The pinned Advanced Forwarding app produced 14 matching observations in
processes 611648 and 611661. A fresh pair, 612371 and 612384, reproduced the
comparison byte for byte. The reference comparator rejected a replacement
of the first equal exact rule's target and reuse of a process. The cases
hold the question, client network and RD fixed and vary the rule list or
the local-zone response. The Rust MSRV replay exercises every row through
configuration import and dispatch. Its authority and resolver are
controlled observers. [Inputs](forwarding-route-decisions-inputs.json) · [Reference](forwarding-route-decisions-reference.json)

The optional collector ran one observed request per process against
`2b9e40e` on x86-64 Linux, using Rust `nightly-2026-11-09` and LLVM 23.1.5.
It reproduced the eight observed paths, four eligible pairs and eight
rejected controls from `1d40b29`. Replay of the retained profiles
reproduced the report byte for byte. The numbered cases and ordered
condition occurrences are scoped to the two compiled decisions in this
test configuration. [Measured decisions and controls](forwarding-decisions.json)

| Decision | Condition | Eligible cases |
| --- | --- | --- |
| Route suppression | Local authority serves a catch-all query | `S04-ROUTE-001` and `S04-ROUTE-002` |
| Rule precedence | The contender has a longer matched pattern | `S04-ROUTE-005` and `S04-ROUTE-006` |
| Rule precedence | The pattern lengths are equal | `S04-ROUTE-006` and `S04-ROUTE-007` |
| Rule precedence | The previous pattern was a wildcard suffix | `S04-ROUTE-007` and `S04-ROUTE-008` |

The precedence pairs use the configured ASCII patterns as independent
evidence for the values of skipped pure length and prefix comparisons.
The profiles retain each skip. Resolver handoff verifies the winning rule
and target separately. The authority pair changes the fixture's zone
response while the two other conditions evaluate to the same values.

The empty-target and catch-all conditions in the suppression expression
remain open for independence evidence. Their test paths skip the authority
callback. The collector leaves its potential result unknown when skipped.
Group selection, the full forwarding path and the other S04 decision areas
remain outside these two measured expressions. S06 still requires replay
with native authority. [Decision protocol](../../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md#evidence-for-one-pair)

```sh
tools/reference/capture_forwarding.sh --route-decisions
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline s04_route_decisions_match_reference
python3 tools/decision-coverage/s04_forwarding.py
```

Keep the printed run directory for replay with `--replay`. It contains the
binary and raw profiles, which stay outside Git.

## Indexed selection follow-up

The original precedence report above measures the scan in `forwarding.rs` at
`2b9e40e`. The default group rule path now uses `RuleIndex::choose_rule` in
`forwarding/index.rs`. The collector follows that compiled occurrence for
precedence and still follows `ForwardingPolicy::select` for route suppression.

On source `256c287def0f711d7319410c91d32c4d10780a75`, Rust 1.99.1
passed the eight `S04-ROUTE-001` through `008` application cases against the
unchanged pinned reference. The separate `nightly-2026-11-09` run observed
eight single-case profiles, four eligible independence pairs and eight rejected
controls. [Indexed decision report](forwarding-index-decisions.json) has SHA-256
`aaa63782ffbc4706bd25e7abb04db9d7e13d04a71057ce182734221d1ba0ca52`.
The report binds the compiled coordinates, both Rust source files, fixtures,
collector, lockfile, compiler and binary. The ignored `.reference/s04-forwarding.*`
run retains its binary and case profiles. The offline evidence verifier checks
the published report and its input digests.

The two unpaired suppression conditions, other forwarding decisions and the
release decision denominator remain open. S05 still owns the integrated
indexed forwarding replay against real resolver and authority paths.
