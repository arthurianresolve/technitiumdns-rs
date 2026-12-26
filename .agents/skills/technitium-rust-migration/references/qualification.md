# Qualification checks

Use the relevant section for the requested claim. Bind each result to its case, tested source, build profile, features, target and observation method. Check whether later runtime or harness changes affect that result.

## Structural coverage

Read `technitiumdns-rs/Technitium-Rust-Decision-Coverage.md` and the matching rows of `Technitium-Rust-Decision-Scope.tsv`. The target is 100% MC/DC for critical project-owned condition occurrences in each declared release configuration. Include repeated operands, shared helpers and project-owned changes in vendored code.

1. Match each source decision to the compiled occurrence and its branch counters. Check the release binary, source digests and physical copies before reusing a mapping. Record unmapped spans, duplicate names, counterless functions, unsupported sites and infeasible cases with their disposition.
2. For a candidate pair, require two distinct passing cases at the same compiled decision. The target condition and outcome must both change. Hold other inputs fixed under the primary rule. Distinguish true, false, skipped and missing evaluations. A skipped value needs independent proof that it is pure, fixed and unchanged. Keep masking evidence separate.
3. Reconstruct the observations from retained profiles and check ordinary-build controls separately. Record proposed pairs, independently accepted pairs and open obligations. Reconcile shared occurrences across ledgers before totalling them. Each occurrence counts once as covered, uncovered, blocked or a reviewed gap. Only reviewed pairs earn coverage. Report percentages only for a complete, nonzero denominator in one configuration. Keep singleton and compound results separate.

Keep instrumented builds separate from locked MSRV verification. Evaluate `rust-MCDC` independently and keep it optional. Functional matches and truth tables alone confer no measured coverage.

## Performance qualification

Read the relevant workload plan, Q042 when applicable, and the linked collector and verifier. Identify the baseline, candidate, workload, threshold and required repetitions before measuring. Where a threshold is absent, report the measurement and leave the acceptance decision open.

Match host, CPU allocation, build settings, queue capacity, traffic mix, cache state and offered load. Isolate competing work or record its effect. Use paired schedules and retain each result, including misses and rejected trials. Measure the applicable latency percentiles, throughput, loss, CPU, peak memory and recovery. Profile allocations separately.

Check each threshold at its specified load. A throughput gain can coexist with a tail-latency or loss regression. If a tuning change also changes queue capacity, repeat with matched queues to isolate the effect. Identify adapter, daemon and deployment results explicitly and limit conclusions to the tested configurations.

## Review and acceptance

For each claim, identify the exact observations, comparator verdict, current-source qualification and unresolved requirements. A preliminary audit can identify defects and propose corrections. Record any independent decision with the reviewer, date, exact candidate, scope, disposition and supporting evidence. Recheck findings after corrections and identify decisions that require renewed review.

Keep deviation approval, question closure, accepted coverage pairs and slice acceptance distinct. A named reviewer or a passing checker alone supplies no approval. For a deviation, verify the intended Rust result, regression, original observation or explicit gap and applicable integrated rerun. For a slice, reconcile every exit criterion and link the reviewed acceptance record before changing the gate. Retain the historical scope when a later change reopens work.
