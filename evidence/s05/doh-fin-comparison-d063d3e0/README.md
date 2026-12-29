# DoH FIN after resource ownership changes

Eight fresh default-feature Rust processes at `d063d3e0` match the four
independently frozen original records across TLS 1.2/1.3, both default and
reusable explicit forwarding. [Comparison](comparison.json) checks 72 replies,
48 complete POSTs, 12 FIN commands and 24 silent warm reads. **Diagnostic
differences: zero.** Four original processes are retained evidence, not new
executions. The original manifest remains pinned before candidate work.

The body-failure EDE 0/13 correction remains effective after ownership and
Hickory cache-reporting changes. Failure, recovery, failed-key expiry and warm
cache phases preserve their independent expectations. Every fresh process
uses the same immutable ordinary Rust 1.99.1 daemon, with 12 freshly rebuilt
repository artifacts and its hash checked after each run. Both forwarding
and FIN now cover the same runtime source.

[Execution](execution.json) binds the source, artifact and observation digests.
The [qualification record](../../material-improvements/doh-fin-d063d3e0-qualification.json)
records reused workspace verification against identical runtime inputs and the
new 134-test release forwarding run. It also retains a controller bookkeeping
failure: a test-only pin commit changed HEAD after launch. All eight trials
had passed their per-run checks. The independent post-run audit checks both
commits' runtime equality, capture input digests, frozen originals and the
immutable binary; no workload trial is excluded.

The [earlier corrected cohort](../doh-fin-comparison-d6285f09/README.md) and
[original missing-EDE observations](../doh-fin-comparison-74dd6c9e/README.md)
are unchanged. The Q046 pair passes separately with 13 mappings, 46 candidate
controls and 14 original controls. Independent review remains pending.

```sh
python3 -B tools/reference/verify_doh_fin_comparison.py
```

Only synthetic normalized records and build/log digests are published. Raw
logs, keys and certificates remain outside Git. Native-route, H1, reset and
trust-reload original counterparts, other write/close boundaries, ECS/view
variants, client FIN, matched load, MC/DC and slice acceptance remain open.
No performance claim or compatibility-deviation approval is granted.
