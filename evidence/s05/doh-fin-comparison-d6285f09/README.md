# Corrected DoH response-body failure diagnostics

At `d6285f09`, eight fresh default-feature Rust processes match the four
independently frozen original records on the explicit TLS 1.2/1.3 FIN
schedule. [Comparison](comparison.json) checks 72 replies, 48 complete POSTs,
12 FIN commands and 24 silent warm reads. **Diagnostic differences: zero.**
Four original processes are retained evidence, not new executions. Their
manifest remains pinned to immutable commit `74dd6c9e`, before candidate work.

The original returns EDE 0 with
`Resolver exception for held.fin.example. A IN: Error while copying content to a stream.`
and EDE 13 with `held.fin.example. A IN`. Both Rust modes now return that same
pair. The [earlier cohort](../doh-fin-comparison-74dd6c9e/README.md) retains all
eight missing-EDE observations. At regression commit `4b6030c2`, one explicit
and one unpooled native FIN regression each failed on the empty EDE list.
Those failures and artifact identities are preserved in
[qualification](../doh-body-diagnostics-d6285f09.json).

The transport marks failures while reading HTTP response-body frames after
headers; setup, request writes, deadlines and DNS validation remain separate.
The error source chain is retained, and client diagnostics never format raw
Rust errors. Explicit and native renderers use one canonical EDE builder.
Native failure-cache hits retain the diagnostic kind. The original emits EDE
13 on the initial failed reply as well; this pair does not assert a cache hit.

The unpooled Hickory body marker preserves its prior transport classification,
connection-close retry predicate and metric label. All 27 FIN profiles still
check exactly one unpooled replay followed by timely failure on the second
FIN; managed routes fail without replay. All 75 DoH schedules pass. The new
phase-marker guard rejects ordinary H2 errors, spoofed error text, timeouts and
invalid-data errors. The Rust 1.99.1 locked offline workspace passes 1,292
tests with zero failures and 16 ignores; formatting, build and Clippy pass.
The standalone default-feature daemon used for capture is retained outside
Git and hashed after each process. These are new executions at `d6285f09`.

Two fresh Q046 captures requalify the affected resource paths, matching all
13 fields and rejecting 43 candidate controls. The previous pair was archived.
Raw captures, logs, keys and certificates remain outside Git. Only reviewed
synthetic normalized records and log digests are published.

```sh
python3 -B tools/reference/verify_doh_fin_comparison.py
python3 -B -m unittest discover -s tools/reference -p test_verify_doh_fin_comparison.py
python3 -B tools/reference/verify_q046_current.py
```

[Execution](execution.json) pins inputs, original/candidate artifacts and every
normalized record. The original explicit-route diagnostic omission is corrected
in this measured profile; Q033 remains open. Native-route FIN, H1, reset and
trust-reload original counterparts, other write/close boundaries, ECS/cross-view
variants, client FIN (MI-009), matched load, MC/DC, independent review and slice
acceptance remain open. No new compatibility exception or count-difference
approval is claimed. Historical unlogged receive outcomes remain unclassified.
