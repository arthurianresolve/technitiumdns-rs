# Quiescence physical-copy reconciliation

Case: `S01-RESOURCE-001/quiescence-copies` (S03 instrumentation attribution).

The two physical blocks require separate attribution, not merged counters or a
runtime change. Both represent `ConnectionBudgetSnapshot::quiescent`, but the
pinned optimized executable emits independently executed copies:

| Physical record | First counter | Observed caller path |
| --- | --- | --- |
| 13966 | 26826 | Explicit-forwarder resource reporting |
| 16588 | 32074 | Native-resolver resource reporting |

These IDs apply only to executable SHA-256
`17f471c5764060613e14bc0c88e0c4bcaeb47c85ab61c2d0e90110a5d38e8841`.
The shared CFG hash is `0x8b0942d55c1976ff`; matching symbols and CFGs do
not justify transferring observations between the blocks.

[The pinned report](quiescence-copies.json) records 48 fresh daemon processes:
12 profiles, two reversed schedules, and ordinary/instrumented controls.
Each mode (unconfigured, native, explicit) tests disabled reporting with one
SIGUSR1, and enabled reporting with zero, one and two SIGUSR1 signals.
All upstream observers were positively controlled; all measured upstream packet
counts were zero. Ordinary and instrumented resource observations matched.
The producer was committed at `791de32c` before capture; build/source identity
and raw-file digests are recorded separately in the report.

Enabled idle native/explicit reporting produces 2, 3 or 4 entries in its own
block's six counters, with five branch pairs `[entries, 0]`. Shutdown checks
quiescence once and formats the final resource report once; each SIGUSR1 adds
one report-formatting call. The other block remains zero. Disabled reporting
and unconfigured resolver controls leave both blocks zero.

The producer parses each raw profile separately and cross-checks both physical
vectors with `llvm-profdata show --counts`. Raw observations remain local in
`.reference/current-quiescence-copies-verified`; only synthetic projections and
digests are committed. The initial attempt in `.reference/current-quiescence-copies`
was excluded because the LLVM text check expected decimal rather than hexadecimal
CFG formatting. No rows from that attempt were reused.

Verification:

```sh
python3 -B tools/reference/verify_quiescence_copies.py
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_quiescence_copies.py
```

Mutation checks reject swapped or merged copies, missing processes or mode
measurements, reused process identities, counters claimed by the ordinary
binary, changed source/image bindings and an unmeasured zero.

This reconciles idle path attribution only. It grants **zero accepted MC/DC
pairs**, does not exercise false predicate combinations, and remains pending
independent review. The original mapping dispositions retain their metadata-only
scope; this companion supplies additional execution evidence without changing
historical findings or slice acceptance.
