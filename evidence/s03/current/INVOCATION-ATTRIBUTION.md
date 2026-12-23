# Repeated helper calls and bounded invocation attribution

Four shared helper sites now have source-bound candidate pairs in the
[shared ledger](shared-pairs.json). The same pinned `b83dc4c1` daemon and
1,132 retained application profiles supply the observations. No daemon
source, build input, application expectation or raw observation changed.
Three sites affect S03; the cache-address helper retains S05 ownership.
Independent review of the method and pairs remains pending.

## Why these observations identify an invocation

The earlier singleton rule required one function entry at each endpoint.
These helpers run more than once in an application case. Their counters
are now usable only when the source and observed totals jointly identify
every entry's selected guard:

1. The source census retains the complete function body, its signature and
   async flag, and complete `for`, `while` and `loop` regions. The selected
   guard and its compiled counter owner must belong to the declared
   synchronous function and lie outside
   repetitions, closures, async blocks, opaque macros and unparsed regions.
2. The exact compiled source span must name a single `Some(identifier)`
   pattern in one of the four reviewed helper locations. A slice, tuple,
   nested pattern or extra Boolean operand cannot inherit this rule.
3. If there are N function entries, the selected guard executes at most
   once per entry. Entry counts are checked independently against the raw
   function records and linked-counter layout. Its observed triple must be exactly `[N,0,N]` or
   `[0,N,N]`, with N positive. Thus every entry reached the guard and has
   the same verdict. The first actual function entry is an identifiable
   invocation; no ordering between different functions is inferred.
4. Both distinct passing application cases must satisfy these checks in
   both trials, with opposite target/decision verdicts. Mixed, missing,
   skipped or extra evaluations and trial disagreement invalidate the pair.

The selected decisions have one Option-presence condition. Their helpers,
callbacks and other source decisions retain separate obligations. An
aggregate with both outcomes cannot identify its first invocation and
receives no credit under this rule.

| Shared slot | Guard and source type | True endpoint | False endpoint | Per-trial triples |
| --- | --- | --- | --- | --- |
| `320.0` | `cache_lookup_address`, `Option<EcsOption>` | `S03-DEADLINE-TCP-EXPIRED` | `S03-MATRIX-PEER-V4` | `[2,0,2]` / `[0,2,2]` |
| `333.0` | `ecs_option`, `Option<&Edns>` | `S03-SECTIONS-DIAGNOSTIC-ONLY` | `S03-MATRIX-PEER-V4` | `[14,0,14]` / `[0,14,14]` |
| `372.0` | `discard_malformed_response_ede`, `Option<&mut Edns>` | `S03-SECTIONS-DIAGNOSTIC-ONLY` | `S03-MATRIX-PEER-V4` | `[2,0,2]` / `[0,2,2]` |
| `398.0` | `shape_recursive_response`, `Option<&mut Edns>` | `S03-SECTIONS-DIAGNOSTIC-ONLY` | `S03-MATRIX-PEER-V4` | `[2,0,2]` / `[0,2,2]` |

The value helper's signature declares `Option<EcsOption>`. `Datagram` wraps
Hickory `Message`; its `edns` field is declared as `Option<Edns>` in
[`message.rs`](../../../vendor/hickory-proto/src/op/message.rs#L121).
The three method guards borrow that field with `as_ref` or `as_mut`.
The source snapshot binds these definitions and their callers. This review
does not infer types or invocation bounds for other pattern sites.

## Compiler observer controls

The [control fixture](../../../tools/decision-coverage/source-inventory/fixtures/option_patterns.rs)
has separate value/reference `if let Some` and `let Some ... else` functions.
It runs five independently specified cases twice on both Rust 1.99.1 and
the daemon's exact `1.102.0-nightly (5b7b37aef)` compiler: 20 fresh processes.
Both builds use Rust 2024, optimization level 3 and 16 codegen units. Only
the nightly build adds `-Cinstrument-coverage -Zcoverage-options=condition`.

The [observer report](option-patterns.json) retains executable and tool
digests, compiler identities, exact source spans, compiled symbols and
branch indices. Some/None cases demonstrate counter polarity; three-call
homogeneous cases demonstrate entry totals. A mixed case retains two true
and one false observation per function and cannot support first-entry
attribution. Instrumented and ordinary results must match the independent
expected arithmetic outputs. Raw replay reproduced the report byte for byte.
These control executions earn no daemon coverage credit or qualification
approval. Tuple, slice, guarded and macro patterns remain outside this result.

## Verification and remaining gaps

On `d0b8d7a393fd44d01cbf71e765fdbbf1cd856c73` plus this increment, the combined
offline verifier passed all 748 tests. The source-inventory, source-crosswalk
and Option-observer raw replays reproduced their reports byte for byte.


The source inventory now retains 21,357 facts: the earlier 18,413 facts plus
2,008 complete function bodies and 936 repetition regions. All 17 Rust parser
controls, locked offline strict Clippy and formatting checks pass. The 72
focused Python source, observer, invocation, pair and crosswalk controls pass.
Controls also reject opaque control flow hidden inside a singleton source
node and JSON booleans substituted for integer process exit codes. They
also reject a mismatched `llvm-profdata` artifact, aliased ordinary and
instrumented builds, and substitution of a caller's function-entry counter.

The shared ledger now has 100 candidates and 672 open slots after the separate
[ordered listener proof](LISTENER-ITERATION.md) and [ECS retry pair](ECS-RETRY-PAIR.md), followed by the
[caller attribution](CORRELATION-CALLER.md). Eight slots have
both outcomes without a demonstrated pair; 92 have no linked counter.
The primary ledger retains 125 open slots and the separate S03 transport
supplement retains 28. Slice and nested patterns, source-only decisions,
unresolved build participation, the critical denominator and independent
review remain open. No reviewed exemption or full MC/DC acceptance is added.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_s03_source_syntax test_s03_source_crosswalk test_s03_option_patterns \
  test_s03_invocation_pairs test_s03_shared_pairs
python3 -B tools/decision-coverage/s03_option_patterns.py "$work"
python3 -B tools/decision-coverage/s03_option_patterns.py "$work" --replay
python3 -B tools/reference/verify_evidence.py
```

The observer capture creates a new work directory. Its raw profiles,
executables and per-process outcomes stay outside Git. Source, compiler,
counter-map or proof-rule changes require renewed evidence; an old
homogeneity result cannot be transferred to another compiled function copy.
