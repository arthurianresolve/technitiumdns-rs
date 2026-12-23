# Source-bound nested Boolean decisions

The [Boolean evaluator](../../../tools/reference/s03_boolean.py) binds every
primitive to its exact compiled source range and one source-expression fact.
It retains binary AND/OR order, parentheses, compound negation, repeated
source occurrences and scalar unary wrappers. The same source binding now
checks the 41 existing flat compound candidates and nineteen additional nested
candidates in the [shared ledger](shared-pairs.json).

The [CLI suite](CLI.md) now measures 54 configurations on the pinned
`b83dc4c1` executable and the packaged MSRV daemon, twice on each build.
Eleven added configurations isolate the individual legacy options, the
forwarding alternative for resolver limits and ingress without a DNS listener.
The earlier 43-case capture remains in the private archive. Its common inputs
retain the same independently prescribed outcomes. No daemon source, compiler
option or build input changed. Fourteen nested candidates affect S03 scopes;
five retain their S05 admission scope. All remain pending independent review.

| Target slot | Source decision | Passing case endpoints | Observed traces |
| --- | --- | --- | --- |
| `610.0` | Native/legacy isolation, native-mode predicate | `udp-peer` → `native/legacy-peer` | `F-----------` → `TFT---------` |
| `612.0` | Native/legacy isolation, legacy UDP presence | `native/resolver` → `native/legacy-peer` | `TFFFFFFFFFFF` → `TFT---------` |
| `611.0`, `614.0`–`621.0` | Native/legacy isolation, each other independently reachable legacy option | `native/resolver` → matching `native/legacy-*` | Each target changes from F to T; the OR skips only subsequent predicates. The ledger retains all nine exact traces. |
| `626.0` | Resolver-limit dependency, active-limit presence | `base` → `limits/active-missing` | `TFFF--` → `TT--TT` |
| `627.0` | Resolver-limit dependency, waiter-limit presence | `base` → `limits/waiters-missing` | `TFFF--` → `TFT-TT` |
| `628.0` | Resolver-limit dependency, cache-limit presence | `base` → `limits/cache-missing` | `TFFF--` → `TFFTTT` |
| `629.0` | Resolver-limit dependency, UDP absence | `limits/active-udp` → `limits/active-missing` | `TT--F-` → `TT--TT` |
| `630.0` | Resolver-limit dependency, forwarding absence | `limits/active-forwarding` → `limits/active-missing` | `TT--TF` → `TT--TT` |
| `631.0` | Ingress-limit dependency, timeout presence | `no-listener` → `timeout/no-listener` | `FF-` → `T-T` |
| `632.0` | Ingress-limit dependency, slot-limit presence | `no-listener` → `slots/no-listener` | `FF-` → `FTT` |
| `633.0` | Ingress-limit dependency, listener absence | `timeout/ready` → `timeout/no-listener` | `T-F` → `T-T` |

All case identities retain the `S03-CLI-` prefix and the existing uppercase
key normalization. Each endpoint passes its independently prescribed process
outcome in both instrumented and packaged builds, twice per build. Every
evaluated target and non-target predicate has exactly one observed evaluation
and one function entry in both trials. A skipped predicate must have the
actual `[0,0,1]` observation; a missing record cannot substitute for it.

The native decision at [main.rs:310](../../../crates/tdnsd/src/main.rs#L310)
is an AND around an eleven-term OR. Both `610.0` endpoints retain the same UDP
peer and omit every other legacy option. The `612.0` endpoints retain native
resolver mode and differ only in UDP-peer presence. Every skipped legacy
option's presence value is fixed by the independent argument definitions.

The resolver-limit decision at [main.rs:336](../../../crates/tdnsd/src/main.rs#L336)
contains a negated native-mode predicate, three limit-presence alternatives
and two peer-absence checks. The selected commands remain non-native and
preserve every non-target optional argument. The listener decision at
[main.rs:358](../../../crates/tdnsd/src/main.rs#L358) retains the same timeout
and absent slot limit while varying listener presence.

## Source model and verification

Each nested pair stores the exact `source_fact`, a `source_formula` with
ordered source-node paths, and its complete ordered primitive list. AND and
OR retain two children. Parentheses and compound negation retain one child.
Repeated source occurrences require distinct slot bindings even when their
text is identical.

A scalar predicate counter observes the entire compiled range. Its
`syntax_ops` retains unary wrappers such as `!native_mode`. Evaluation uses
that observed predicate value without inferring the bare operand's type or
polarity. Negation around a compound instead evaluates its complete Boolean
subtree. An enclosing composite counter cannot replace the inner conditions.

The binder rejects unbound, extra or reordered primitives; mixed function
copies; duplicate compiled ranges; ambiguous or opaque syntax; and unsupported
patterns. The flat record format is restricted to a single AND/OR operator
family. A nested decision must retain its source formula explicitly.
The verifier rederives that formula from the validated source census and
crosswalk before checking trace, target effect and outcome. Complete values
must differ only at the target, whose actual evaluation and decision outcome
both change. Pure fixed-input evidence supports each skipped completion.
The nineteen CLI recipes additionally derive every completion value from the
declared fixture options and listener mode. Changes to a skipped ECS option,
native selection, limit presence or listener configuration therefore invalidate
a stale completion even when the changed predicate remains unevaluated.
This input check is independent of Rust output and counter values.
It consumes value-taking options by position, so a path resembling an option
name cannot invent another configured input. Unknown options, duplicates and
missing values require explicit qualification rather than a guessed value.

Eleven evaluator controls include independent eight-row truth/skip tables
for `a && (b || c)`, `(a && b) || c` and `!(a && b) || c`; scalar negation;
repeated occurrences; and invalid bindings, shapes, completions and aliases.
Pair/source mutation controls reject invented skips, missing entries, changing
non-targets, skipped targets, reassigned source formulas and erased negation.
All 74 focused evaluator/CLI/measurement/pair/source controls pass. Mutation
controls also reject fixture changes that contradict a skipped completion.
A later-guard control supplies a valid fixed-input truth-table pair for slot
`625.0`, but requires rejection because the native case actually exits at
the preceding guard. Function entry cannot substitute for target evaluation.
On `aac1664dc9d0c29eaf88a2560e26a4a8a12b94d0` plus this increment, all 716
offline evidence tests pass. The expanded CLI capture and byte-for-byte raw
replay pass; all 1,132 shared profiles were replayed against the pinned
executable. The runtime Rust source and root build inputs remain unchanged.

## Reproduction and limits

```sh
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_s03_boolean test_s03_cli test_s03_shared_measurements \
  test_s03_shared_pairs test_s03_source_crosswalk
python3 -B tools/decision-coverage/s03_source_crosswalk.py \
  evidence/s03/current/source-crosswalk.json --replay
python3 -B tools/reference/verify_current_transport.py
python3 -B tools/reference/verify_evidence.py
```

For code changes, regenerate the source crosswalk before the shared pair
ledger: the latter now pins both source reports and the evaluator. Then
refresh the aggregate evidence pin. Raw replay is required when the measured
inputs or observer change. The expanded suite has 108 CLI profiles; the
shared measurement report replays all 1,132 retained profiles.

Two coupled CLI conditions remain visible. Slot `613.0` asks whether a CA
path is present after the earlier CA/forwarding dependency check has passed.
A CA path requires forwarding to be present, but that preceding OR operand
then skips the CA test in the native/legacy guard. Slot `625.0` can be false
only in native mode; any supplied legacy limit is rejected by the earlier
native/legacy guard before this resolver-limit guard. These source constraints
explain why the new cases cannot supply unique-cause pairs for those slots.
They are proposals for independent review, carry no exclusion credit and
retain their measured gap classifications.

| Source formula | Primitive slots | Candidate pairs | Source-constrained gaps pending review |
| --- | ---: | ---: | --- |
| Native/legacy isolation | 12 | 11 | `613.0` |
| Resolver-limit dependency | 6 | 5 | `625.0` |
| Ingress-limit dependency | 3 | 3 | None |

Source-only decisions, cfg/build participation, macro expansion, callee/type
ownership, pattern observers and the complete critical denominator retain
their existing review gaps. This evaluator supplies no exclusion or approval.
The shared ledger has 100 candidates and 672 open slots after the separate
[invocation-attribution increment](INVOCATION-ATTRIBUTION.md) and
[ordered listener proof](LISTENER-ITERATION.md) and [ECS retry pair](ECS-RETRY-PAIR.md), followed by the
[caller attribution](CORRELATION-CALLER.md). The primary ledger
still has 125 open slots; the S03 transport supplement has 28. S03 acceptance
remains open.
