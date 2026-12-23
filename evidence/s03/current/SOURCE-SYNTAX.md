# Pre-cfg source syntax and retained compiler inputs

The [v2 pattern structure](PATTERN-STRUCTURE.md) adds ordered structural trees
for all 1,777 condition and match patterns, containing 3,965 source nodes.
All 21,357 prior facts and their identities remain unchanged. The trees retain
syntax and exact fragments; typed refutability and compiled checks remain open.

The [source syntax report](source-syntax.json) parses all 157 project Rust
files in the [release source census](release-source-files.tsv) at runtime
commit `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`. The isolated
[parser and controls](../../../tools/decision-coverage/source-inventory/README.md)
run on Rust 1.99.1. No daemon source, dependency, compiler option or measured
runtime executable changed.

The report retains 21,357 source facts, including 2,010 function signatures,
1,489 if conditions, 84 while conditions, 146 match guards, 124 explicit
Boolean returns, 356 standalone Boolean computations, 44 unresolved negations,
1,136 propagation tokens, 1,489 closures, 536 condition patterns and 5,933 opaque macros. These counts
include test and cfg-controlled syntax. They are not critical decisions,
condition occurrences, active build counts or a coverage denominator.

Every fact has a kind, source-bound byte range, one-based byte coordinates,
snippet digest and identity tied to the exact file snapshot. Boolean trees
retain ordered operands, grouping and negation. Repeated operands at different
locations remain separate. Both `?` tokens in `await??` remain visible.
The parser avoids treating conditional-looking comments and strings as code.

Patterns, macro expansion, attributes/cfg selection, inferred closure and
return types, callee ownership, generated state machines and conditional-method
semantics remain unresolved. Complete function-body and repetition regions now support the separate
[invocation-attribution review](INVOCATION-ATTRIBUTION.md): 2,008 bodies retain
their exact signatures and async flags, and 936 regions retain full loop
headers and bodies. These are source-containment facts, with no automatic
invocation, type, cfg or criticality approval.

Function signatures without an explicit `bool`
return are retained for type review; they are not classified as non-Boolean.
Standalone `!` expressions also require type review because Rust can overload
negation. An enclosing branch supplies no automatic credit for a returned
Boolean, callback, pattern or propagated exit.

## Retained dep-info is a separate observation

The retained `tdnsd.d` target matches the pinned executable path and names
70 project Rust inputs. All 65 LLVM-emitted project files are in that list.
Five listed source inputs have no LLVM file record:

* `crates/tdns-config/src/lib.rs`
* `crates/tdns-transport/src/lib.rs`
* `crates/tdns-wire/src/lib.rs`
* `crates/tdns-wire/src/private_rdata.rs`
* `crates/tdns-wire/src/standalone.rs`

The report records the dep-info digest and normalized relative input list.
The original build was not independently recreated in this pass. Its missing
Cargo fingerprints prevent a fresh-cache attribution claim from the retained
file alone. This build reproduction gap remains explicit. Absence from the
retained list does not authorize an exclusion, and the parser still processes
every tracked project Rust file.

## Verification and next gate

The Rust controls exercise the constructs and byte-position behavior used by
the collector. The offline verifier checks source hashes, occurrence identity
and ordering, exact byte/line coordinates, snippet digests, tree shape and
operand order, file-universe completeness, and the emitted-file/input boundary.
It rejects promotion of unresolved constructs to supported/covered status.
Independent tool review and source responsibility classification remain open.

The complete-body/repetition increment on
`d0b8d7a393fd44d01cbf71e765fdbbf1cd856c73` plus these changes passed all 17
Rust parser controls, strict locked offline Clippy, formatting, 72 focused
Python controls and all 748 combined offline tests. Source capture and replay
reproduced the 21,357-fact report byte for byte.

The initial source inventory passed all 620 offline evidence tests on
`c37941f815852da8c4c5acfcfcde5c68c82f6d78` plus that increment. The subsequent
pattern-range and [source crosswalk](SOURCE-CROSSWALK.md) increment passed 14
Rust parser controls and 25 Python source-inventory/crosswalk controls.
Capture/replay reproduces both reports byte for byte. The isolated parser
also passes locked, offline Clippy with warnings denied and its formatting
check on Rust 1.99.1.

```sh
python3 -B tools/decision-coverage/s03_source_syntax.py \
  .reference/nightly/release/tdnsd .reference/source-syntax
python3 -B tools/decision-coverage/s03_source_syntax.py \
  .reference/nightly/release/tdnsd .reference/source-syntax --replay
python3 -B tools/reference/verify_current_transport.py
```

The capture/replay commands build and run the isolated parser's controls.
The last command checks committed evidence offline without the parser or
nightly compiler. Keep raw dep-info, build logs, tool binaries and target
directories outside Git.

The [source crosswalk](SOURCE-CROSSWALK.md) now relates all 2,108 LLVM source
spans to exact syntax nodes, exact unsupported patterns or opaque macros.
Next, reconcile cfg/build participation and the responsibility reviews. Inspect
macro-generated and typed Boolean decisions separately. Classify unmatched
sites explicitly, then obtain actual per-case observations and independence
proofs. This source report grants no runtime observation, condition pair,
exclusion or release percentage.
