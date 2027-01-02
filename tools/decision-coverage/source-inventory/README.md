# Isolated Rust syntax inventory

This development tool parses Rust source before cfg selection and macro
expansion. It retains source facts and unresolved constructs for the S03
critical-decision review. It does not instrument the daemon, observe a runtime
decision, assign criticality or establish a coverage denominator.

It is a standalone workspace using Rust 2024 and MSRV 1.99.1. Its manifest
and lockfile are independent of the daemon and required CI. Invoke the
[collector](../s03_source_syntax.py) to build and test it before capture.

```sh
CARGO_TARGET_DIR=.reference/source-inventory-target \
  cargo +1.99.1 test --manifest-path tools/decision-coverage/source-inventory/Cargo.toml --locked --offline
CARGO_TARGET_DIR=.reference/source-inventory-target \
  cargo +1.99.1 clippy --manifest-path tools/decision-coverage/source-inventory/Cargo.toml --all-targets --locked --offline -- -D warnings
```

## Intended use and limits

The v2 output adds structural trees for condition and match patterns. The
separate `pattern.rs` module retains ordered parts, exact token/type/guard
fragments, delimiters and opaque forms. Identifiers remain ambiguous between
bindings, constants and unit variants; constructor spelling does not resolve
its type or refutability. Structural nodes are not compiled conditions or a
coverage denominator. See the [pattern review](../../../evidence/s03/current/PATTERN-STRUCTURE.md).

The parser records function signatures, complete bodies with async identity,
complete repetition regions, explicit Boolean returns, comparisons,
logical trees, negations, if/while conditions, exact condition-pattern ranges, let-else statements, match
patterns and guards, loops, exits, propagation tokens, selected conditional
method calls, closures, async blocks, macros and attributes. It also parses
Rust expression arguments in unqualified `format!` invocations while leaving
the format string and macro expansion unresolved. Other macro token languages
remain opaque. A returned
Boolean tree retains the order, negation, grouping and distinct spans of
repeated operands. Logical computations inside an opaque call argument
remain separate from the caller's condition.

These are syntax facts. Function return aliases, inferred closure types,
overloaded negation, callee identity, cfg participation, generated code and
macro expansion remain unresolved. A method name is only a review lead;
the selected-name list does not identify every semantically conditional call.
An attribute or macro can introduce decisions that are absent from this tree.
Unparsed expressions/items are retained when Syn exposes them; a parse failure
rejects capture rather than producing an empty inventory.

The 26 engineering controls cover nested short-circuiting, repeated operands,
negation, explicit Boolean returns, call-argument logic, match guards, let
chains and let-else (including their distinct exact pattern ranges), both exits in `await??`, nested comments/raw strings,
opaque non-format macros, Rust expressions passed to `format!`, cfg markers, typed versus inferred closure returns, async and
nested function return boundaries, iteration, invalid syntax, and UTF-8 byte
positions with CRLF, BOM and shebang prefixes. Complete callable and
repetition-region controls distinguish trait declarations from bodies,
async functions, nested callables and conditions inside loops. They do not establish tool
qualification or complete Rust language support. Independent review remains
pending.

## Dependencies and maintenance

| Direct dependency | Exact version | Selected use | Declared MSRV | Licence |
| --- | --- | --- | --- | --- |
| Syn | 3.0.6 | Full parsing, printing-backed spans and syntax visitor | 1.71 | MIT OR Apache-2.0 |
| proc-macro2 | 1.0.107 | Source byte ranges outside a procedural macro | 1.71 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | Deterministic source-fact JSON | 1.71 | MIT OR Apache-2.0 |

Versions, checksums and licences were checked against the locally available
registry manifests and the daemon lockfile. All 11 registry lock entries use
versions and checksums already present in the daemon lockfile. The observed
normal/build graph has nine active registry packages: the three direct
dependencies plus quote 1.0.47, unicode-ident 1.0.26, itoa 1.0.18, memchr 2.8.3,
serde_core 1.0.230 and zmij 1.0.23. Serde and serde_derive lock entries alone
do not establish active use. The daemon dependency graph was not changed.

`cargo-audit 0.23.0` checked this lockfile against cached RustSec commit
`29d9e4e844651b31bd6068413007e75158cdb6e4` using `--no-fetch --no-yanked`:
zero listed vulnerabilities and no warnings. This is a bounded advisory
snapshot; registry yanking and later advisories were not checked. A successful
audit is not a defect-freedom or intended-use approval.

Upstream documentation supplies the parser/visitor APIs and the span-location
contract. Local controls test the behavior used here. No upstream maintenance
or support lifetime is guaranteed. Recheck advisories and licence notices and
rerun the controls whenever dependencies, compiler, syntax assumptions or
source normalization change. Preserve copyright and licence texts when
distributing a tool binary. This executable is not part of daemon packaging.

Replacement requires reproducing the source facts and reviewing changed
occurrences and unsupported constructs. Retiring the parser must retain its
versioned evidence, source inputs and replacement mapping; it cannot retire
open critical decisions by deleting their records.

## Retained executable identity

The refresh collector binds the parser executable digest into `build.json` and
the inventory report. The S03 capture artifact retains that exact executable
at `parser-target/debug/tdns-source-inventory`; raw replay uses it so checkout
path or compiler rebuild differences cannot silently change the parser input.
For a downloaded artifact, point `verify_s03_refresh_inventory.py --work` at
the extracted retained build directory and pass `--relocated-artifact`. The
replay checks the retained executable digest before parsing the source snapshot.
