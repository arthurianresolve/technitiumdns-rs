# Structural pattern inventory and inverse source relations

Version 2 of the [source inventory](source-syntax.json) retains ordered
structural trees for all condition and match patterns. Version 2 of the
[crosswalk](source-crosswalk.json) retains every pattern root, including those
without an exact LLVM pattern-span relation. This supplies review inputs for
the [slice-pattern observer gap](SLICE-PATTERN-OBSERVER.md). It grants no
runtime observation, implicit-condition mapping, critical denominator or pair.
Independent source and tool review remain pending.

| Source inventory facet | Count |
| --- | ---: |
| Project Rust files, before cfg selection | 157 |
| Existing source facts, preserved | 21,357 |
| Condition-pattern roots | 536 |
| Match-pattern roots | 1,241 |
| Total pattern roots | 1,777 |
| Structural nodes beneath those roots | 3,965 |
| Roots with an exact pattern-span relation | 311 |
| Roots without that relation | 1,466 |

The structural nodes include constructors, identifiers, alternatives, slices,
tuples, references, fields, guards, ranges and paths. Known shape kinds with
no occurrences have explicit zero counts. In this snapshot, typed-ascription,
macro, constant-block and unparsed pattern nodes are zero. Those are bounded
syntactic observations; opaque macros elsewhere and generated/typed decisions
retain their review obligations.

## The ECS shape obligation

The source guard for shared slot `334.0` retains three nodes:

```text
[EdnsOption::Subnet(subnet)]
slice
  constructor: EdnsOption::Subnet
    identifier: subnet
```

Its source root has one exact LLVM pattern-span relation. That relation does
not map each child to a compiled condition. The three source nodes cannot be
counted as three Boolean predicates. The identifier retains the name `subnet`;
its typed role and the actual length/variant checks require separate review. The
separate compiler control shows why the aggregate result cannot simply supply
each implicit condition's observation. Slot `334.0` remains open.

Each node has a source-bound byte range, byte coordinates, ordered children,
attributes and exact source fragments for relevant tokens, designators,
delimiters, types and guards. Nested alternatives retain their occurrences;
struct fields retain shorthand versus explicit colons; slice rests retain
their position and any `ref`, `mut` and `@` tokens. Macro, constant-block and
unparsed forms retain their complete source without invented children.

These are syntactic classifications. A bare identifier can name a binding,
constant or unit variant. A constructor can name a tuple struct or enum
variant. A tuple or slice shape alone does not establish a dynamic length
check. Type resolution, refutability, cfg/build participation and actual
compiled condition occurrences remain separate obligations.

## Reconciliation and preservation

The inverse view preserves all 1,777 roots with stable fact IDs, root kinds,
source-node counts and exact pattern-span links. All 1,241 match-pattern roots
have no exact pattern relation in this export; that is not an exclusion or
proof of nonparticipation. The 1,466 roots without exact relations remain
visible for review. Pattern roots overlap other source representations such
as Boolean let-expression leaves, so their counts must not be added to the
Boolean leaf inventory to form a denominator.

Against the prior report at `34c961342f192526acd65eb023bb17cf06145fb3`, removing
only the new `shape` field reproduces every old file record and all 21,357
facts exactly, including their identifiers, ranges, snippet digests, Boolean
trees and function/repetition boundaries. This structural update left the release
executable and application profiles unchanged. The [shared ledger](README.md#shared-slot-measurements-and-isolated-pairs)
also includes later [ECS option measurements](ECS-OPTIONS.md).

The simple-Option helper and listener proofs also require the newly retained
single-`Some` shape. A nested pattern cannot borrow that observer. This adds a
structural premise to those existing proofs, without qualifying the Option
type from its spelling or promoting other patterns.

## Verification

On integrated baseline `952c46673e7d371dcac18aaac88271fe48c1e933`, the
updated verifier passed all 847 offline tests. The 81 focused Python controls
and 25 locked, offline Rust parser controls passed; parser formatting and
strict Clippy with `-D warnings` passed on 1.99.1. Source capture/replay and
crosswalk replay matched exactly. The preservation comparison retained all
21,357 previous facts, and derivation retained the existing ledger totals,
100 shared candidates and 1,132 application profiles. These checks qualify
this engineering increment; independent review and S03 acceptance remain open.

The [isolated Rust parser](../../../tools/decision-coverage/source-inventory/README.md)
has 25 controls, including slices, nested constructors, bound rests,
references, alternatives, guards, struct fields, qualified/typed forms,
opaque forms and UTF-8/CRLF/BOM source positions. It retains Rust 2024 and
MSRV 1.99.1 with the same locked dependency graph.

The offline checker validates node grammar, exact fragments, nesting and
ordering, delimiter containment, comment trivia and unrepresented tokens.
It rejects omitted children, reassigned source fragments, reversed bounds,
changed guard/type positions, fabricated compiled-condition claims and lost
source-only inverse roots. Both v2 schemas fail closed against old reports
that lack the structural data. Engineering controls do not establish complete
Rust support or independent tool qualification.

```sh
python3 -B tools/decision-coverage/s03_source_syntax.py \
  .reference/nightly/release/tdnsd "$work"
python3 -B tools/decision-coverage/s03_source_syntax.py \
  .reference/nightly/release/tdnsd "$work" --replay
python3 -B tools/decision-coverage/s03_source_crosswalk.py \
  evidence/s03/current/source-crosswalk.json --replay
python3 -B tools/reference/verify_current_transport.py
```

Source capture/replay builds and tests the development-only parser. Offline
verification reads the committed reports without requiring that tool or the
nightly compiler. Keep parser binaries, dep-info, build logs and raw captures
outside Git.
