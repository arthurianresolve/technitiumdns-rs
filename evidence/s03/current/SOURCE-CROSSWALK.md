# Source occurrences and the default-daemon LLVM mapping

The [crosswalk](source-crosswalk.json) accounts for all 2,108 project LLVM
source spans, 2,651 compiled slots and 352 folded records in the pinned
`b83dc4c1` default Linux daemon. It derives relations from the separately
retained [release inventory](RELEASE-INVENTORY.md), the three earlier maps and
the [pre-cfg source syntax](SOURCE-SYNTAX.md). The runtime source and executable
are unchanged. This is a structural reconciliation; condition-pair and
critical-denominator review remain open.

| Relation | LLVM source spans | Meaning |
| --- | ---: | --- |
| Exact Boolean syntax node | 1,760 | The complete compiler source range equals a particular parsed node at an ordered tree path. This establishes location, not runtime polarity or independence. |
| Exact unsupported condition pattern | 311 | The compiler range equals an individual `if let`, `while let` or let-else pattern. Observer qualification remains separate. |
| Inside an opaque macro | 37 | The source parser cannot see the generated condition. The compiler span and enclosing macro identity remain visible. |

There are no unmatched or ambiguous source-span relations in this snapshot.
The report retains macro containment even when an enclosing Boolean node also
matches exactly. Matching the outer node does not qualify expanded decisions.
Every span records its original map partition and compiled/folded record counts;
no compiled copy is merged with another.

The inverse view retains 3,139 pre-cfg syntax leaves. Of these, 1,759 have an
exact node relation, while 1,380 require build/cfg and source review. Neither
count is a critical denominator. Tests, disabled code, constant expressions,
unsupported patterns and other source-only constructs still need disposition.
The [retained compiler input list](SOURCE-SYNTAX.md#retained-dep-info-is-a-separate-observation)
does not independently recreate build participation or authorize exclusions.

Negation and grouping retain their tree paths. A compiler range can match an
enclosing unary node without changing the source leaf's identity. The branch
at `crates/tdns-resolver/src/native.rs:78:20-78:79` encloses a compound expression;
it is retained as an additional exact node and is not substituted for any of
the three inner conditions. No Boolean polarity or MC/DC outcome is inferred
from any of these source relations.

## Reproduction and controls

```sh
python3 -B tools/decision-coverage/s03_source_crosswalk.py \
  evidence/s03/current/source-crosswalk.json --replay
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_s03_source_syntax test_s03_source_crosswalk
python3 -B tools/reference/verify_current_transport.py
```

The offline verifier rederives every relation, inverse leaf, record count and
claim from the pinned input files. Its 13 crosswalk controls cover repeated
operands, negation, compound-envelope substitution, unsupported patterns,
macro opacity, ambiguous/unmatched spans, dropped source-only leaves,
reassigned paths and branches, duplicate compiled occurrences and premature
coverage/approval claims. Combined with the 12 source-inventory controls, all
25 structural Python tests pass. The parser's 14 Rust controls include distinct
exact ranges for repeated condition patterns.

The shared-candidate verifier also checks every candidate against this source
view. All 39 compound candidate occurrences must name the complete ordered
operands of one parsed expression; the actual source operator must reproduce
their trace and outcome in both trials. Nineteen Boolean singleton source
nodes must have exactly one leaf. Sixteen exact singleton patterns remain
unsupported pending observer qualification. Source matching does not grant
that qualification or approve any candidate.
The flat compound checker rejects a nested Boolean formula used as an atomic
term, including negation around a compound. Such a formula requires its own
source evaluator and observer review; its enclosing span cannot replace leaves.

Seven additional controls reject operand reordering/repetition, combinations
from different source expressions, compounds relabeled as singletons,
source-operator/trace mismatches, substituted compiled copies and ordered-loop
claims attached to a source if-let. A separate
shared-pair control rejects a changed CNAME completion packet in either trial.

The CLI/source-candidate increment on `73bcf9087beda96550a720cb124c47029e9933f4`
plus these changes passed all 664 offline evidence tests and 51 focused
CLI/shared/source controls. The seven candidate-source controls bring the
source-inventory/crosswalk control set to 32 tests. Exact crosswalk replay
also passed. Runtime Rust source and root build inputs remain unchanged.

On `03decb0529201ae3953e306d2e3fed7c424cef45` plus this increment, all 639
offline evidence tests passed after integrating the remote S05 shorter-source
ECS evidence. Both source reports reproduced byte for byte; the isolated
parser passed formatting and locked, offline Clippy with warnings denied on
Rust 1.99.1. No daemon Rust source, root lockfile or toolchain input changed.

The report supplies no additional runtime observation, candidate pair,
exclusion or approval. Complete the source responsibility and build/cfg review,
qualify macro and typed/source-only decisions, collect missing per-case
observations and isolation proofs, and obtain independent review before
claiming full critical decision coverage.
