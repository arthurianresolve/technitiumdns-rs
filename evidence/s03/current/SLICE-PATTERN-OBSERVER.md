# Aggregate slice-pattern counters do not separate implicit checks

The [compiler-control report](slice-patterns.json) demonstrates an observer
limit relevant to shared slot `334.0`. A synthetic slice/enum pattern produces
one LLVM condition record despite having two conditional branches in its
optimized IR. Different failing checks have identical aggregate counters.
The report grants no daemon condition mapping, pair, exclusion, release
denominator or percentage. Independent qualification review remains pending.

The [fixture](../../../tools/decision-coverage/source-inventory/fixtures/slice_enum_patterns.rs)
compares `let [Record::Subnet(value)] = options else ...` with an explicit
length guard followed by an enum guard. The independent expected arithmetic
result is `17 17` for one subnet with value 7 and `0 0` for every failure.
Five inputs run twice in fresh processes on both Rust 1.99.1 and the pinned
`1.102.0-nightly (5b7b37aef)` compiler: 20 application processes. Both builds
use Rust 2024, optimization level 3 and 16 codegen units. Only the nightly
adds condition instrumentation and emits the IR used by this diagnostic.

| Input | Aggregate pattern | Explicit length `!= 1` | Explicit subnet variant |
| --- | --- | --- | --- |
| One subnet | True | False | True |
| One other variant | False | False | False |
| Two subnets | False | True | Skipped |
| Subnet followed by other | False | True | Skipped |
| Empty | False | True | Skipped |

Every helper has one actual entry. The pattern triple is `[0,1,1]` for all
four failing inputs. A wrong variant and a wrong length are therefore
indistinguishable in that observation. The explicit variant triple is
`[0,1,1]` for one wrong variant and `[0,0,1]` for the length failures. The
latter is a measured skip inside an entered function, not a missing record.

The selected nightly IR function first compares the slice length with one,
then reaches the enum test only on that edge. Both failed checks share a
failure destination. Its two profile counter updates observe function entry
and complete pattern success. The raw record has two counters and one mapped
condition. The explicit helper has three counters and two mapped conditions.
The collector verifies the raw names, CFG hashes, counter sizes and entry
counts against each export and pins the IR module digest. Its IR reader is
limited to the demonstrated compiler-control function and topology.

## Effect on the S03 gap

The daemon's `334.0` guard has the same source pattern category, but the control
does not reconstruct that daemon's implicit compiled conditions. The report
keeps both daemon subcondition mapping and daemon coverage credit absent.
The earlier single-Option demonstration cannot qualify this compound shape.
The existing 100 shared candidates and 672 open slots are unchanged, including
all eight shared sites with both outcomes without a pair. Slot `334.0` is the
only one of those eight with S03 ownership. Full critical coverage stays open.

To advance this obligation, retain the pattern's structural parts in the
source inventory, establish their actual daemon mapping or an independently
qualified observer, then measure distinct condition pairs. Vary length with
a valid first variant preserved and vary the variant at a fixed valid length.
If the latter cannot arise through the daemon's typed decoding and construction
paths, retain the constraint and supporting source review for independent
disposition. Do not infer infeasibility from this synthetic enum.

The following ordinary source guards are separate obligations: `335.0`
distinguishes an empty options list after pattern failure, and `336.0`
checks duplicates after that list is nonempty. At this experiment's baseline,
the first lacked false and the second had no evaluation. The later
[ECS option campaign](ECS-OPTIONS.md) measures those paths. The subsequent
[hardware observer](ECS-PATTERN-HARDWARE.md) separately maps the daemon's
actual length/tag comparisons and supplies a length-condition candidate.
Constructor false, typed construction constraints and independent observer
review remain open. These records retain separate observer and build scopes.

## Verification

The offline verifier checks source and collector identities, exact compiler
flags, LLVM tool digests, compiled source spans, raw counter identities,
IR structure, unique profiles, application results on both builds, explicit
skips and the absence of daemon or release coverage claims. Nine focused
controls also reject collapsed IR guards, changed topology, extra counter
edges, reused profiles, missing cases, altered source ownership, lost skips
and Boolean numeric substitutions. Raw IR, executables, process logs and
profiles remain outside Git.

```sh
python3 -B tools/decision-coverage/s03_slice_patterns.py "$work"
python3 -B tools/decision-coverage/s03_slice_patterns.py "$work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_slice_patterns
python3 -B tools/reference/verify_current_transport.py
```

Use a fresh work directory for capture. Replay reads the retained profiles
and IR and must reproduce the normalized report byte for byte. Optional
compiler controls remain separate from the daemon and required MSRV build.

On `a6cec31aaa98e595045ff1b1538a487ab5f87b83` plus this increment, all 810
offline evidence tests and 45 focused observer/source/caller controls passed.
The 20-process capture and raw replay agreed byte for byte, and fixture
formatting passed on Rust 1.99.1. The primary ledger, shared candidates and
1,132 retained application profiles were unchanged; no production Rust source
or root build input changed.
