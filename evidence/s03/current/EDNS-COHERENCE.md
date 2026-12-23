# EDNS key coherence and the remaining EDE feasibility questions

The [source and API dossier](edns-coherence.json) proposes a key/value
constraint for the safe production `Datagram` API. It links all 81 reviewed
owner/child function bodies to preservation rules, reuses the existing
privacy evidence, and adds **22 fresh MSRV witness processes**. This makes
three remaining EDE questions concrete: the unique-cause pair at `373.0`,
and the constructor/code false paths inside `374.0`.

The proposals remain **pending independent semantic and infeasibility
review**. They grant no coverage, exclusion or accepted disposition. The
shared ledger remains 102 candidates and 670 open slots; the primary and
supplementary S03 ledgers remain 265/125 and 66/28. The critical denominator
and slice acceptance remain open.

## Proposed property and source argument

For every `(key, value)` in a reachable Datagram's EDNS options:

```text
key == EdnsCode::from(&value)
```

Equality includes the enum variant and its payload. Numeric wire-code
equality alone is insufficient: a component key `Unknown(3)` differs from
canonical `NSID` even though both encode as wire code 3.

This is a property of the source-bound safe wrapper API, not a general
Hickory type invariant. Hickory's public tuple storage and `OPT::new` accept
mismatched or noncanonical keys. The proposal assumes correct Rust privacy,
derived Clone, container operations, compiler/dependency memory safety and
the completeness and correctness of the source review. Unsafe forgery,
memory corruption and test-only internals are outside this domain.

The [existing construction dossier](ECS-CONSTRUCTION.md) accounts for every
function in `datagram.rs`, `datagram/ecs_wire.rs` and `datagram/policy.rs`,
including fresh policy queries and transferred EDNS. Its compiler rejection
controls check constructor and field privacy. The new dossier validates
that retained evidence and attaches a key-preservation rule to each exact
body/signature hash and operation rationale. Those role judgments and the
new preservation argument still need independent review; the verifier
checks accounting and observations rather than arbitrary Rust semantics.

The base decode argument uses the actual dependency converters:

1. The wire reader creates a canonical key with `EdnsCode::from(raw_u16)`.
   For those canonical keys, converting back to a wire number and then
   back to an enum preserves the key. Noncanonical caller-created aliases
   are not introduced by this operation.
2. `OPT::read_data` appends `(key, EdnsOption::try_from((key, bytes))?)`.
   Subnet and NSID produce their corresponding typed variants. The
   conditional DAU arm produces DAU. Each variant's conversion back to
   EdnsCode matches the input key.
3. The fallback produces `Unknown(u16::from(key), bytes)`. Its derived key
   is `EdnsCode::from(u16::from(key))`, equal to the canonical input key.
   Conversion failures propagate rather than installing a mismatched
   value. Incomplete option lists are cleared; empty OPT conversion has
   no tuples and satisfies the property vacuously.
4. Fresh message/EDNS constructors start without options. Typed Record and
   EDNS conversion preserve the decoder's tuples or create empty options.

Every insertion path uses `OPT::insert`, which derives the key from the
inserted value. The relation holds even when an Unknown value maps to a
recognized key. Remaining operations remove/retain complete tuples,
clone/truncate, transfer from an existing Datagram, create empty EDNS,
change other fields, or delegate to those operations. Arbitrary RDATA in a
record section is not assigned into the separate EDNS options field. The
complete body/role list remains visible in the report. Standard macros and
the test-only child module retain the existing review boundaries.

The new source anchors include EdnsCode's enum equality, both conversion
directions and option-payload serialization. All underlying files and the
original review remain hash-bound. The default daemon's compiled EDE host,
both predicate copies and source/LLVM guard span remain bound to the
[EDE observer report](EDE-OPTIONS.md).

## Consequences proposed for independent disposition

The value-to-code converter maps typed Subnet, NSID and conditional DAU to
their own non-EDE keys. Only `Unknown(15, data)` maps to `Unknown(15)`.
Under the proposed key relation:

```text
key == Unknown(15)  iff  value is Unknown(15, data)
```

The actual predicate is a non-EDE key test OR the negation of the guarded
Unknown-15 pattern. This gives three reviewable implications:

| Obligation | Consequence under the proposed property |
| --- | --- |
| `373.0`, unique-cause pair for the non-EDE operand | To change the OR outcome while holding the negated macro fixed, the macro operand must remain false. That requires an Unknown-15 short value, which forces the key to Unknown-15 and the non-EDE operand to false in both endpoints. The required pair cannot exist in this domain. |
| `374.0`, option Unknown constructor false after EDE key admission | An Unknown-15 key forces an Unknown-15 value. The constructor-false path would violate the property. |
| `374.0`, option code-15 false after key/constructor admission | An admitted Unknown-15 key requires payload code 15. The false code comparison would violate the property. |

The [length candidate at `375.0`](EDE-OPTIONS.md#measured-outcomes-and-two-distinct-pairs)
retains its own observed pairs for both compiled copies. This source
proposal supplies no new length observation or aggregate-pattern pair.
It also does not dispose of the enclosing key comparison's internal checks,
other compiled occurrences, or unrelated unpaired sites. A reviewed-gap
decision must retain the exact domain, assumptions, source, code mapping and
recheck triggers and still earns no coverage.

Key coherence does **not** establish the separate Subnet-variant invariant.
`insert(Unknown(8, ...))` derives a canonical Subnet key while retaining an
Unknown value. The new enumeration observes that counterexample at code 8.
The [older Subnet proposal](ECS-CONSTRUCTION.md) therefore retains its own
construction argument and independent review for `334.0` and `336.0`.

## Separate component and public-API witnesses

The [optional probe workspace](../../../tools/decision-coverage/edns-coherence-probe/Cargo.toml)
uses edition 2024, Rust 1.99.1 and std-only Hickory. Its dependency graph is
identical to the existing construction probe except for the local package
name; that earlier lock is separately checked against root versions,
sources, checksums and selected dependency edges. Actual compiler artifacts
record `hickory_proto: [std]` and `tdns_wire: []`. The daemon workspace,
required CI, root lockfile and host default toolchain are unchanged.

The [expectation module](../../../tools/reference/s03_edns_coherence.py)
prescribes literal option bytes, response flags, question, filtering results
and component outcomes before execution. Every scenario runs twice in a
fresh process:

| Scenario | Expected independent observation |
| --- | --- |
| `component/key-16-value-15` | A component Unknown-16 key can carry a short Unknown-15 value. Its declared predicate model keeps the option, whereas the coherent short case removes it. Wire code 16 normalizes to an Unknown-16 value and remains a non-EDE option. |
| `component/key-15-value-16` | An Unknown-15 key can carry Unknown-16. Serialization uses key 15; wrapper decode normalizes the one-byte payload to Unknown-15 and filtering removes it. |
| `component/key-15-subnet` | An Unknown-15 key can carry a typed Subnet. The component lacks an Unknown payload, recorded as `short: null`. Wrapper decoding treats the serialized key as EDE and exposes its seven payload bytes through `response_ede`. |
| `component/coherent-short` | The coherent Unknown-15 short option is removed by the declared component model and the real public wrapper filter. |
| `component/alias-3` | Key and derived code both have numeric value 3, but Unknown and NSID enum identities differ. Wire decode canonicalizes the NSID representation. |
| `component/all-codes` | Actual iteration counters reach 65,536 conversions and 65,536 insertions, with zero conversion failures or key mismatches. Subnet/NSID typed counts are each one. Unknown-8 insertion is the explicit separate Subnet-variant counterexample. |
| `api/reply-code-8` | The reply builder puts caller information code 8 in the EDE payload while the outer option stays 15. |
| `api/append-code-8` | The public append operation preserves the same outer-key/payload distinction. |
| `api/reject-short-append` | A one-byte append fails with InvalidMessage and leaves the empty OPT unchanged. |
| `api/record-replacement` | Replacing empty record sections with one A answer preserves the existing EDE `0008` and the prescribed flags and question. |
| `api/padding` | Encrypted-query padding produces the prescribed 128-byte query with outer option code 12; EDE filtering preserves it. |

Component predicate computations demonstrate admissible values and the
boundary that a feasibility argument must enforce. They execute no daemon
decision and confer no MC/DC credit. The reported short value is computed
independently when the component has an Unknown payload; it is null for
the Subnet value, not an invented value for an absent object.

Each all-codes process samples one valid payload per code: the canonical
Subnet payload for code 8 and bytes `000f` otherwise. This measures all
16-bit code values in this std-only configuration, not every payload or
the daemon's conditional DAU conversion. The conditional converter
agreement is a source-review judgment. Empty mismatch arrays are measured
zeros in this corpus; missing or null observations are rejected.

All 22 processes passed, as did locked offline release build, formatting,
strict Clippy and exact raw replay. The successful compiler/API execution
is separate from both daemon executables. No observations or coverage are
transferred between these builds. No new C# comparison or compatibility
approval is claimed.

## Corrected record-section source classification

Reviewing the preservation steps found one incorrect earlier rationale.
[`with_zone_records`](../../../crates/tdns-wire/src/datagram.rs#L515)
mutates authoritative metadata and the three record vectors of its existing
`self`; it does not delegate to `reply` or empty/rebuild EDNS. Its old
`delegate` classification and fresh-empty rationale have been corrected to
`non-edns` with the actual preservation behavior. Body and signature hashes
are unchanged, and the other 80 review rows are unchanged.

The new record-replacement witness starts with EDE `0008`, installs one
A record, then verifies both EDE preservation and the complete encoded
response. It guards the source rationale against the mistaken fresh-reply
assumption. The current [construction report](ecs-construction.json) was
recaptured and replayed with the corrected table; its eight prior API
observations, both privacy controls, compiler, binary and lock evidence
are unchanged. Its current raw capture is
`.reference/ecs-construction-source-review-corrected`. The original reports
remain historical evidence under their recorded source-review inputs.

## Reproduction and recheck boundaries

```sh
python3 -B tools/decision-coverage/s03_edns_coherence.py \
  .reference/edns-coherence-new
python3 -B tools/decision-coverage/s03_edns_coherence.py \
  .reference/edns-coherence-source-pinned-v3 --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_edns_coherence
python3 -B tools/reference/verify_evidence.py
```

Raw command output, the binary and the initial prototypes stay
outside Git. The source-pinned-v2 capture supplies the published normalized
synthetic observations. The verifier rejects missing bodies, stale hashes,
rewritten preservation rules or dependency anchors, different code copies,
feature/toolchain changes, incomplete enumerations, invented missing
payload values, changed wire results, numeric Booleans and attempted
coverage or approval claims. It does not automate semantic or infeasibility
acceptance.

Reopen the proposal when safe API access, constructors/mutations, body roles,
child modules, cfg/macro boundaries, dependency conversion/equality/clone
logic, the compiled predicate or proof assumptions change. The runtime
baseline remains `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52` and the daemon
digest remains `493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.

On the code baseline at `a8e10c6c` plus this increment, all 969 offline
evidence tests and 26 focused construction/coherence controls passed after
the classification correction. The documentation-only `2d8127c5` update
was also integrated. Both corrected captures reproduced their normalized
reports exactly. Root formatting, plan consistency and all 261 local file
links in the five updated documents passed. Root Cargo/build inputs,
production/vendor sources, the 1,150-profile shared observations, every
existing pair record, structural mappings and daemon observers are unchanged.
The three feasibility proposals remain pending independent disposition.
