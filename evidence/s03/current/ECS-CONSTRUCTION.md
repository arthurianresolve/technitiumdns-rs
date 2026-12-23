# ECS construction constraint proposal

The [source and API dossier](ecs-construction.json) combines the existing
source census with MSRV API witnesses to address the typed-input gap behind
shared slots `334.0` and `336.0`. It accounts for every one of the **81
function bodies** in `datagram.rs` and its two production child modules,
including the previously omitted policy construction and transfer paths.
The [review table](ecs-construction-review.tsv) records each body's stable
source ID, body and signature digests, role and rationale. Seventeen source
anchors retain relevant wrapper and dependency code; 31 attribute and macro
records retain the production/test and generated-code boundaries.

This is a **source-supported proposal pending independent semantic and
infeasibility review**. The verifier checks accounting, freshness and the
observations. It does not prove arbitrary Rust semantics or approve the
review judgments. Neither slot is excluded, no daemon pair is added, and
the critical denominator remains open.

## Proposed invariant and construction argument

For every `(code, option)` in the EDNS options of a reachable `Datagram`,
`code == EdnsCode::Subnet` implies `option` is `EdnsOption::Subnet`.
The domain is the safe production wrapper API in the retained default Linux
configuration. It assumes correct Rust privacy, derived Clone, compiler and
dependency memory safety, and the completeness and correctness of the
source review. Unsafe forgery, memory corruption and test-only internals
are outside that domain. The retained compiler input list supports the
production/test boundary; its existing build-reproduction limitation remains.

Hickory's component type does **not** enforce this invariant. `OPT::options`
is public, `OPT::new` accepts arbitrary key/value pairs, `get_all` filters
only the key, and Clone preserves an inconsistent pair. Even `insert`
can derive a Subnet key from `Unknown(8, ...)`. Wrapper privacy and the
complete set of wrapper operations are therefore necessary to the proposal.

The reviewed base cases are:

- `decode_with_budget` calls `read_sections`, which uses
  `Message::read_records` and typed `Record::read`. Nonempty OPT RDATA
  dispatches to `OPT::read_data`. Both empty and nonempty option payload
  paths convert `(code, payload)` with `EdnsOption::try_from`; Subnet
  converts to a typed Subnet or propagates an error. An incomplete option
  state clears its list. Zero-length OPT records become empty options
  through `Update0` and `Edns::from`. No successful path substitutes an
  Unknown value for a Subnet key.
- `error_from_header` delegates through `Message::error_msg`, `response`
  and `new`; the initial message has no EDNS. `response_edns` uses
  `Edns::new`, whose default OPT list is empty.
- The child-module constructor `cname_policy_query` uses a fresh Message
  and fresh empty Edns. This corrects the earlier inspection that named
  only decode and `error_from_header` as fresh construction paths.

The induction steps are reviewed separately in the body table:

- Derived clones preserve existing tuples. `Message::truncate` clones
  EDNS; the wrapper's final UDP truncation path replaces it with fresh
  empty response EDNS. Temporary `Self(answer)` and `Self(truncated)`
  wrappers are included even though those paths return bytes.
- ECS source capping and response scope construction remove Subnet options
  before inserting typed `EdnsOption::Subnet` values. Removal and retain
  operations cannot introduce a mismatched tuple.
- Padding inserts only outer option code 12. EDE paths insert only outer
  option code 15, including `policy::add_reports`. Caller-supplied EDE
  codes are payload bytes, not the outer option key.
- Reply shaping and rebinding preserve, empty or remove existing EDNS.
  `cname_block_reply` can transfer the EDNS of an already-constructed
  blocked Datagram. Both `BlockingSoa` reply builders delegate to the
  wrapper reply path. Record-section setters do not assign their RDATA
  values into the separate EDNS options field.
- Remaining methods only observe state, encode bytes, modify non-EDNS
  fields, or delegate to the operations above. No mutable Message accessor
  or general component-to-wrapper constructor is exposed. The private
  field permits access in the defining module and descendants, so the
  child modules are part of the accounting. The measurement child is
  `cfg(test)` and absent from the retained production compiler inputs.

All opaque macros and attributes in these modules remain visible. They
are built-in derives, `cfg(test)`, or standard formatting/vector/pattern
macros. Their source-review treatment is part of the pending semantic
review, not a claim that the syntax parser expanded them.

## Consequences proposed for review

The [hardware observer](ECS-PATTERN-HARDWARE.md) maps a length comparison
followed by a constructor comparison in the actual daemon helper. Under
the proposed invariant, a one-element Subnet-key-filtered list contains
a Subnet value. The constructor-false edge would therefore be unreachable
through the safe wrapper API. This is a feasibility argument for that
specific domain, not a measured false edge or a component type invariant.

At `336.0`, execution has already failed the one-Subnet slice pattern and
found the filtered list nonempty. Under the same invariant, a list of
length one would have matched the preceding pattern. Its length must
therefore exceed one. A false `len() > 1` outcome at this point would
require a mismatched single value, contradicting the proposed invariant.

An independent reviewer must validate the base cases, every preservation
step, macro/module boundaries, dependency dispatch and the connection to
the compiled occurrences before any reviewed-gap disposition. Any such
disposition would remain visible and earn no coverage. The length pair
continues to require its own observer and pair review. The unsupported EDE
decision at `373.0` and other unpaired sites retain their separate gaps.

## Separate MSRV witnesses and privacy controls

The optional [probe workspace](../../../tools/decision-coverage/ecs-construction-probe/Cargo.toml)
uses edition 2024 and Rust 1.99.1, with std-only Hickory and the public
tdns-wire API. It is outside the daemon workspace and required build. Its
87 lockfile packages preserve root versions, sources and checksums; the
only added package is the local probe. Selected dependency edges are a
subset of the root graph after resolving Cargo's version disambiguation.
The root lockfile and host default toolchain are unchanged.

The [expectation module](../../../tools/reference/s03_ecs_construction.py)
prescribes literal wire bytes, ECS fields and component-pattern outcomes
before execution. Each case runs twice in a fresh process:

| Case ID | Independent expected observation |
| --- | --- |
| `component/unknown-8` | A Subnet key with Unknown(8) fails the component pattern, including after clone. Serialized bytes use the Subnet key; public wrapper decode yields typed `192.0.2.0/24`, scope zero, including after wrapper clone. |
| `component/unknown-15` | A Subnet key with Unknown(15) has the same pattern failures and exact wire normalization. This also checks that tuple serialization follows the key. |
| `policy/fresh-query` | The policy target query has ID zero, the prescribed target question, empty OPT and no ECS. |
| `policy/transferred-ecs` | A policy reply preserves typed ECS transferred from a public-API-built blocked reply and matches the prescribed empty-answer response bytes. |

Two additional compilation controls use the same locked MSRV workspace.
Direct tuple construction must produce exactly one `E0423` with its primary
span on the constructor fixture's line 6. Mutable field access must produce
exactly one `E0616` on the field fixture's line 5. The collector rejects
unrelated failures, different spans, extra errors and a successful build.
The successful primary build provides the positive dependency/toolchain
control. Intentional compile-fail binaries require an explicit feature and
are not part of ordinary builds or the strict primary-binary Clippy check.

All eight application runs and both privacy rejections passed. Locked
offline release build, formatting and strict Clippy passed. Exact raw
replay reproduced the normalized report. These observations concern the
probe executable only; no coverage is transferred to either daemon build.
The counterexample witnesses refute a general component invariant; finite
witnesses do not prove the universal wrapper proposal.

During collector development, a successful `E0423` rejection was initially
rejected because its primary fixture path was assumed repository-relative.
Cargo reports that span relative to the explicit probe manifest. Retained
capture `ecs-construction-source-pinned-b` reproduces the genuine diagnostic;
the corrected collector accepts only the exact manifest-relative fixture
path, code and line. The initial `ecs-construction-source-pinned-c` capture and raw replay
passed under their recorded source-review inputs. A separate earlier strict-Clippy failure on `chunks_exact`
was corrected to the MSRV-supported `as_chunks` API before this capture.

## Reproduction and recheck boundaries

```sh
python3 -B tools/decision-coverage/s03_ecs_construction.py \
  .reference/ecs-construction-new
python3 -B tools/decision-coverage/s03_ecs_construction.py \
  .reference/ecs-construction-source-review-corrected --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_ecs_construction
python3 -B tools/reference/verify_evidence.py
```

Raw command output, compiler diagnostics and the executable remain under
`.reference`. Only synthetic normalized observations, source review and
development tools enter Git. The verifier requires every body and signature,
all source anchors, exact application assertions, both trials, both privacy
controls and the explicit pending-review/no-credit status. Negative controls
reject omitted child bodies, duplicate/stale/extra review rows, rewritten
source records, changed compiler boundaries, unrelated diagnostics, numeric
Booleans and attempted coverage or exclusion claims.

Reopen the proposal when the wrapper API, constructors, mutations, child
modules, macros, cfg selection, dependency decoder/conversion/clone logic,
source inventory or proof assumptions change. A changed target or release
configuration needs its own applicability review. The runtime baseline
remains `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52` and the daemon digest
remains `493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.

On integrated baseline `160bd5ec8a7f3f1b959c3885cf8b586e825afb93` plus this
increment, the full offline evidence verifier and all 901 tests passed,
including eleven construction-verifier tests with their negative controls.
Root workspace formatting, plan consistency and all 470 local file links
in the six affected documents passed. Root Cargo manifests, lockfile,
toolchain pin, production crates and vendored sources are unchanged. The
primary, supplementary S03 and shared candidate/open totals remain
265/125, 66/28 and 101/671 respectively; shared counts include other owners.

The later [key-coherence review](EDNS-COHERENCE.md) corrected one source role:
`with_zone_records` directly replaces record vectors and preserves existing
EDNS; it does not delegate to `reply` or reset options. The table and current
normalized report now use `non-edns` and the matching rationale. All body
and signature hashes are unchanged. Recapture and exact raw replay at
`ecs-construction-source-review-corrected` preserve all eight earlier API
observations, both privacy controls, toolchain, binary and dependency evidence.
The new record-replacement regression checks an A answer and retained EDE.
These engineering corrections do not approve the pending semantic or
infeasibility proposals.
