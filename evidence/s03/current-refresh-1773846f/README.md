# Fresh S03 source and release inventory

`S03-CURRENT-REFRESH-001` binds a new default-feature Linux x86_64 daemon to
`1773846f0769d4642aa1a82e06cb0e51c7d38d47`. It includes the configurable
encrypted connection lifecycle and shared client-admission implementations.
The [build record](build.json), [summary](summary.json) and compressed
[complete inventory](inventory.json.gz) retain this cohort separately from the
historical `b83dc4c1` ledgers. **No historical or new condition pair receives
credit here.** The critical denominator and percentage remain unset.

## Reconciled inputs and records

| Item | Count |
| --- | ---: |
| Tracked project Rust files, before cfg/macro expansion | 175 |
| Source facts | 23,129 |
| Project source inputs retained from the reproduced compiler build | 77 |
| Emitted project LLVM files | 74 |
| Project LLVM file records | 3,216 |
| Distinct exported source spans | 2,242 |
| Exported branch records with function name and branch index | 2,925 |
| Named folded records | 291 |
| Unexplained file-record residuals | 0 |
| Exported project functions with branches | 726 |
| Functions with no linked counter record | 120 |
| Function names with multiple coverage mappings | 4 |
| Emitted vendor files requiring ownership review | 116 |

The 77 retained compiler inputs include three files without an LLVM file
record: the configuration, transport and wire crate roots. The complete fresh
build and dep-info are retained, closing the build-reproduction gap for this
cohort. Absence of an exported record does not establish a noncritical or
infeasible decision. Test/example source and pre-cfg facts remain distinguishable
from retained compiler inputs. No source-only construct is silently excluded.

The collector matches every project file record to exported function branches
or an unused named function's exact `Folded - Ignored` annotation. A folded
annotation needs a unique source start/end span and matching residual count.
The source files, exact UTF-8 byte ranges, nested Boolean/pattern structures,
function/body bindings and repeated occurrences are retained. File-level owner
labels are proposals; shared helpers, generated checks and vendor patch
boundaries still require review.

New ownership code is visible in the same inventory:

| File | Source facts | File records | Exported branch records | Named folded |
| --- | ---: | ---: | ---: | ---: |
| `admission.rs` | 108 | 8 | 8 | 0 |
| `connection_pool.rs` | 58 | 16 | 16 | 0 |
| `connection_pool/exclusive.rs` | 80 | 126 | 108 | 18 |
| `doq_client/pool.rs` | 126 | 108 | 108 | 0 |

These are exported inventory counts, not counts of accepted critical primitive
conditions or pairs. Inlining, patterns and multiple mappings need their own
source/occurrence qualification.

## Counter and mapping distinctions

The ELF reader verifies that all physical profile-counter blocks partition the
linked counter array without gaps or overlaps, including unselected functions.
It retains a selected function's exact name reference, every coverage mapping
and each matching physical record and CFG hash. A missing record is not a
measured zero. No counter is borrowed from a similar function.

The four multiple-mapping names occur in policy `lib.rs`, policy `selector.rs`,
resolver `pool.rs` and transport `doh.rs`. The original inventory kept both records for each name
without assigning branch copies. The [mapping supplement](MAPPING-DISPOSITIONS.md)
distinguishes the counter-bearing CFG from its unlinked placeholder in all
four cases. Two symbols have a unique physical block. The two copies each
of `Pool::ecs_maximum` and `doh::validate_dns_size` still need separate
attribution. None of the placeholders represents a measured zero.

The original selected-scope reader rejected the expanded corpus because it
requires one coverage record per selected name. That failure remains in
`.reference/s03-refresh-1773846f/collect-initial-strict.log`. The fresh reader
retains multiple mappings; it does not relax the historical reader or reinterpret
its old results. Nine synthetic reader tests cover separate CFGs, duplicate
mapping payloads, counter absence, unrelated blocks, missing mappings, truncated
records and gaps/overlaps. The source parser's 25 Rust tests passed on 1.99.1.

## Execution and verification

The optional instrumented build used `nightly-2026-11-09`, rustc
`1.102.0-nightly (5b7b37aef 2026-11-08)` and LLVM 23.1.5, with
`-C instrument-coverage -Z coverage-options=condition`, release optimization,
zero debug information and incremental compilation disabled. It is separate
from the passing Rust 1.99.1 workspace build and changes no host defaults.
There is no required rust-MCDC dependency.

The daemon's `--help` invocation produced the inventory profile. It starts no
DNS service. Its entry/condition counts are startup observations only. They
are not isolated operational cases or independence pairs. Every build, raw
profile/export, tool, parser and source identity is bound by digest. Raw binary,
ELF, compiler outputs, profiles and logs remain under ignored
`.reference/s03-refresh-1773846f`.

```sh
python3 tools/decision-coverage/s03_refresh_inventory.py WORK NEW_INVENTORY.json.gz
python3 tools/reference/verify_s03_refresh_inventory.py evidence/s03/current-refresh-1773846f/inventory.json.gz --controls
python3 tools/reference/verify_s03_refresh_inventory.py evidence/s03/current-refresh-1773846f/inventory.json.gz --work .reference/s03-refresh-1773846f
PYTHONPATH=tools/reference python3 -m unittest test_s03_refresh_inventory
```

Structural validation and all 15 report rejection controls passed. Exact raw
reconstruction also passed against the binary, all counter blocks, LLVM export,
source parser, dep-info and named folds. This is reproducibility using the same
collector, not independent review. Offline checks alone cannot prove that a
claimed source AST or folded annotation came from the tool: use `--work` for
the retained raw reconstruction. `verify_evidence.py` now checks this submitted
inventory, while continuing to reject stale integrated replay reports.

## Acceptance work remaining

The [listener socket campaign](../listener-socket-pairs/README.md)
uses the unique physical block for `socket_matches` to link four candidate
pairs to twelve reconstructed profiles and twelve ordinary daemon controls.
These shared S03/S04 observations leave Q045 and independent review open.

The [mapping supplement](MAPPING-DISPOSITIONS.md) now explains each duplicate
name as one counter-bearing CFG and one unlinked zero-counter mapping. Two
names have unique physical counter blocks; two retain duplicate physical
blocks whose evaluations remain unattributed. The original inventory is
unchanged. No placeholder, missing counter or aggregate export receives
measurement, pair, exclusion or denominator credit.

The separate [admission-option campaign](../client-admission-cli/README.md)
now supplies four source-matched CLI candidates and ten reproducible raw
profiles for this cohort. Its skipped-value proofs and independent review
remain pending. The inventory's pair-credit fields remain zero; no historical
pair transfers and no complete denominator follow from the new campaign.

This inventory closes the new cohort's unexplained file-record reconciliation
and preserves the remaining attribution problems. It does not close the S03
critical decision coverage gap. Classify the complete critical denominator,
review source-only, generated and vendor obligations, attribute the two
duplicated symbols per physical copy, and investigate the 120 counterless
functions. Collect isolated passing cases for the remaining compiled
condition occurrences. Do not copy the historical
265 primary candidates or infer skipped values. Keep unsupported sites visible.

Refresh source-pinned S05 integrated replays, original comparisons, Q045 and
independent observer/source review separately. S03 remains open. No acceptance,
infeasibility approval, MC/DC percentage or certification credit is established.
