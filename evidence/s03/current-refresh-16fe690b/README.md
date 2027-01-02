# S03 source and release mapping refresh at `16fe690b`

This refresh rebuilds the optimized condition-instrumented daemon and source
inventory from `16fe690b587cb0ce36a484080eaa331f563f6ebe`. It supersedes the
older `b882dd79` inventory as the source and build map for this `dev` revision.
Since `b882dd79`, the only production Rust source change is
`crates/tdns-resolver/src/pool.rs`; the other changed Rust paths are tests.

The build is Linux x86-64, default features, locked offline, release profile,
and `nightly-2026-11-09` condition instrumentation. The project-owned
source-inventory parser was tested and built under Rust 1.99.1. The inventory
and release map bind the source tree, executable, profile, parser, LLVM tools,
linker records, mapping format inputs and source crosswalk.

## Inventory and current six-scope map

The inventory covers 222 Rust source files, 2,796 compiled source spans and
3,700 branch occurrences. All emitted project and vendor file records resolve.
It still retains 127 functions without linked counters and six ambiguous
physical mapping functions. Those are unknown or unmeasured, not measured
zero. The mapping relocates the six S03 scopes onto this exact inventory and
found zero unmapped release sites inside the selected candidate files.

The scope map contains 889 unique S03 candidate spans across 1,299 scope
memberships. It is not a critical denominator. The unresolved ownership review
contains 58 files shared between S03 and S05, 1,040 compiled sites awaiting
function-level owner review, and 15 functions with competing S03/S05 owner
proposals. Three candidate relocations and 19 transport files with unanchored
compiled functions also remain visible. Release-wide source classification,
condition-to-occurrence review, observed pairs and independent review remain
open. Accepted pair credit is zero; the denominator and coverage percentage
are unset.

The current inventory and mapper do not include fresh six-scope operational
profiles. Previously captured UDP, listener, HTTP, admission and resolver
observations remain bound to their own source revisions and earn no current
source pair credit from this refresh.

## Reproduction

Use a clean checkout at the recorded commit, Rust 1.99.1, the pinned
`nightly-2026-11-09` toolchain with LLVM tools, and locked offline dependencies.
The build output directory must be new.

```sh
python3 -B tools/decision-coverage/s03_build_inventory.py \
  .reference/s03-current-coverage-16fe690b
CARGO_TARGET_DIR="$PWD/.reference/s03-current-coverage-16fe690b/parser-target" \
  cargo +1.99.1 test --locked --offline \
  --manifest-path tools/decision-coverage/source-inventory/Cargo.toml
CARGO_TARGET_DIR="$PWD/.reference/s03-current-coverage-16fe690b/parser-target" \
  cargo +1.99.1 build --locked --offline \
  --manifest-path tools/decision-coverage/source-inventory/Cargo.toml
python3 -B tools/decision-coverage/s03_refresh_inventory.py \
  .reference/s03-current-coverage-16fe690b \
  .reference/s03-current-coverage-16fe690b/inventory.json.gz
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  .reference/s03-current-coverage-16fe690b/inventory.json.gz \
  --work .reference/s03-current-coverage-16fe690b --controls
python3 -B tools/reference/s03_mapping_dispositions.py \
  --work .reference/s03-current-coverage-16fe690b \
  --inventory .reference/s03-current-coverage-16fe690b/inventory.json.gz \
  --output .reference/s03-current-coverage-16fe690b/mapping-dispositions.json --write
python3 -B tools/decision-coverage/s03_current_release_scopes.py \
  --binary .reference/s03-current-coverage-16fe690b/target/release/tdnsd \
  --profile .reference/s03-current-coverage-16fe690b/inventory.profdata \
  --inventory .reference/s03-current-coverage-16fe690b/inventory.json.gz \
  --output .reference/s03-current-coverage-16fe690b/release-scope-mapping.json \
  --controls
```

The inventory check passed 15 rejection controls. The mapping check passed 16.
The parser suite passed 26 tests. These checks validate inventory integrity
and mapping provenance; none grants daemon behavior, MC/DC, slice acceptance,
or release coverage credit.
