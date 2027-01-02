# S03 source and release mapping refresh at `4689c2e4`

This refresh rebuilds the optimized condition-instrumented daemon and source
inventory from `4689c2e45a2c3ce8ea0f4381682e16afacea9473`. The retained build
uses Linux x86_64, default features, locked offline dependencies, release
optimization, and `nightly-2026-11-09` condition instrumentation. The binary
SHA-256 is
`d23ddc70efec59b80809580416072b257ff6e3f3f02e13a44b4c041c33612532`; the
inventory SHA-256 is
`e4d8df51cb6a8421f6013cf61bcc36006404061007de95f7bb1ca8e3163f2800`.

The source-inventory parser was tested and built under Rust 1.99.1. The
inventory binds the source tree, executable, profile, parser, LLVM tools,
linker records, mapping format inputs, and source crosswalk. The inventory
verifier passed its 15 rejection controls, the six-scope mapper passed 16
controls, and all 26 parser tests passed.

## Inventory and six-scope map

The inventory covers 222 Rust source files, 2,796 compiled source spans,
3,700 branch occurrences, and 4,034 LLVM file records. All emitted project
and vendor file records resolve. It retains 127 functions without linked
counters and six ambiguous physical mapping functions. These remain
unmeasured; they are not measured zero.

The six-scope map has 889 unique candidate source spans across 1,299 scope
memberships. Per-scope totals are source spans, compiled occurrences, and
source decision facts:

| Scope | Source spans | Compiled occurrences | Source decision facts |
| --- | ---: | ---: | ---: |
| S03-RECURSE | 121 | 189 | 79 |
| S03-UDP | 167 | 323 | 132 |
| S03-UDP-DEST | 22 | 32 | 12 |
| S03-EGRESS | 593 | 881 | 400 |
| S03-EARLY | 197 | 356 | 169 |
| S03-TLS-POLICY | 199 | 203 | 155 |

The release-wide source crosswalk has 829 exact decision-fact matches and
1,349 exact condition-fact matches. It also retains 1,447 sites with only
enclosing or nested condition-fact candidates and 60 sites with multiple
exact condition-fact candidates. These are source crosswalk results, not
reviewed condition-to-occurrence attribution.

Ownership and classification remain incomplete. The map retains 58 files
shared by S03 and S05, 1,040 compiled sites awaiting function-level owner
review, 15 competing function-owner proposals, three candidate relocations,
and 19 transport files with compiled functions lacking a current function
anchor. It finds zero unmapped release sites inside the selected candidate
files, but that does not classify the full source inventory or establish a
critical denominator. There are zero accepted pair credits; the denominator
and coverage percentage remain unset.

No operational six-scope profiles are included. The startup profile only
exercises `tdnsd --help`; historical listener, HTTP, admission, and resolver
observations remain tied to their own source revisions. A separate fresh
Q045 [UDP destination release capture](../udp-destination-daemon-current-4689c2e4.json)
uses this exact binary and inventory. It records two candidate destination
pairs, with zero accepted pair credit and independent review still pending.
This inventory refresh alone provides no daemon behavior or MC/DC credit.

## Reproduction

Use a clean checkout at the recorded commit, Rust 1.99.1, the pinned
`nightly-2026-11-09` LLVM tools, and locked offline dependencies. Use a new
ignored output directory for the instrumented build.

```sh
python3 -B tools/decision-coverage/s03_build_inventory.py \
  .reference/s03-current-coverage-4689c2e4
CARGO_TARGET_DIR="$PWD/.reference/s03-current-coverage-4689c2e4/parser-target" \
  cargo +1.99.1 test --locked --offline \
  --manifest-path tools/decision-coverage/source-inventory/Cargo.toml
CARGO_TARGET_DIR="$PWD/.reference/s03-current-coverage-4689c2e4/parser-target" \
  cargo +1.99.1 build --locked --offline \
  --manifest-path tools/decision-coverage/source-inventory/Cargo.toml
python3 -B tools/decision-coverage/s03_refresh_inventory.py \
  .reference/s03-current-coverage-4689c2e4 \
  .reference/s03-current-coverage-4689c2e4/inventory.json.gz
cmp .reference/s03-current-coverage-4689c2e4/inventory.json.gz \
  evidence/s03/current-refresh-4689c2e4/inventory.json.gz
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  evidence/s03/current-refresh-4689c2e4/inventory.json.gz \
  --work .reference/s03-current-coverage-4689c2e4 --controls
python3 -B tools/reference/s03_mapping_dispositions.py \
  --work .reference/s03-current-coverage-4689c2e4 \
  --inventory evidence/s03/current-refresh-4689c2e4/inventory.json.gz \
  --output evidence/s03/current-refresh-4689c2e4/mapping-dispositions.json
python3 -B tools/decision-coverage/s03_current_release_scopes.py \
  --binary .reference/s03-current-coverage-4689c2e4/target/release/tdnsd \
  --profile .reference/s03-current-coverage-4689c2e4/inventory.profdata \
  --inventory evidence/s03/current-refresh-4689c2e4/inventory.json.gz \
  --output evidence/s03/current-refresh-4689c2e4/release-scope-mapping.json \
  --verify \
  --controls
```

The committed build and inventory records retain hashes for the inputs needed
to replay the checks. Raw compiler profiles, executable, exports, and logs
remain under `.reference`.

Reproduce the separate Q045 wildcard/concrete release capture in an isolated
loopback namespace, then replay its four raw profiles:

```sh
unshare -Urn python3 -B tools/decision-coverage/s03_daemon_udp_destination_current.py \
  --binary .reference/s03-current-coverage-4689c2e4/target/release/tdnsd \
  --build .reference/s03-current-coverage-4689c2e4/build.json \
  --inventory evidence/s03/current-refresh-4689c2e4/inventory.json.gz \
  --work .reference/s03-current-destination-4689c2e4-r3 \
  --output evidence/s03/udp-destination-daemon-current-4689c2e4.json
python3 -B tools/decision-coverage/s03_daemon_udp_destination_current.py \
  --replay \
  --binary .reference/s03-current-coverage-4689c2e4/target/release/tdnsd \
  --build .reference/s03-current-coverage-4689c2e4/build.json \
  --work .reference/s03-current-destination-4689c2e4-r3 \
  --output evidence/s03/udp-destination-daemon-current-4689c2e4.json
```
