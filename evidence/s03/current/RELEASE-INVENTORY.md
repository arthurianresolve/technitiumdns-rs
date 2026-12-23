# Default-daemon release source and branch inventory

The [release inventory](release-inventory.json) extends the three existing
S03 maps to every LLVM file record under `crates/` in the same default-feature
Linux daemon. Runtime commit remains
`b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`, executable SHA-256
`493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.
No source, compiler option, executable or profile observation was replaced.

The [file census](release-source-files.tsv) retains all 157 tracked project
Rust files at that snapshot, plus 113 emitted vendor files. `not exported`
means that the LLVM export has no file record. It is distinct from an emitted
file containing zero branch records. Neither state establishes an empty
critical scope or authorizes an exclusion. The source-only decisions and
build participation of those files still require review.

| Project-file partition | Files | Source spans | File records | Compiled branch slots | Folded records |
| --- | ---: | ---: | ---: | ---: | ---: |
| Existing primary, transport and shared maps | 24 | 967 | 1,444 | 1,269 | 175 |
| Added files | 41 | 1,141 | 1,559 | 1,382 | 177 |
| All emitted project files | 65 | 2,108 | 3,003 | 2,651 | 352 |

The inventory preserves the earlier maps through their exact digests and
reuses their compiled identities. It stores new occurrences only for the
added files. Every file record reconciles to a compiled symbol and branch
index or a named `Folded - Ignored` annotation in an unused function. There
are no unattributed file records. Folded records receive no pair credit.

Each of the 669 compiled functions with mapped project branches has a separate
digest of its ordered project branch indices, source paths and complete spans from the function
export. The verifier reconstructs these digests from the combined maps.
This detects changed indices or coordinates independently of the file-record
partition, including changes that preserve its counts.

The linked-counter scan covers the same executable arrays: 47,512 profile
records and 94,417 counters. The 100 selected function names without linked
records account for 341 mapped slots, including 189 in the added files.
Those slots have no measured zero or per-case observation in this inventory.
Similarity to another symbol does not supply a counter or a caller proof.
The [link diagnostics](LINK-DIAGNOSTICS.md) also find 253 names with linked
records but no standalone function symbols. Controlled linker removal and
inlining demonstrate why symbol absence cannot authorize an exclusion.

Two emitted project files have no exported branches:
`crates/tdns-wire/src/ttl.rs` and `crates/tdnsd/src/blocking/advanced.rs`.
The 92 project files marked `not exported` remain visible in the census.
They include test paths and feature/module sources; path placement alone
does not determine their compilation or criticality.

The added files cover authority state and replies, cache scope and eviction,
policy selection and refresh, engine admission helpers, native resolver
configuration, workers, validation, reply shaping, ECS decoding and daemon
lifecycle. Their 1,141 exported spans still need responsibility and criticality
classification. The inventory assigns no default owner or exclusion based on
the filename. The existing six-scope and shared responsibility reviews retain
their earlier limits.

The 113 emitted vendor files contribute 2,164 file records, retained as an
explicit ownership boundary. Review project-owned patches in those files
before assigning responsibility. This census does not classify supplier
internals, generated/external source or local dependency changes out of scope.

## Verification and remaining work

This is a structural inventory. It records no new application execution,
condition pair, approved classification or release percentage. The primary and
supplementary ledgers and the [shared ledger](README.md#shared-slot-measurements-and-isolated-pairs)
retain separate evidence and await independent review. The added branch slots need their
own per-case observations and invocation proofs. Source-only constructs,
including returned Booleans, callbacks, patterns and propagated exits, must
be reconciled before the release critical denominator can close.

The verifier requires every emitted file, including the two with zero branch
records. It checks the complete tracked project source census, exact source
hashes, prior-map partition, ordered function mappings, disjoint compiled
slots, folded/live separation and linked-counter bounds and identities.
Controls reject missing files, duplicate slots, aliases to earlier maps,
changed spans, fabricated numeric values and premature coverage claims.

On `8ea3a4c678d972c9cf450ac3b6e284b7e87674e2` with these inventory changes,
all 14 focused mutation tests and the full 601-test evidence verifier passed.
A second executable scan reproduced the inventory byte for byte. The
existing primary and shared ledgers retained their previous results.

To reproduce from the retained executable and inventory profile, place
byte-identical copies of the committed map, scopes, linked-counter,
transport-extension and shared-inventory reports in the work directory.
The source census and Rust files must match the pinned snapshot.

```sh
python3 -B tools/decision-coverage/s03_release_inventory.py \
  .reference/nightly/release/tdnsd .reference/current --replay
python3 -B tools/reference/verify_current_transport.py
```

The first command reads the executable again; the second validates the
committed reports offline. Fresh captures or changed sources require a new
census and mapping review. The current critical denominator remains unset.
