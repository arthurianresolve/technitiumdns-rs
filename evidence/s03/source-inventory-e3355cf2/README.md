# S03 source inventory at `e3355cf2`

This verified inventory starts the next S03 cohort. The production daemon was
built with the separate pinned optional nightly condition mapper; the source
parser was built with locked offline Rust 1.99.1. The [execution record](execution.json)
retains the missing-parser attempt and private log digests. Fifteen rejection
controls and independent reconstruction from the retained build, ELF, parser,
LLVM exports and named folds passed.

The inventory contains 213 source files, 28,791 source facts and 3,417 compiled
branch occurrences. Seven mapping functions remain ambiguous and 128 functions
have no linked counters. No critical denominator or accepted pair is claimed.

The [build](build.json), [summary](summary.json) and compressed inventory remain
separate from the current registered S03 cohort. Its ordinary baseline,
physical mapping and fresh process controls still need requalification before
`s03_cohort.py` or a campaign baseline can advance. Aggregate verification
therefore continues to reject the earlier S03 source binding.

```sh
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  evidence/s03/source-inventory-e3355cf2/inventory.json.gz --controls
```

Raw build artifacts, profiles and the parser remain outside Git. Independent
source, tool, mapping and observer review and slice acceptance remain open.

After merging the schema-3 qualification policy, the inventory was derived
again from the same retained build and raw observations. Fifteen controls and
raw reconstruction passed again. The build remains at `e3355cf2` with its
original schema-2 snapshot. [The earlier derivation](inventory-pre-schema3.json.gz)
is preserved. This is an offline policy replay, not an additional build or
behavior execution.
