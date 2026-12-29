# MI-003 native and explicit TLS recovery checkpoint

For `S05-FORWARD-003`, both [original observations](../README.md) remain
byte-identical to the frozen pair captured at `aaf22e8c`. Four fresh Rust
processes used one immutable default-feature daemon built at `d30a3e5b`,
with its hash checked after each capture. Each process ran in a fresh
isolated loopback network. [Execution metadata](execution.json) records
the complete runtime source, producer hashes, build and observation digests.

The comparison matched all 48 client replies within the declared TTL bounds.
It observed 24 cold POSTs and zero warm POSTs. Successful TLS connections per
process remained one for the original, four for Rust by default and two for
Rust with per-view reuse enabled. No connection remained live after shutdown.
The difference in cross-view connection sharing remains pending review.

The separate [native and explicit TLS 1.3 recovery record](../../doh-native-resumption-d30a3e5b.json)
contains 140 passing executions across seven candidate schedules and the
1,231-test workspace run, with 16 ignored checks. Original reset/resumption
counterparts remain uncaptured. This sequential count comparison grants no
matched-load performance, MC/DC or slice acceptance credit.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-d30a3e5b
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

Both commands passed. The four test methods exercise 24 rejection controls.
