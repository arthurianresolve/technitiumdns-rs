# MI-003 unpooled native recovery checkpoint

For `S05-FORWARD-003`, both [original observations](../README.md) remain
byte-identical to the frozen pair captured at `aaf22e8c`. Four fresh Rust
processes used one immutable default-feature daemon built at `95232e6b`;
its hash was checked after every capture. Each process used a fresh isolated
loopback network. [Execution metadata](execution.json) pins the complete runtime,
capture inputs, build and observation digests. No original runner was executed.

All 48 client replies matched within the declared TTL bounds. The six records
contain 24 cold POSTs and zero warm POSTs. Successful TLS connections per process
remain one for the original, four for Rust default and two for Rust reuse. No
connection remained live after shutdown. The view-isolation count difference
remains pending independent review.

The separate [native recovery qualification](../../doh-native-unpooled-95232e6b.json)
records 220 passing executions across eleven schedules and 1,235 passing
workspace tests, with 16 ignored checks. It retains an earlier intermittent
no-reply assertion as an unresolved reproduction gap. Original reset and
idle-close/resumption counterparts remain uncaptured. This count comparison
grants no matched-load performance, MC/DC or acceptance credit.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-95232e6b
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

Both commands passed. Four test methods exercise 24 rejection controls.
