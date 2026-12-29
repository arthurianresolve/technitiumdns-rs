# MI-003 interrupted UDP observation checkpoint

Both [original observations](../README.md) remain byte-identical to the frozen
pair captured at `aaf22e8c`. Four fresh Rust processes used one immutable
default-feature daemon built at `9962a029`; its hash was checked after every
capture. Each process used a fresh isolated loopback network. No original runner
was executed. [Execution metadata](execution.json) pins runtime objects, capture
inputs, binaries and observation digests.

The six records match 48 client replies within the declared TTL bounds, with
24 cold POSTs and zero warm POSTs. TLS connections per process remain one for
the original, four for Rust default and two for Rust reuse. No peer TLS owner
remains after shutdown. The view-isolation count difference still needs
independent review.

The separate [observer qualification](../../doh-udp-observation-9962a029.json)
records actual interrupted UDP reads, three real-socket observer controls and
the rejection of one-shot and deadline-resetting receive policies. All 580
fixed-artifact DoH test executions and 1,238 workspace tests passed, with 16
ignored checks. The older `60218123` receive outcome remains unclassified.
Original reset/resumption counterparts remain uncaptured. This count comparison
grants no matched-load performance, MC/DC or acceptance credit.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-9962a029
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

Both commands passed. Four test methods exercise 24 rejection controls.
