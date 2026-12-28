# Default cache and UDP reuse at `68857437`

The [build record](build.json) binds a default-feature release daemon and
a separate development observer to the same committed runtime. Both used
fresh targets and locked offline Rust 1.99.1. The release executable was
saved before compiling integration tests. Neither build enabled fixture roots.

The [13 schedules](schedules.json.gz) ran twice per role, covering 52 runs,
72 fresh daemons and 108 cache snapshots. Four more captures exercised
literal UDP port reuse in eight daemons. Both the [stock](udp-reuse-stock-a.json)
and [observer](udp-reuse-observer-a.json) runs rejected late replies from
the previous transaction and held the client through the 100 ms delay.
The current answer was reusable without a new peer request. The
[plain retry comparison](../plain-retry-cache/README.md) uses the same
executables for a separate eight processes.

Follow the [capture procedure](../cache-default-608c18b5/README.md#reproduction)
with the profiles above, separate targets and new output directories.
The exporter and its audit reproduced all five public reports from local
captures. The [previous group](../cache-default-68dc24e0/README.md) retains
its own digests. Check the synthetic records from the repository root.

```sh
python3 -B tools/reference/verify_s05_gap_evidence.py
python3 -B tools/reference/verify_plain_retry.py
PYTHONPATH=tools/reference python3 -B -m unittest test_s05_gap_evidence test_plain_retry
```

The UDP and retry differences still need independent review. This run
provides no performance, decision coverage or slice acceptance credit.
