# Forwarding and cache replay after resource reporting changes

The [build record](build.json) binds the daemon, signed fixture build,
cache observer and authority peer to `608c18b5` and Rust 1.99.1.
All 34 capture inputs match the [previous replay](../integrated-forwarder-06127c1f/build.json).
The previous runtime remains digest-pinned.

| Isolated loopback workload | Verified result |
|---|---|
| [Release A](run-a.json) and [release B](run-b.json) | FIFO, SIEVE and retry outcomes matched the frozen schedule. All 57 release forwarding tests passed. |
| [Signed A](integrated-a.json) and [signed B](integrated-b.json) | Each reproduced 109 ordered results and checked 47 authority controls. The 32 signature differences per run remain under review. |
| [Zero-TTL denials](comparison.json) and [cache observations](cache.json) | Sixteen publications removed the covering entry and retained the disjoint entry across NXDOMAIN and NODATA. |
| DoT and DoH/2 | Overlap, exact and zero-cap schedules produced 512 replies and 256 observed selections. |

The observer build initially lacked its target directory. An invocation
without the parent namespace identity then stopped before capture.
Both observer trials ran again in separate loopback namespaces.
Neither setup failure contributes observations. The separate waiter
retry timing campaign contributes no results to this comparison.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` from the
repository root. The [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
describes the build roles. Independent review and acceptance remain open.
