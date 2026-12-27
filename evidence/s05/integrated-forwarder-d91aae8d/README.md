# Forwarding replay after the DNSSEC lifetime correction

The [build record](build.json) binds the release daemon, fixture-root
daemon, cache observer and validation peer to `d91aae8d` and Rust 1.99.1.
All 34 capture inputs match the [previous build](../integrated-forwarder-608c18b5/build.json).
The [lifetime correction](../denial-corpus-647fc959/README.md) changed the
runtime and required fresh observations.

| Isolated loopback workload | Result |
| --- | --- |
| [Release A](run-a.json) and [B](run-b.json) | All 57 forwarding tests passed. Both trials reproduced the frozen FIFO, SIEVE and retry outcomes. |
| [Signed A](integrated-a.json) and [B](integrated-b.json) | Each pass reproduced 109 ordered results with 47 authority controls. The 32 RRSIG differences per pass still need review. |
| [Zero-TTL denials](comparison.json) and [cache observations](cache.json) | Across 16 publications, NXDOMAIN and NODATA removed the covering entry and retained the disjoint entry. |
| Signed DoT and DoH/2 | Overlap, exact-source and zero-cap schedules produced 512 replies and 256 observed cache selections. |

The [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
describes the build roles. Run
`python3 -B tools/reference/verify_integrated_forwarder.py` from the repository
root with Git history available. The checker verifies 162 distinct daemon
processes in the signed, encrypted ECS and zero-TTL schedules. The results
cover these schedules only. Independent review and S05 acceptance remain open.
