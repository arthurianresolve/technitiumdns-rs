# MI-003 after shared reply caching

For S05-FORWARD-003, both [original observations](../README.md) remain
byte-identical to the frozen pair at `aaf22e8c`. Four fresh Rust processes
used one frozen default-feature binary from `7581a177`, checked after
every trial. Each process ran on its own isolated loopback network.
[Execution metadata](execution.json) records the source, dependencies,
build and observation digests.

The comparison matched 48 replies within the declared TTL bounds and
observed 24 cold POSTs and zero warm POSTs. Successful TLS connections
per process remained one for the original, four for Rust by default and
two for Rust with per-view reuse enabled. No connection remained live
after shutdown. The existing difference in connection sharing remains
pending review. This sequential case grants no matched-load performance
or acceptance credit.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-7581a177
```
