# Default-feature cache and UDP replay at `d91aae8d`

The [13 schedules](schedules.json.gz) ran twice on the stock daemon and
twice on the cache observer in isolated loopback namespaces. All 52 runs
passed across 72 daemon processes. The observer recorded 108 snapshots.
The [fixture-root campaign](../cache-state-d91aae8d/report.json) used a
separate build.

## Literal UDP source-port reuse

For S05-SHARING-002, [stock A](udp-reuse-stock-a.json),
[stock B](udp-reuse-stock-b.json), [observer A](udp-reuse-observer-a.json)
and [observer B](udp-reuse-observer-b.json) each exercised a complete late
reply and truncated packets of three bytes and one byte. Every trial reused
the source port with a different transaction ID after the old query finished.

All eight clients waited through the 100 ms hold without retrying. Each
received `192.0.2.2` at TTL 60 after the correct reply and read it warm
without further upstream work. All 14 observer snapshots were free of
failure entries. S05-UDP-STALE-ID and S05-UDP-STALE-MALFORMED still need
[review](../COMPATIBILITY-ADJUDICATION.md).

Follow the [earlier procedure](../cache-default-608c18b5/README.md#reproduction)
at `d91aae8d` with locked Rust 1.99.1 builds. The [exporter](../../../tools/reference/export_default_cache.py)
reconstructed all five files from the retained inputs. Run
`python3 -B tools/reference/verify_s05_gap_evidence.py` from the checkout
containing these reports to verify the schedules, signed authority controls
and historical regressions.
