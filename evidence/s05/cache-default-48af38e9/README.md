# Default cache and UDP replay at `48af38e9`

After the signature-expiry correction, the stock daemon and cache observer
each ran the [13 schedules](schedules.json.gz) twice in isolated loopback
namespaces. The 52 runs covered 72 daemon processes and 108 observer
snapshots. The [checker](../../../tools/reference/verify_s05_gap_evidence.py)
also verified the two signed authority replays against their separate
[fixture-root build](../integrated-forwarder-a7330b6f/build.json).

## S05-SHARING-002

[Stock A](udp-reuse-stock-a.json), [stock B](udp-reuse-stock-b.json),
[observer A](udp-reuse-observer-a.json) and [observer B](udp-reuse-observer-b.json)
each covered a delayed complete reply and truncated packets of three bytes
and one byte. Every run reused the source port with a different transaction
ID after the old query completed. All eight clients waited through the
100 ms hold without an early reply or extra peer work. Each received
`192.0.2.2` at TTL 60 and read it warm without another peer query. The 13
observer snapshots contained no failure entries. Both UDP differences
await [review](../COMPATIBILITY-ADJUDICATION.md).

## Reproduction and reuse

Follow the [capture procedure](../cache-default-608c18b5/README.md#reproduction)
at `48af38e9` with locked offline Rust 1.99.1 and separate empty targets.
The first attempt stopped during fixture validation because the sparse
checkout omitted the S00 reproduction record. After restoring the reference
inputs from Git, the [exporter](../../../tools/reference/export_default_cache.py)
reconstructed all five files from the retained captures.

The [plain-retry comparison](../plain-retry-cache/README.md) reused both
executables. The [encrypted-padding regression](../encrypted-padding/README.md)
rebuilt the ordinary daemon independently and checked its digest against
the stock runs. The [previous reports](../cache-default-d91aae8d/README.md)
retain their original build identities.
