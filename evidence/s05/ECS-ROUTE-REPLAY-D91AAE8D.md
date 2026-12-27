# ECS route and view replay at `d91aae8d`

For `S05-ECS-001` (Q043 and Q044), 8,832 Rust processes exercised 4,416
profiles. Each profile ran once on the stock daemon and once with a cache
observer. The 30,720 paired replies compare Technitium with stock Rust.
Observer replies, parent controls and readiness probes are counted separately.

Ten schedules reproduced the original comparison summaries exactly.
Two differed only in TTL measurements. The [adjudication queue](COMPATIBILITY-ADJUDICATION.md)
tracks the remaining differences and independent decisions.

These reports remain applicable to the current reply runtime under the
[case-scoped requalification](REPLY-EXPIRY-REQUALIFICATION-3D2DF51C.md),
which proves that their one-hour signatures do not reach the changed expiry
boundary during any bounded capture worker.

| Workload | Rust processes | Paired replies | Evidence |
| --- | ---: | ---: | --- |
| [Shorter source](short-source-routes/README.md) | 384 | 480 | [Reports](short-source-routes/rust-d91aae8d.json.gz) · [Comparison](short-source-routes/comparison.json) |
| [Outside client after expiry](expired-short-source/README.md) | 192 | 192 | [Reports](expired-short-source/rust-d91aae8d.json.gz) · [Comparison](expired-short-source/comparison.json) |
| [Covered client after expiry](expired-inside-source/README.md) | 192 | 288 | [Reports](expired-inside-source/rust-d91aae8d.json.gz) · [Comparison](expired-inside-source/comparison.json) |
| [Shorter source across views](short-source-views/README.md) | 384 | 960 | [Reports](short-source-views/rust-d91aae8d.json.gz) · [Comparison](short-source-views/comparison-d91aae8d.json) |
| [Peer omitted ECS](absent-peer-ecs-views/README.md) | 384 | 960 | [Reports](absent-peer-ecs-views/rust-d91aae8d.json.gz) · [Comparison](absent-peer-ecs-views/comparison-d91aae8d.json) |
| [Source zero](source-zero-routes/README.md) | 192 | 384 | [Reports](source-zero-routes/rust-d91aae8d.json.gz) · [Comparison](source-zero-routes/comparison.json) |
| [Expired broad scope](broad-expiry-routes/README.md) | 192 | 384 | [Reports](broad-expiry-routes/rust-d91aae8d.json.gz) · [Comparison](broad-expiry-routes/comparison.json) |
| [Special sources and caps](special-source-cap-routes/README.md) | 2,688 | 4,032 | [Reports](special-source-cap-routes/rust-d91aae8d.json.gz) · [Comparison](special-source-cap-routes/comparison.json) |
| [Exact and overlapping sources](exact-overlap-routes/README.md) | 768 | 2,112 | [Reports](exact-overlap-routes/rust-d91aae8d.json.gz) · [Comparison](exact-overlap-routes/comparison.json) |
| [Broad publication first](broad-first-routes/README.md) | 384 | 960 | [Reports](broad-first-routes/rust-d91aae8d.json.gz) · [Comparison](broad-first-routes/comparison.json) · [Observations](broad-first-routes/witnesses-d91aae8d.json.gz) |
| [Overlap across views](overlap-views/README.md) | 1,536 | 7,680 | [Reports](overlap-views/rust-d91aae8d.json.gz) · [Comparison](overlap-views/comparison.json) · [Observations](overlap-views/witnesses-d91aae8d.json.gz) |
| [Source zero across views](source-zero-views/README.md) | 1,536 | 12,288 | [Reports](source-zero-views/rust-d91aae8d.json.gz) · [Comparison](source-zero-views/comparison.json) · [Observations](source-zero-views/witnesses-d91aae8d.json.gz) |
| **Total** | **8,832** | **30,720** | |

## TTL observations

| View schedule | Original comparison | [Previous replay](ECS-ROUTE-REPLAY-608C18B5.md) | This replay | Largest warm difference |
| --- | ---: | ---: | ---: | ---: |
| [Shorter source](short-source-views/comparison.json) | 168 | 192 | 192 | 1 second |
| [Peer omitted ECS](absent-peer-ecs-views/comparison.json) | 167 | 192 | 191 | 1 second |

Each count covers 960 paired replies. In both schedules 96 warm left-view
answers carried 89 seconds in Technitium and 90 in Rust. On the right,
Technitium returned 117 seconds. Rust returned 118 seconds in all 96
shorter-source cases and in 95 of the 96 cases without peer ECS. In the
remaining case stock Rust returned 117 and the observer returned 118.
All other stock and observer TTLs agreed.

Each schedule recorded 1,152 Technitium and 2,160 Rust peer queries.
Technitium forwarded zero public ECS leaf queries and Rust forwarded 480.
These observations describe the recorded schedules only.

## Capture and replay

Both builds used locked, offline Rust 1.99.1 with the fixture-root feature
at `d91aae8d28e465e4d20e400a8df135fea4fc4939`. The two builds had
separate targets. Only the observer used the [cache instrumentation](../../tools/reference/observe_s05_cache.py).
The process IDs and synthetic trust anchor hashes were distinct across
all 8,832 trials. In the 1,536 source-zero view trials the expiry check
occurred 2,400.2 to 2,440.3 ms after priming.

The first covered-client expiry run timed out waiting for a held peer
request on both default-route builds. The complete repeat passed all
192 trials with unchanged deadlines. No partial run contributed results.

The [exporter](../../tools/reference/export_ecs_route_replay.py) audited
the private trials before exporting normalized reports and observations.
The [capture instructions](ECS-ROUTE-REPLAY-608C18B5.md#reproduction-and-integrity)
still apply. The [reader](../../tools/reference/paired_rust_reports.py)
checks both generations of compressed reports before decoding the current
one. The verifier then compares the current Rust results with the frozen
Technitium controls. Archive mode checks the initial uncompressed captures.
