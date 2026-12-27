# ECS route and view replay at `608c18b5`

For `S05-ECS-001` (Q043 and the signed cases under Q044), 8,832 fresh
Rust processes covered 4,416 profiles. Each profile paired the stock
daemon with a cache observer. The 30,720 comparisons below count each
Technitium and stock Rust reply pair once. The observer checked internal
state and public results separately. Parent controls and readiness probes
are excluded from the reply count.

**Ten of twelve comparisons reproduced every archived summary field.**
The other two differed only in TTL measurements. This confirms the
recorded behavior differences for these workloads. Independent review
and integrated acceptance remain open.

| Workload | Rust processes | Paired replies | Evidence |
| --- | ---: | ---: | --- |
| [Shorter source](short-source-routes/README.md) | 384 | 480 | [Reports](short-source-routes/rust-608c18b5.json.gz) · [Comparison](short-source-routes/comparison.json) |
| [Outside client after expiry](expired-short-source/README.md) | 192 | 192 | [Reports](expired-short-source/rust-608c18b5.json.gz) · [Comparison](expired-short-source/comparison.json) |
| [Covered client after expiry](expired-inside-source/README.md) | 192 | 288 | [Reports](expired-inside-source/rust-608c18b5.json.gz) · [Comparison](expired-inside-source/comparison.json) |
| [Shorter source across views](short-source-views/README.md) | 384 | 960 | [Reports](short-source-views/rust-608c18b5.json.gz) · [Comparison](short-source-views/comparison-608c18b5.json) |
| [Peer omitted ECS](absent-peer-ecs-views/README.md) | 384 | 960 | [Reports](absent-peer-ecs-views/rust-608c18b5.json.gz) · [Comparison](absent-peer-ecs-views/comparison-608c18b5.json) |
| [Source zero](source-zero-routes/README.md) | 192 | 384 | [Reports](source-zero-routes/rust-608c18b5.json.gz) · [Comparison](source-zero-routes/comparison.json) |
| [Expired broad scope](broad-expiry-routes/README.md) | 192 | 384 | [Reports](broad-expiry-routes/rust-608c18b5.json.gz) · [Comparison](broad-expiry-routes/comparison.json) |
| [Special sources and caps](special-source-cap-routes/README.md) | 2,688 | 4,032 | [Reports](special-source-cap-routes/rust-608c18b5.json.gz) · [Comparison](special-source-cap-routes/comparison.json) |
| [Exact and overlapping sources](exact-overlap-routes/README.md) | 768 | 2,112 | [Reports](exact-overlap-routes/rust-608c18b5.json.gz) · [Comparison](exact-overlap-routes/comparison.json) |
| [Broad publication first](broad-first-routes/README.md) | 384 | 960 | [Reports](broad-first-routes/rust-608c18b5.json.gz) · [Comparison](broad-first-routes/comparison.json) · [Observations](broad-first-routes/witnesses-608c18b5.json.gz) |
| [Overlap across views](overlap-views/README.md) | 1,536 | 7,680 | [Reports](overlap-views/rust-608c18b5.json.gz) · [Comparison](overlap-views/comparison.json) · [Observations](overlap-views/witnesses-608c18b5.json.gz) |
| [Source zero across views](source-zero-views/README.md) | 1,536 | 12,288 | [Reports](source-zero-views/rust-608c18b5.json.gz) · [Comparison](source-zero-views/comparison.json) · [Observations](source-zero-views/witnesses-608c18b5.json.gz) |
| **Total** | **8,832** | **30,720** | |

## What changed

Both [shorter-source views](short-source-views/comparison-608c18b5.json)
and [views without peer ECS](absent-peer-ecs-views/comparison-608c18b5.json)
had 192 TTL differences in 960 paired replies. The archived totals were
[168](short-source-views/comparison.json) and
[167](absent-peer-ecs-views/comparison.json), respectively. In each replay,
96 warm right-view replies carried 117 seconds in Technitium and 118 in
Rust. Another 96 warm left-view replies carried 89 and 90 seconds.
The maximum warm difference remained one second. Stock and observer
TTLs agreed in both replays. The absent-peer campaign previously recorded
a maximum one-second stock-to-observer difference.

Each replay recorded 1,152 Technitium and 2,160 Rust peer queries.
The original forwarded no public ECS leaf queries. Rust forwarded 480 in
each replay. The recorded address, flag, scope and work differences across
the twelve campaigns remain subject to the [adjudication queue](COMPATIBILITY-ADJUDICATION.md).

## Reproduction and integrity

The Rust producer was `608c18b52783ccaefe7a9df9995f0f2b38a7ff45`.
Both isolated Rust 1.99.1 builds used the locked offline dev profile
and `tdns-resolver/fixture-roots`. Only the observer used the
[cache instrumentation](../../tools/reference/observe_s05_cache.py).
The workload, original reports, parent controls and archived Rust captures
retain their original digests. The replay reused the frozen Technitium
results. All 8,832 Rust process IDs and synthetic trust anchor hashes
were distinct. In the 1,536 source-zero view trials, the measured interval
from priming to the expiry check ranged from 2,400.3 to 2,424.1 ms.

The [exporter](../../tools/reference/export_ecs_route_replay.py) checks
the actual binaries, build records, source identities and per-trial
reports, then invokes each campaign's packet, signature and settings audit.
It exports synthetic reports and, where required, ordered publication,
socket or expiry observations. Keys, configurations and raw captures stay
outside Git. To repeat the private audit, use six capture directories named
`<campaign>-<role>-<position>` under the raw root. Roles are `stock` and
`observer`. Positions are `default`, `conditional` and `native`. For example,

```sh
python3 tools/reference/export_ecs_route_replay.py broad_first "$RAW" "$NEW_OUTPUT" \
  --stock "$STOCK" --observer "$OBSERVER"
```

The [offline reader](../../tools/reference/ecs_route_reports.py) checks
the compressed digests before decompression. Each verifier binds new Rust
observations to its original controls and checks the current runtime.
Archive mode rechecks the previous Rust reports and observations against
their own commits. The following command runs both modes and the mutation
tests without the capture environment.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_ecs_route_reports test_paired_rust_reports test_capture_process \
  test_short_source_ecs test_expired_short_source test_expired_inside \
  test_short_source_views test_absent_peer_ecs_views test_source_zero_routes \
  test_broad_expiry_routes test_special_source_cap test_exact_overlap \
  test_broad_first test_overlap_views test_source_zero_views
```
