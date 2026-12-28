# Route, cache and ECS replay at `0ffdc971`

For Q027, Q043 and Q044, the stock and instrumented Rust daemons repeated
the [twelve route schedules](ECS-ROUTE-REPLAY-A7330B6F.md) with the same
original controls. Each current Rust capture carries the producer,
runtime, build and role. The [exporter](../../tools/reference/export_ecs_route_replay.py)
checks the raw records locally. The [offline reader](../../tools/reference/paired_rust_reports.py)
checks all three earlier digests before loading the new records. Original
answers and direct cache observations stay separate from the Rust results.

Across the twelve schedules, 8,832 Rust processes exercised 4,416 profiles.
The comparison covers 30,720 paired client replies. Nine summaries matched
the previous comparisons exactly. The other three changed only in TTL
observations. The [source-zero views](source-zero-views/rust-0ffdc971.json.gz)
also retain the [listener and policy witnesses](source-zero-views/witnesses-0ffdc971.json.gz).

## TTL observations

The comparison counts below are differences between Technitium and stock
Rust. A zero is a measured result for these trials.

| Schedule | Prior TTL differences | New TTL differences | Largest new warm difference |
|---|---:|---:|---:|
| [Covered client after expiry](expired-inside-source/comparison-0ffdc971.json) | 192 | 96 | 0 s |
| [Shorter source across views](short-source-views/comparison-0ffdc971.json) | 192 | 0 | 0 s |
| [Peer omitted ECS](absent-peer-ecs-views/comparison-0ffdc971.json) | 192 | 0 | 0 s |

Each view schedule still recorded 1,152 Technitium and 2,160 Rust peer
queries. Technitium forwarded zero public ECS leaf queries and Rust
forwarded 480. The 96 remaining TTL differences in the covered-client
schedule coexist with address and EDE differences. These observations
cannot establish a general TTL improvement.

## Signed routes

The [six signed schedules](SIGNED-ROUTES-A7330B6F.md) were also repeated.
The Rust pairs cover zero-cap coexistence (128 processes), signed
zero-denial (32), pinned positive validation (24), checked ECS routes
(192), encrypted denial (192) and IPv6 encrypted denial (192).
Coexistence and signed zero-denial each have a second independent pair.
The [forwarder](integrated-forwarder-0ffdc971/README.md) records its own
encrypted ECS profiles and role-specific build receipts.

Run `python3 -B tools/reference/verify_s05_followups.py` from the repository
root. The [adjudication queue](COMPATIBILITY-ADJUDICATION.md) retains
differences in ECS disclosure, peer work, DO and cached state for review.
