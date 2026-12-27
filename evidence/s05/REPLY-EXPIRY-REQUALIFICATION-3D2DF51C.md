# Requalification for the inclusive RRSIG-expiry reply change

This historical assessment supported the 34 checks at `8eb967d1`.
The [ECS](ECS-ROUTE-REPLAY-A7330B6F.md) and [signed-route](SIGNED-ROUTES-A7330B6F.md)
replays have since replaced all 16 schedules below. Current verification
requires exact runtime bindings for the new captures.

At candidate `8eb967d1`, the runtime objects matched the fetched
`a79ca09e` tip. The `d91aae8d` ECS and signed-denial Rust reports predate
`3d2df51c`, which changes `reply.rs` to allow a newly authenticated secure
answer at the inclusive RRSIG expiration second and to use one time snapshot
for eligibility and rendered TTLs.

The recorded assertions remain applicable to the changed runtime for the
16 listed schedules. Their capture sources create one-hour signatures, and
the bound capture workers have a timeout no greater than 180 seconds. The
Rust positive fixture peer backdates inception by 60 seconds, so the
conservative expiry margin is at least 3,300 seconds for every successful
target process. The schedules exercise short DNS RRset TTLs and cache expiry;
they do not exercise an RRSIG at its expiration boundary. Their reports also
record independent fixture-chain checks. The reply change therefore cannot
change these campaign replies or their TTL assertions.

| Campaign | Case | Schedule |
| --- | --- | --- |
| [Encrypted signed denial](encrypted-zero-denial/README.md) | `S05-STALE-ZERO-DENIAL` | `encrypted-scoped-zero-refresh-v1` |
| [Checked ECS routes](checked-ecs-routes/README.md) | `S05-ECS-001` | `checked-cd-route-cache-v1` |
| [Expired outside source](expired-short-source/README.md) | `S05-ECS-001` | `expired-narrow-outside-socket-v1` |
| [Expired covered source](expired-inside-source/README.md) | `S05-ECS-001` | `expired-narrow-covered-socket-v1` |
| [Short-source routes](short-source-routes/README.md) | `S05-ECS-001` | `short-source-socket-eligibility-v1` |
| [Short-source views](short-source-views/README.md) | `S05-ECS-001` | `short-source-view-transitions-v1` |
| [Absent peer ECS views](absent-peer-ecs-views/README.md) | `S05-ECS-001` | `absent-peer-ecs-view-transitions-v1` |
| [Pinned positive PQ](pinned-pq-positive/README.md) | `S05-PQ-DNSSEC-001` | `pinned-positive-algorithm-interop-v1` |
| [Source-zero routes](source-zero-routes/README.md) | `S05-ECS-001` | `source-zero-route-chronology-v1` |
| [Broad-scope expiry](broad-expiry-routes/README.md) | `S05-ECS-001` | `live-narrow-after-broad-expiry-v1` |
| [Special sources and caps](special-source-cap-routes/README.md) | `S05-ECS-001` | `special-source-and-cap-routes-v1` |
| [Exact and overlapping sources](exact-overlap-routes/README.md) | `S05-ECS-001` | `exact-and-overlap-query-forms-v1` |
| [Broad-first publication](broad-first-routes/README.md) | `S05-ECS-001` | `held-broad-first-publication-v1` |
| [Overlap views](overlap-views/README.md) | `S05-ECS-001` | `public-overlap-in-private-views-v1` |
| [IPv6 encrypted denial](ipv6-encrypted-zero-denial/README.md) | `S05-STALE-ZERO-DENIAL` | `ipv6-encrypted-scoped-zero-refresh-v1` |
| [Source-zero views](source-zero-views/README.md) | `S05-ECS-001` | `source-zero-private-view-lifecycle-v1` |

The [historical checker](../../tools/reference/reply_expiry_requalification.py)
enforces this allowlist, the recorded `d91aae8d`
runtime snapshot, the exact single-file runtime delta, the one-hour fixture
source and capture timeout. Every other stale runtime remains rejected. This
requalification preserves the recorded comparisons; it does not close
compatibility deviations, independent review, or S05 acceptance.
