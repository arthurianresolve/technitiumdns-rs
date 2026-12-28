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

## Running captures under load

The [earlier incomplete schedules](ECS-ROUTE-REPLAY-A7330B6F.md#capture-failures-and-correction)
included concurrent view captures and a verifier running during severe
memory pressure. The [exporter](../../tools/reference/export_ecs_route_replay.py)
now takes an exclusive [Linux file lock](../../tools/reference/ecs_capture_slot.py)
for the six captures. Raw audits and the four large view verifiers take a
shared lock. The lock coordinates checkouts using the same home directory.
Direct collector invocations and unrelated workloads can still compete
with a capture.

Serial capture remains the default. Add `--parallel-roles` to `--capture`
to run stock and observer together at each position on non-view schedules.
All view schedules keep one collector at a time, including the four-worker
source-zero schedule. Before starting a collector or pair, the exporter
checks Linux memory pressure when available. It waits up to 60 seconds
if the ten-second average of full stalls reaches 1%. Persistent pressure
stops the run before the next launch. These are local scheduling choices.
The 3-second readiness, 5-second receive, 4-second shutdown and 25-second
worker limits are unchanged. A failure leaves private logs and stops
export. Repeat the entire schedule in a new directory.

In one local pair on the same `0ffdc971` builds, source-zero routes took
146.362 seconds serially and 91.034 seconds with parallel roles, including
raw audit. Both runs passed all 192 Rust trials and reproduced the frozen
[comparison](source-zero-routes/comparison.json) with 96 original controls.
A further parallel run with the view verifier launched concurrently took
89.257 seconds. The verifier reported contention, waited for capture to
finish and then passed. All 192 Rust trials again passed raw audit and
matched the same comparison. The [admission tests](../../tools/reference/test_ecs_capture_slot.py)
cover conflicting jobs and release after failure. The [capture tests](../../tools/reference/test_capture_ecs_route_replay.py)
also exercise simulated persistent pressure. These timings describe one
schedule on a shared host. The original host-wide pressure was not recreated.

For the 2,344-process source-zero view replay, Python profiling before and
after reuse of network projections and per-report query digests showed
163,200 and 12 network parses, respectively. Scheduled query encodings
fell from 36,864 to 2,304. Each validation still reconstructs its inputs.
The [scope checks](../../tools/reference/test_ecs_route_reports.py) reject
noncanonical retained networks and the [query control](../../tools/reference/test_source_zero_views.py)
rejects altered wire inputs on a subsequent validation.

A separate local diagnostic used the `0ffdc971` builds and the launch
guard from `02618939` to repeat the [seven overlap profiles](overlap-views/README.md#capture-failures-and-isolated-repeats)
and [30 source-zero profiles](source-zero-views/README.md#replacement-of-the-incomplete-attempt)
that lacked reports in earlier attempts. All 37 distinct daemon processes
completed within the original trial limits. The raw wire audits and
per-profile reply, peer, route and observer checks passed. The diagnostic
kept the original worker counts, ran one build and position at a time
and left the full-matrix evidence above unchanged.
