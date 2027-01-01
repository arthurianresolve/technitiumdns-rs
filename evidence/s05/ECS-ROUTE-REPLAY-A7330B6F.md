# ECS route and view replay after the signature-expiry correction

For `S05-ECS-001` (Q043 and Q044), 8,832 Rust processes exercised 4,416
profiles. Each profile ran once on the ordinary daemon and once with a
cache observer. The 30,720 paired replies compare Technitium with ordinary
Rust. Observer replies, parent controls and readiness probes are separate.

Ten schedules reproduced the original comparison summaries exactly.
Two differed only in TTL measurements. The [adjudication queue](COMPATIBILITY-ADJUDICATION.md)
tracks the remaining differences and independent decisions.

| Workload | Rust processes | Paired replies | Evidence |
| --- | ---: | ---: | --- |
| [Shorter source](short-source-routes/README.md) | 384 | 480 | [Reports](short-source-routes/rust-a7330b6f.json.gz) · [Comparison](short-source-routes/comparison.json) |
| [Outside client after expiry](expired-short-source/README.md) | 192 | 192 | [Reports](expired-short-source/rust-a7330b6f.json.gz) · [Comparison](expired-short-source/comparison.json) |
| [Covered client after expiry](expired-inside-source/README.md) | 192 | 288 | [Reports](expired-inside-source/rust-a7330b6f.json.gz) · [Comparison](expired-inside-source/comparison.json) |
| [Shorter source across views](short-source-views/README.md) | 384 | 960 | [Reports](short-source-views/rust-a7330b6f.json.gz) · [Comparison](short-source-views/comparison-a7330b6f.json) |
| [Peer omitted ECS](absent-peer-ecs-views/README.md) | 384 | 960 | [Reports](absent-peer-ecs-views/rust-a7330b6f.json.gz) · [Comparison](absent-peer-ecs-views/comparison-a7330b6f.json) |
| [Source zero](source-zero-routes-58463a79/README.md) | 192 | 384 | [Current reports](source-zero-routes-58463a79/rust-58463a79.json.gz) · [Comparison](source-zero-routes-58463a79/comparison.json) |
| [Expired broad scope](broad-expiry-routes/README.md) | 192 | 384 | [Reports](broad-expiry-routes/rust-a7330b6f.json.gz) · [Comparison](broad-expiry-routes/comparison.json) |
| [Special sources and caps](special-source-cap-routes/README.md) | 2,688 | 4,032 | [Reports](special-source-cap-routes/rust-a7330b6f.json.gz) · [Comparison](special-source-cap-routes/comparison.json) |
| [Exact and overlapping sources](exact-overlap-routes/README.md) | 768 | 2,112 | [Reports](exact-overlap-routes/rust-a7330b6f.json.gz) · [Comparison](exact-overlap-routes/comparison.json) |
| [Broad publication first](broad-first-routes/README.md) | 384 | 960 | [Reports](broad-first-routes/rust-a7330b6f.json.gz) · [Comparison](broad-first-routes/comparison.json) · [Observations](broad-first-routes/witnesses-a7330b6f.json.gz) |
| [Overlap across views](overlap-views/README.md) | 1,536 | 7,680 | [Reports](overlap-views/rust-946a9264.json.gz) · [Comparison](overlap-views/comparison.json) · [Observations](overlap-views/witnesses-946a9264.json.gz) |
| [Source zero across views](source-zero-views/README.md) | 1,536 | 12,288 | [Reports](source-zero-views/rust-946a9264.json.gz) · [Comparison](source-zero-views/comparison.json) · [Observations](source-zero-views/witnesses-946a9264.json.gz) |
| **Total** | **8,832** | **30,720** | |

## TTL observations

| View schedule | Original comparison | [Previous replay](ECS-ROUTE-REPLAY-D91AAE8D.md) | This replay | Largest warm difference |
| --- | ---: | ---: | ---: | ---: |
| [Shorter source](short-source-views/comparison.json) | 168 | 192 | 192 | 1 second |
| [Peer omitted ECS](absent-peer-ecs-views/comparison.json) | 167 | 191 | 192 | 1 second |

Each count covers 960 paired replies. In both schedules 96 warm left-view
answers carried 89 seconds in Technitium and 90 in Rust. Another 96 warm
right-view answers carried 117 seconds in Technitium and 118 in Rust.
The ordinary and instrumented Rust daemons agreed on every TTL.

Each schedule recorded 1,152 Technitium and 2,160 Rust peer queries.
Technitium forwarded zero public ECS leaf queries and Rust forwarded 480.
These observations describe the recorded schedules only.

## Capture and replay

The [six signed comparisons](SIGNED-ROUTES-A7330B6F.md) and the first ten
ECS schedules shared two locked, offline Rust 1.99.1 fixture-root builds
at `a7330b6f` in separate targets. The last two schedules used separate
builds at `946a9264` after the [capture correction](#capture-failures-and-correction).
The new ordinary and observer binaries each had the same SHA-256 digest
as their counterpart at `a7330b6f`. Each report binds its own producer.
Only the observer used the [cache instrumentation](../../tools/reference/observe_s05_cache.py).
The process IDs and synthetic trust anchor hashes were distinct across
all 8,832 trials. In the 1,536 source-zero view trials the expiry check
occurred 2,400.1 to 2,406.4 ms after priming.

### Capture failures and correction

The first overlap-across-views attempt ran six captures together. Three
workers reached their timeout and a fourth trial failed the daemon
shutdown check. We excluded all six captures, including both completed
default-route runs. A repeat with three captures encountered two
readiness timeouts and one UDP receive timeout. We excluded it too.

The old harness blocked its event loop while waiting for daemon shutdown.
A [process regression](../../tools/reference/test_capture_daemon.py)
reproduced this with a child awaiting a peer callback. The child exited
with status 41 before the callback could run. The [corrected harness](../../tools/reference/ecs_capture_daemon.py)
allows the callback to finish during shutdown and the child exits with
status zero. Readiness now checks the final poll at the deadline.
The harness still rejects early exit, unclean shutdown and timeouts.
The process test isolates a harness defect. It does not establish the
cause of every live timeout.

At `8b5dbe65`, the admission, forwarding-index and cache-state checks
rejected the change to their shared process helper. The ECS lifecycle
code now lives in a separate module with the same function bodies as
the tested code at `946a9264`. The [source manifest](../../tools/reference/short_source_ecs_case.py)
includes the new module for subsequent captures. Older reports retain
their exact collector sources.

We repeated the full overlap schedule with three positions for one build
at a time. The first source-zero view attempt overlapped two four-worker
captures with the overlap verifier. The host showed severe memory
pressure during readiness, receive and worker timeouts. We excluded all
six captures and repeated them one at a time, keeping the four workers
declared for each capture. The DNS assertions, four-second shutdown
limit and 25-second trial timeout remained unchanged.

### Repeating the six captures

The [overlap failure log](overlap-views/README.md#capture-failures-and-isolated-repeats)
and [source-zero replacement](source-zero-views/README.md#replacement-of-the-incomplete-attempt)
identify the excluded trials and their complete replacements. Across the
three attempts we excluded 1,196 completed trials and 37 that lacked
reports. The two replacement schedules used 3,072 fresh processes.
Each replacement trial has a matching process ID and raw capture digest
in its observation record.

The optional `--capture` argument was added in `8b5dbe65`, after the
recorded runs. For a new capture, use a clean checkout containing that option
and build both daemons there. The command runs one role and position at a
time before auditing. Supply a new private raw directory and a separate
new output directory. Both executables need their own adjacent
`build.json` files. A failure stops the sequence and leaves private logs in place.
Avoid running memory-intensive verification alongside the captures.

```sh
python3 -B tools/reference/export_ecs_route_replay.py source_zero_views "$RAW" "$NEW_OUTPUT" \
  --stock "$STOCK" --observer "$OBSERVER" --capture "$OBSERVER_SOURCE"
```

The [exporter](../../tools/reference/export_ecs_route_replay.py) audited
the private trials before exporting normalized reports and observations.
The [capture instructions](ECS-ROUTE-REPLAY-608C18B5.md#reproduction-and-integrity)
still apply. The [reader](../../tools/reference/paired_rust_reports.py)
checks both archived generations and the current compressed digests
before decoding the current reports. The verifier then compares them
with the frozen Technitium controls. Archive mode checks the initial
uncompressed captures.
