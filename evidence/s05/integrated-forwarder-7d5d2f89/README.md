# Forwarder replay after TTL rounding and bounded SIEVE

The [build record](build.json) binds all five executable roles to
`7d5d2f89dcd7201ca430e58b6d8a79fca8b5cc06` on x86-64 Linux. Each
role rebuilt all 12 applicable project and vendor targets in locked,
offline Rust 1.99.1 builds. The release executable was saved before the
test build replaced it. The signed authority trials used the exact stock
fixture-root executable from the encrypted ECS matrix. The two observers
used separate disposable worktrees and different overlays.

| Schedule | Verified observations |
|---|---|
| [Release A](run-a.json) and [B](run-b.json) | Eight alternating FIFO/SIEVE pairs in total. Every 64-entry pressure trace sent 1,024 unique queries and 736 versus zero repeat hot queries. Recovery sent 32 versus zero. Each run also repeated both seven-step peer backoff schedules. |
| [Signed authority A](integrated-a.json) and [B](integrated-b.json) | Each reproduced all 109 ordered results, including 47 live authority controls, 33 signed routes, 40 stale reads, four additional proof checks and 32 pending signature differences. |
| [DoT](ecs-dot-overlap.json) and [DoH/2](ecs-doh-overlap.json) | Six overlap, exact and zero-cap schedules across IPv4 and IPv6. The 64 daemons produced 512 replies and 256 observed selections. The verifier binds the observer overlay and compiler output to the measured executable. |
| [Scoped TTL-zero denials](comparison.json) | Two release and two observer daemons covered NXDOMAIN and NODATA. The [16 publications](cache.json) removed the covering entry and retained the disjoint scope. All 18 original differences in ECS, DO and TTL remain visible. |
| Release integration | All 57 compiled tests in `forwarding_config` passed in a fresh loopback-only namespace with one test thread. |

The signed, ECS and denial schedules used 162 distinct daemon processes.
The explicit-forwarder processes are additional. Only the separate
[SIEVE pressure trial](../sieve-pressure-7d5d2f89/README.md) measured
time inside the cache lock. Builds overlapped the daemon observations,
so daemon timing and RSS fields are diagnostic. The [previous replay](../integrated-forwarder-68dc24e0/README.md)
retains its own source and file digests.

Follow the [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction).
Run [the signed ECS collector](../../../tools/reference/capture_signed_ecs_builds.py)
before replaying authority, using its saved `build-0/tdnsd` for both
authority runs. Use dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0
for ECS. Retain the compiler streams and raw denial data outside Git.
Replay the committed synthetic observations from the repository root.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
PYTHONPATH=tools/reference python3 -B -m unittest test_integrated_forwarder test_forwarder_trials_refresh test_forwarder_input_inventory test_evidence_freshness test_signed_ecs_overlap test_compat_deviations
```

Independent review, approval of the remaining differences, decision
coverage and S05/S06 acceptance remain open.
