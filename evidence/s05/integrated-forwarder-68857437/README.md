# Forwarding after the encrypted option and retry changes

The [build record](build.json) binds all five executable roles to
`6885743720174d169420d662dce85334cba6ae47`. Each used locked offline Rust
1.99.1 on x86-64 Linux. The ordinary release daemon was saved before
compiling the integration tests. Both signed runs used the saved stock
daemon from the encrypted ECS trials. The observer overlays ran in
separate worktrees.

| Schedule | Observations |
|---|---|
| Release integration | All 61 compiled tests passed on one thread in an isolated loopback namespace. Four new tests cover [ordered EDE options and independent padding settings](../../../crates/tdnsd/tests/forwarding_config/edns.rs). |
| [Release A](run-a.json) and [B](run-b.json) | Eight FIFO/SIEVE pairs reproduced the original trial outcomes. With 64 entries and 1,024 unique queries, FIFO sent 736 repeat hot queries and SIEVE sent zero. Recovery sent 32 and zero respectively. Both seven-step backoff schedules passed. |
| [Signed authority A](integrated-a.json) and [B](integrated-b.json) | Both runs reproduced 109 ordered results and 47 live authority controls each. Each retained 32 signature differences for review. |
| [DoT](ecs-dot-overlap.json) and [DoH/2](ecs-doh-overlap.json) | Six overlap, exact and zero-cap schedules across IPv4 and IPv6 produced 512 replies and 256 observed selections in 64 daemons. |
| [Scoped TTL-zero denials](comparison.json) | Two release and two observer daemons covered NXDOMAIN and NODATA. The [16 publications](cache.json) removed the covering entry and retained the disjoint scope. All 18 original differences in ECS, DO and TTL remain visible. |

The signed, ECS and denial schedules used 162 distinct daemon processes.
The release forwarding trials ran separately. These comparisons check
replies, peer work and cache state. Builds overlapped the observations,
so no timing or memory comparison follows. The [prior replay](../integrated-forwarder-7d5d2f89/README.md)
and [SIEVE pressure trial](../sieve-pressure-7d5d2f89/README.md) keep their
own scope and source identities.

Use the [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
in a clean worktree. Run [the signed ECS collector](../../../tools/reference/capture_signed_ecs_builds.py)
before both signed authority runs and reuse its saved `build-0/tdnsd`.
The ECS environment used dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0.
Retain raw logs and compiler output outside Git. Replay the synthetic
observations from the repository root.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
PYTHONPATH=tools/reference python3 -B -m unittest test_integrated_forwarder test_forwarder_trials_refresh test_forwarder_input_inventory test_evidence_freshness test_signed_ecs_overlap test_compat_deviations
```

Independent review, approval of the remaining differences, decision
coverage and S05/S06 acceptance remain open.
