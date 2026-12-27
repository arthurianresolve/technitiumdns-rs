# Forwarding and cache replay after the ECS stale-answer fix

The [build record](build.json) binds the Rust 1.99.1 runtime, peers and
capture tools at `06127c1f`. The [previous replay](../integrated-forwarder-8c282fed/README.md)
remains digest-pinned. The comparison used frozen fixtures and isolated
peers. Stock and observer identities were checked separately.

| Scope | Observation |
|---|---|
| [Same-binary run A](run-a.json) and [run B](run-b.json) | Both repeated the FIFO, SIEVE and retry schedules. All 57 release forwarding tests passed. |
| [Signed run A](integrated-a.json) and [run B](integrated-b.json) | Each reproduced 109 ordered results and checked 47 local authority controls. The 32 signature differences per run remain pending. |
| [TTL-zero denial comparison](comparison.json) and [cache state](cache.json) | Sixteen publications covered NXDOMAIN and NODATA, including removal of the covering entry and retention of the disjoint entry. |
| Encrypted ECS | DoT and DoH/2 overlap, exact and zero-cap schedules produced 512 replies and 256 observed selections. |

The [cache-state campaign](../cache-state-5d958d51/report.json) repeated
13 schedules in 52 trials. The separate [concurrent regression](../../material-improvements/README.md#ecs-stale-refresh-at-79e55d3b)
reproduced the stale A answer four times before the fix. All four corrected
runs returned the zero-TTL CNAME and target A, then fresh `192.0.2.99`,
with the original 200 ms stale wait. These controlled results leave
representative load, independent review and acceptance open.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` from the
repository root. The [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
and [companion campaigns](../RESOLVER-REPLAY-74d2b654.md) describe the roles.
