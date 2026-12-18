# S05/S06 candidate verification at `b8bac9f`

18 December 2026. After `git fetch origin dev plan`, local `dev` and
`origin/dev` both resolved to `b8bac9f1b1a69557c08544250d214fb36a9333fc`
with a clean worktree. `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. This revision adds the
paired pinned original capture and Rust replay for a scoped ECS answer whose
refresh has TTL zero. It follows the broader [integrated rerun at
`186d823`](INTEGRATION-2026-12-18-186D823.md); no production Rust source has
changed since that rerun.

| Check on exact commit | Observed result |
| --- | --- |
| [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50203768225) | Completed successfully for `b8bac9f`. |
| [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50203768042) | Completed successfully for `b8bac9f`. |
| [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50203767965) | Completed successfully for `b8bac9f`. |
| Focused ECS rerun on Rust 1.99.1 | 21 daemon, 2 cache, 8 engine and 10 resolver tests passed; zero failures or ignored tests. |
| Offline evidence verifier | Exited zero, including the 40 traceable compatibility-deviation checks. This checks links and controls, not review approval. |

The focused local commands were:

```sh
git fetch origin dev plan
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
python3 -B tools/reference/verify_evidence.py
```

The [scoped TTL-zero review](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh)
keeps the original and Rust outcomes distinct. Two independent .NET process
pairs yielded the same normalized SHA-256
`5bc817bf3532cc0b0170ded21611b670cafc267e308a0587e463987ee81fdfd8`;
the comparator rejected ten negative controls. The original returned the
refreshed A with TTL 30 and retained its TTL-zero generation internally as
stale. Rust returned TTL zero and invalidated that scope; both kept the
disjoint ECS scope warm and refetched the first scope on the next read. The
original cold public ECS source was `/24` and warm source `/25`; Rust kept
`/25`. Both sent `/24` to the controlled upstream. These are measured
differences, not approved compatibility deviations.

This verifies the current candidate's tested paths. Q027 and Q043 remain
open; the separately launched daemon's internal ECS cache occupancy and a
route-matched original upstream-ECS observation remain unmeasured. Individual
compatibility-deviation decisions, dedicated-host performance acceptance and
an independent integrated S05/S06 review are outstanding. S07 remains planned.
