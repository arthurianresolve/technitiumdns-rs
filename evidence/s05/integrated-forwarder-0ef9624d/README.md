# Integrated forwarder replay at `0ef9624d`

This current-source replay replaces the selected S05 integrated-forwarder
qualification at `c76eb208`. The older bundle remains unchanged as historical
evidence. The [build record](build.json) binds all current daemon roles,
collector inputs, fixture roots and replay outputs to the pushed `dev` source
at `0ef9624d`.

| Scope | Current-source result |
|---|---|
| Explicit cache and retry schedules | [A](run-a.json) and [B](run-b.json) match the frozen Rust schedule. |
| Signed authority integration | [A](integrated-a.json) and [B](integrated-b.json) each match 109 ordered results and exercise 47 distinct authority controls. |
| Encrypted signed ECS matrix | The six [DoT](ecs-dot-overlap.json) and [DoH](ecs-doh-overlap.json) profiles cover 512 replies and 256 observer snapshots. Exact and zero-cap schedules are retained alongside overlap. |
| TTL-zero denial | The [historical pair](comparison.json) and observer [cache publications](cache.json) remain bound to `0ef9624d` and pass with 16 publications. The superseded [22c13e01 pair](../denial-current-22c13e01/comparison.json) remains archive-qualified, and the [current pool-source refresh](../denial-current-fde05d41/comparison.json) retains its own source revision. The earlier `dff63aee` pair remains archived at [current-denial-refresh](current-denial-refresh/README.md). Historical cache snapshots retain their original scope. |
| Forwarding integration tests | All 134 locked release tests pass. |

The focused verifier checks the historical integrated bundle, the current-source
denial pair, and the historical supplemental denial pair against their own
recorded sources:

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
```

The signed ECS capture uses a sparse disposable worktree so unrelated evidence
trees are not copied into the capture environment. Captures used Rust 1.99.1,
locked offline builds and fresh loopback-only namespaces. Raw captures and
compiler artifacts remain under ignored `.reference` storage.

Independent review remains pending. The 32 signature differences in each
signed authority replay and the existing S05 compatibility decisions remain
open; this replay does not accept S05 or grant structural coverage credit.
