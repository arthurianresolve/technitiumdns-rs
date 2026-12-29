# S15-IO-001 · UDP admission during a ready burst

A ready socket can supply a whole burst before the executor polls the
handlers just spawned by the ingress loop. In that interval every spawned
handler owns a slot, even a handler that could reply immediately. Polling
the completion list alone did not recover slots. With one source IP,
the original release daemon answered the first 16 of 88 queued requests
and rejected the next 72 in each of ten processes.

The [UDP loop](../../crates/tdns-transport/src/ingress.rs) now gives
handlers one scheduling turn when a limit is reached after a dispatch.
It retires only completed tasks through the existing ownership checks.
It stops as soon as the peer can enter or no more completions are ready.
If capacity is still exhausted, it counts the applicable rejection and
drops the packet. Another retry requires a successful dispatch. Shutdown
has priority. There is no timer, retry queue or change to configured limits.

## Regression and controls

At `1029825c`, the [immediate-reply regression](../../crates/tdns-transport/tests/admission.rs)
failed with ID 16 missing on a single-thread runtime. At `e3326582` it
passed at both the peer and global boundaries. The companion held-handler
test verifies that one extra request is rejected while all slots are
occupied and that a subsequent request succeeds after release.

Run in a private loopback namespace with the locked dependencies cached.

```sh
unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    cargo +1.99.1 test --release --locked --offline -p tdns-transport \
        --test admission --test ingress --test ingress_recovery
'
```

## Local daemon checks

Each row aggregates ten alternating pairs of fresh Rust 1.99.1 release
processes. Test clients used 64 UDP sockets. With the daemon stopped, the
driver sent 1,232-byte authoritative A queries, then checked queued bytes
and socket drops before resuming the process. It verified client, source,
ID, flags, question, records, TTL and EDNS, checked the independent peer
for unexpected work, probed recovery and reconciled UDP counters. The
ordinary daemon used its default socket. The experimental receiver added
64 randomly selected sockets with batched reads to the disposable Q042
build. The latter is a diagnostic configuration only.

| UDP receiver | Source IPs | Queries per process | Baseline per-IP rejections | Fixed per-IP rejections | Fixed replies |
|---|---:|---:|---:|---:|---:|
| Ordinary | 1 | 88 | 720 | 0 | 880 |
| Experimental | 9 | 8,192 | 445 | 0 | 81,920 |
| Experimental | 64 | 8,192 | 0 | 0 | 81,920 |

All rows had zero listener and observer buffer drops, zero global
rejections and successful recovery. Five earlier nine-IP trials that
only checked for completed tasks found none at 220 rejections. Adding
a scheduling turn eliminated those rejections in the paired pilot.
The ordinary comparison used uninstrumented release builds. The
experimental control included diagnostic counters.

The [held-upstream schedule](../../tools/perf/socket_trial.py) verified
1,199 replies out of 1,201 requests in each of the ordinary baseline,
ordinary candidate, batched candidate and fixed-worker candidate. Each
admitted 15/15, 16/16 and 16/17 from one IP, then 127/127, 128/128 and
128/129 across ten IPs. The final recovery request succeeded.

These shared-host checks establish a reproducible scheduling failure and
exercise the correction. A scheduler turn cannot guarantee completion.
Slow handlers and genuinely full budgets can still cause rejections.
The forced pause, host contention and different numbers of completed
queries preclude latency or throughput claims. Independent review, decision
coverage and target-host qualification remain open under Q042.
