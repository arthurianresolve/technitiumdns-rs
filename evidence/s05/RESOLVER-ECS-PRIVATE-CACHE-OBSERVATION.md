# Native private-source ECS cache metadata

This observation records the native UDP cache state for the three private-source scenarios in S05-ECS-001.

## Method and provenance

- Candidate source: `27c2296609df7ba438da416ff81f3cad10ec3c2a`.
- Input digest: `c191ab8b8de092348bbfc3693a7f9b16102b54b4bfc0a3cfa402a02551418fae`.
- Pinned-reference digest: `1c084fc1284cb06bf6da2a3a670002e00fb96b402bd39d4cc4bf37ad7c2b4845`.
- Clean daemon digest: `7066d7c979f47980ecce44b13cd5e1f2e5b4534393c870d2080868e563177226`.
- A detached worktree at the candidate commit received a temporary observer at the cache publication point. The committed resolver source and replay harness were left unchanged.
- Instrumented daemon digest: `da7409787842744dbfcb0c161b9216501c528f9a2f469c3d7138429afafc7a1f`.
- Instrumented `pool.rs` digest: `ef4076f3bf41cb2951a4853058e1f897ccb5e0e4c61cefa749760f7f4f3e80be`.
- The clean and instrumented daemons ran in separate isolated namespaces, each across three fresh processes. Typed client outcomes and pinned-reference comparisons matched exactly; process sets were disjoint.
- Replay command: `TDNS_ECS_PARENT_NETNS=<outer network namespace> unshare --user --map-root-user --net python3 -B tools/reference/replay_native_ecs_private.py target/debug/tdnsd`.
- Each replay passed the pinned-reference checks and rejected all four comparison controls.

## Observed publication state

| Scenario | Exact cache entry | Scoped entries for base key | Key client source | Key upstream ECS | Failure / flight |
|---|---:|---:|---:|---:|---|
| Private socket, no client ECS | yes | 0 | absent | absent | absent / absent |
| Explicit private client ECS `10.77.88.0/24` | yes | 0 | absent | absent | absent / absent |
| Public socket, no client ECS | yes | 0 | absent | absent | absent / absent |

Each snapshot was taken after `State::publish` and flight removal. In all three scenarios, the second client reused the answer without another peer request. The Rust UDP candidate stored an ordinary unscoped cache entry; the explicit private ECS value was echoed from the current client request and did not key the cached answer.

## Limits

This is historical candidate-only cache-state evidence at `27c2296`. The later
`c0f66df` clean-daemon pair records replies and peer work; its executable differs
from this observer's stock daemon. These snapshots do not establish cache state
for that later executable. The instrumented binary digest above agrees with
[the retained typed record](resolver-ecs-private-cache-observation.json). It does not expose the pinned server's internal cache object, establish cache policy for other routes or transports, or adjudicate the response-ECS difference for the explicit private client and the inferred-ECS difference for the public socket. Q043 remains open pending the remaining route, view and validation matrix and independent review of the deviations.

## Source-bound replay at `67341aa`

Two stock runs and two instrumented runs each started a fresh daemon for
each of the three UDP scenarios. All 12 processes returned A `192.0.2.71`
with TTL 60 on both reads. Each cold read produced one peer request and each
warm read produced zero, with an 80 ms late-query observation window.
All six instrumented publications had an exact cache entry, an empty scope
index for the key, absent client-source and upstream ECS prefixes, and no
failure or flight. Each publication carries the PID of the daemon that
answered the corresponding client. [Typed results](resolver-ecs-private-publication-67341aa.json)

Two compatibility differences persist. Rust echoed the explicit private ECS
option with scope zero on the warm reply. The pinned original omitted it.
For the TEST-NET socket, the original sent an inferred /24 upstream and Rust
omitted ECS. The trials used one route and generation with validation disabled.

Reproduce with `python3 -B tools/reference/observe_private_cache.py --capture`
on Linux with user and network namespaces enabled. The command builds stock
and instrumented executables in a disposable checkout and prints the resulting
record path. Run `python3 -B tools/reference/verify_evidence.py` for offline replay.
