# S05 daemon integration review

> Historical observations. The [S05 exit review](EXIT.md) records subsequent daemon results. The [current hot-path review](RESOLVER-HOTPATH-REVIEW.md) covers signed AAAA stale eligibility and configured retry timing.

The daemon now has an opt-in [resolver service](../../crates/tdns-resolver/src/lib.rs). The
[component decision](RESOLVER-CLIENTS.md) selected Hickory 0.26.4. The workspace uses
its Recursor for explicit roots and Resolver for a configured upstream. The
[configuration example](../../README.md) lists the limits. This is a development
integration, with S05 still open. No machine or live resolver configuration is part
of the change.

## Q025 capacity

The [pinned server](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5001-L5023)
removes a reservation if it cannot enqueue the task. The [capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49840381213)
used one runtime processor, one resolution per core, one held upstream request and
the original queue. The capture inserted counted, inert callbacks through the
server's internal task submission method until it refused another. It checked the
actual dispatch return separately from the quiet UDP observation. Two processes
produced the same [observations](resolver-admission-reference.json) for the
[inputs](resolver-admission-inputs.json).

| Observation | Result |
| --- | --- |
| Queue while the single resolver worker was held | 50 accepted callbacks, zero completed |
| New independent name | Null dispatch result, no UDP reply, no extra peer query |
| Eligible second caller | Both callers received their own ID and the same released answer |
| Warm name at capacity | Cached A with TTL 60 |
| After release | All 50 callbacks drained, zero pending resolver keys, retry reached the peer and succeeded |

The [daemon replay](../../tools/reference/replay_resolver_service.py) uses the
original admission [inputs](resolver-service-admission-inputs.json) and
[reference](resolver-service-admission-reference.json), copied byte-for-byte
from commit `ec84587`. The later `resolver-admission-*` files describe a
different 50-slot capture and must not be substituted into this replay. The
replay uses one worker,
two waiter permits and no queue for the saturated case. It compares five packets
against those original replies and crosses UDP and TCP on the shared lookup. The
production default has a zero-length queue. Explicit queue slots share the worker
deadline starting at admission. This differs from the original's default capacity
formula. No claim of identical saturation throughput is made.

The [pool tests](../../crates/tdns-resolver/src/pool/tests.rs) exercise a one-slot
queue, independent waiter exhaustion, cancelled callers, worker expiry, late
packets, recovery and cache eviction. The offline admission test changes the
remaining slot count while keeping all replies unchanged. Q025 still needs the
native authority rerun in S06 and process memory observations under sustained load.

## Q026 and Q027

The [sharing capture](RESOLVER-SHARING.md) and [stale reference](RESOLVER-STALE.md)
supply independent client IDs, TTLs and diagnostics. Cancelling a caller drops
its permit. The bounded worker can finish and fill the cache until its deadline.
A dropped daemon service aborts its remaining tasks. The test for TCP departure
observes the warm reply after client timeout. It does not infer a server-side FIN timestamp.

The [initial implementation](https://github.com/arthurianresolve/technitiumdns-rs/commit/ab379e6b1a5eae2251a756bd649a27914afea06b)
returned TTL 30 on early SERVFAIL. The [retry correction](https://github.com/arthurianresolve/technitiumdns-rs/commit/ad982109efa8c3edb9b706d1b1fdcf3921aea909)
sets the number of retries after the first exchange to zero. A failed refresh
sets a ten-second retry deadline, separate from the stale window. The daemon
checks first and next packets, SOA serials, EDE 3 and 19, and upstream traffic.
Fresh replies use the original minimum RR lifetime with elapsed time deducted.
Checked, unchecked-bypass and signed data do not qualify for stale service.
[Signed expiry](RESOLVER-SIGNED-STALE.md) and mixed stale callers with staggered
deadlines need additional daemon comparison.

## Q009, Q010, Q031 and Q033

The dispatcher consults local data and blocking before admitting remote work.
The effective client must match a resolver prefix and, if configured, the blocking
client scope. Each view and rule owns a backend. The checked and CD paths have
distinct keys and resolver handles when validation is enabled. No private client
prefix is sent in EDNS. Failure to select or build a route must not select a
different public resolver.

The earlier [view evidence](RESOLVER-VIEWS.md) and [validation evidence](RESOLVER-VALIDATION.md)
remain relevant to the isolated adapter. The daemon requires independent tests
for signed delegations, failed authentication diagnostics, mixed algorithms,
negative validation, CD warm lookup parity, encrypted reuse with source changes
and per-record expiry across chains. The new paths have no measured MC/DC
result. No pilot or slice acceptance follows from these checks.

## Replay

Run the offline verifier with Python 3 and the workspace checks on Rust 1.99.1.
[Verify](../../.github/workflows/verify.yml) runs the daemon exercise in fresh
network namespaces with loopback only. The test creates a short-lived CA and
certificate in a temporary directory. The environment is passed only to the
child process. The host trust store stays unchanged.

```sh
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked -p tdns-resolver
cargo +1.99.1 build --locked -p tdnsd
```

To reproduce the original admission capture separately, run
`bash tools/reference/bootstrap.sh` and
`bash tools/reference/capture_resolver_reply.sh --admission` on a Linux host
with user and network namespaces. The optional `TDNS_REFERENCE_SUDO=1` path
creates the isolated network then drops privileges before starting .NET.

## Integration result

The [isolated run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49844426603)
on [6d0cde9](https://github.com/arthurianresolve/technitiumdns-rs/commit/6d0cde997a11123ae5da650f15f34f5e6742f7b2)
used Rust 1.99.1 on Linux and the workspace lockfile with SHA-256
`84562bf6d1e8fbffd65ce8bdc84e88317963f8e2a19d6b7e98b176d7a5f1a044`.
Four resolver tests and 22 daemon tests passed. One daemon test was ignored.
Clippy passed for all workspace targets with warnings denied.

The binary reproduced the admission, separate-deadline and disconnect cases,
the eligible prefetch sequence and all eight unsigned stale cases. It refused
unauthorised and RD-clear requests. Additional candidate checks covered
reversed wildcard and exact routes, warm view separation, explicit UDP and
TLS sources, DO and CD at the TLS peer, a trusted test name and a mismatched
name without UDP fallback. A mismatched certificate can end the TLS handshake
with an alert or a closed socket. Both paths require failure at the client
and a passing matching-name control. The synthetic iterative run observed
three minimised NS questions and one A lookup, with no warm peer traffic.
The TLS and iterative controls are independent of the paired original
admission trial. They do not establish full encrypted or DNSSEC parity.
