# Route and cache trials

19 December 2026. Linux loopback and Rust 1.99.1. Both daemon controls default to off.
The [daemon replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50453970686/job/155678260074)
uses independently constructed questions and A answers. These are engineering
observations on a shared runner. Original comparisons and independent approval remain open.

## S05-ADMISSION-001

One UDP proxy asserted two loopback addresses through PROXY v2. With four kernel
peer slots and one pending recursive call per canonical client, the first client
held one answer open. Its second request received no answer and did not reach
the upstream. The other client received its answer before the held one was
released. The first client could then resolve a new name. Four questions
produced three peer calls, three replies and one drop.

The [budget](../../crates/tdns-engine/src/waiters.rs) counts pending resolver calls,
including cache lookups. A guard releases the count on return or cancellation.
It does not reserve transport slots or bound detached upstream work. Several
clients can still fill a proxy's kernel-peer allowance together. The same IP
across trusted listeners shares one budget. Direct clients bypass this layer.

## S05-FAILURE-001

The [scheduler](../../crates/tdns-resolver/src/health.rs) keeps at most 1,024
endpoint keys per forwarder family. Each key includes the resolver namespace,
address, protocol and TLS identity. Three observed I/O errors or transport
timeouts less than ten seconds apart delay a peer by 50 ms for ten seconds
after the last such error. A completed transport exchange clears the count.
Cache hits and cancelled exchanges do not count as transport failures.
When all targets are impaired or at most 100 ms remain, the race starts
immediately. No probe runs outside a client-selected route.

| Control | Client replies | Healthy calls | Failed calls | Recovery calls | Client retries | Recovery latency |
|---|---:|---:|---:|---:|---:|---:|
| Disabled | 5 | 5 | 4 | 1 | 0 | 1.62 ms |
| Enabled | 5 | 5 | 3 | 1 | 0 | 52.24 ms |

The peer closed the first three TCP exchanges while the healthy sibling waited.
On the fourth miss the healthy sibling answered immediately. On the fifth
miss it withheld its answer so the recovered peer could win. The extra delay
on recovery is a reason to keep this optional. Load, mixed transports and
timer behaviour under contention still require measurement.

## S05-ECS-001 and S05-CACHE-ADMISSION-001

The [development binary](../../tools/perf/cache_trial.rs) used the release
ScopedCache implementation. The [run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50454083057/job/155678618032)
checked 1, 8, 16, 32 and 64 entries in each family and both insertion orders.
A narrow hit, broad fallback at expiry and eventual miss agreed with the
expected value and public scope. Each timing used 200,000 fresh lookups.

| Family | One entry | 64 entries |
|---|---:|---:|
| IPv4 | 65 ns | 327 to 332 ns |
| IPv6 | 68 ns | 660 to 665 ns |

This measures a single query tuple in one namespace. There is no wire traffic
or evidence that selection dominates daemon latency. Retain the current selector
until end-to-end profiling supports an index.

A second process read one synthetic positive A record. It restored 40 seconds
of remaining TTL and charged 128 bytes. A 127-byte budget, expiry, clock rollback
and separate changes to each of six namespace fields rejected restoration.
The format has a fixed question and one positive record. It cannot represent
negative answers or proofs. Production restore needs durable policy identities,
validated data and a clock model across restarts. The daemon reads no snapshot.
Proof reuse remains deferred to Q040.

## Evidence refresh

The [native replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50453847032/job/155677868333)
and [scoped observer](SCOPED-REFRESH-AND-PUBLICATION.md) used the daemon sources
at 571d814 with the optional controls disabled. The [release capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50453847021/job/155677868165)
retained all 75 DNSCrypt site records and event digests. It grants no MC/DC approval.
