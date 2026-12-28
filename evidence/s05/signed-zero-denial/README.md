# Signed scoped TTL-zero denial

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
32 stock and observer processes.
Across 96 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../SIGNED-ROUTES-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The verifier also checks the [independent repeat at `8eb967d1`](rust-8eb967d1.json.gz)
against the same original results. The shared campaign totals count only
the `a7330b6f` pair.


This comparison repeats the five-step [unsigned UDP schedule](../RESOLVER-STALE-ZERO-DENIAL.md)
with signed NXDOMAIN and NODATA replies. It closes the signed-peer gaps for
`S05-STALE-ZERO-DENIAL` and `S05-STALE-ZERO-DENIAL-DO`. Their compatibility
decisions and S05/S06 acceptance remain pending independent review.

[Frozen inputs](inputs.json) · [Pinned original](original.json) ·
[Stock Rust](stock.json) · [Cache observer](observer.json) ·
[Comparison](comparison.json)

## Workload and identity

In the original campaign at `36d35bec`, each executable ran 16 fresh processes: both client
ECS families, validation off/on, both denial types and two repetitions.
Client and upstream sockets use IPv4 UDP; IPv6 here identifies the ECS
option's address family. Each process first answered a local authoritative
control and warmed its DNSKEY chain, then:

1. Primed a broad answer with TTL 1.
2. Primed a disjoint answer with TTL 60.
3. Waited for broad expiry and refreshed that scope with a signed TTL-zero denial.
4. Read the covered scope again and received a fresh positive answer.
5. Read the disjoint scope warm, with zero new peer requests.

The 48 processes produced 288 resolver replies, 48 local-authority controls,
96 native cache snapshots and 96 original direct-cache observations. Each
process ran in a fresh loopback-only network namespace. The original runner
used the pinned server/library assemblies and .NET SDK 10.0.405. The Rust
executables reuse the locked Rust 1.99.1 fixture-root builds bound by their
complete runtime trees, lockfile, compiler, build logs and binary digests.
The observer differs only by its declared development overlay.

Each process generated a fresh synthetic Ed25519 chain. The independent
fixture checks validate every delegation and signature before execution.
NXDOMAIN covers both the queried name and the wildcard below its closest
encloser. NODATA has an exact-owner NSEC bitmap excluding A. Returned
signatures are also independently checked. The comparison concerns typed
DNS behavior; it does not require identical generated signature bytes.

## Measured results

| Field | Pinned original | Rust |
| --- | --- | --- |
| Positive answers, denial RCODE and AD | Match; AD set only with validation enabled | Same |
| Client denial SOA and proof TTLs | 30 | 0 |
| Cold/refreshed client ECS source | Upstream cap: /24 or /56 | Caller: /25 or /64 |
| Warm disjoint client ECS source | Caller prefix | Same |
| Validation disabled | Response DO clear; signatures and NSEC omitted | Response DO set; supplied signatures and NSEC retained |
| Validation enabled | Response DO and AD set; signatures verified | Same |
| After the TTL-zero denial | Expired broad A and negative wrapper remain beside the live disjoint A | Native pool removes the broad scope and retains the disjoint answer and DNSKEY |
| Subsequent reads | Covered answer refetched; disjoint answer warm | Same |

Original snapshots mark the retained broad and negative records
`expired=true` and `stale=true`, with displayed TTL 30. The negative wrapper
has original TTL 0 and SOA minimum 0. Its metadata reports proof `Unknown`;
the validated client reply has AD set and its signatures pass independent
verification. Keep that metadata distinct from the client verdict.

The Rust snapshots cover the project-owned response pool. Internal Hickory
validation and name-server caches are outside these observations.

The 96 paired original/stock replies have 64 ECS differences, 48 DO
differences, 40 positive signature-visibility differences and 16 denial
authority differences. Matching positive TTLs agree exactly in this capture.
The denial's 30-versus-0 TTL difference is preserved without an age mask.

Each nonvalidating process makes five peer requests on either server.
With validation enabled, the original makes 12 and Rust makes 27. The
cumulative counts after DNSKEY warm-up and each workload step are:

| Phase | Original | Rust |
| --- | ---: | ---: |
| DNSKEY warm-up | 8 | 7 |
| Broad prime | 9 | 15 |
| Disjoint prime | 10 | 23 |
| TTL-zero denial | 11 | 25 |
| Covered refetch | 12 | 27 |
| Warm disjoint read | 12 | 27 |

Across the 16 profiles this is 136 original versus 256 Rust requests.
The additional Rust work repeats chain lookups for the scoped primes and
leaf DNSKEY lookups on refresh. These are functional request counts. Load
impact, latency and service-limit acceptance remain unmeasured here.

## Current-source Rust replay

The [source-bound pair](rust-8eb967d1.json.gz) repeats all 16 profiles in
separate stock and observer daemons. It records 192 client replies, 32
co-hosted authority controls, and 96 observer snapshots. Every process uses
a fresh loopback-only namespace and a unique process ID. Client replies,
peer work and the signed-zero cache outcomes match the prior stock/observer
pair; the independent original comparison remains unchanged.

The capture at `8eb967d1` used the same runtime objects and capture
sources as `a79ca09e`. Both executables have separate locked Rust 1.99.1
build records. The verifier checks the runtime sources of both builds
against the candidate and checks the observer’s cache instrumentation.
Raw captures, logs, generated anchors and private configuration remain
outside Git. Independent compatibility review and S05 acceptance remain open.

## Reproduction and limits

The [collector](../../../tools/reference/capture_signed_zero_denial.py)
materializes the original runner from committed files and changes settings
and its observer only in the disposable source copy. It verifies actually
loaded assemblies and rechecks source and executable identity after capture.
The [offline verifier](../../../tools/reference/verify_signed_zero_denial.py)
checks the frozen profiles, client fields, peer work, cache state, builds
and separate original/Rust differences. The [rejection controls](../../../tools/reference/test_signed_zero_denial.py)
cover missing repetitions, reused processes, wrong source/build identity,
TTL, proof, ECS, AD/DO, peer work, cache retention and flight release.

```sh
python3 -B tools/reference/verify_signed_zero_denial.py
python3 -B -m unittest discover -s tools/reference -p test_signed_zero_denial.py
```

The development environment additionally runs
`tools/reference/check_signed_zero_denial_fixture.py`, which independently
checks both signed fixtures and rejects seven contradictory proof controls.
The optional verifier argument `--raw-root "$capture_parent"` checks all
retained client and peer byte bindings, snapshots and original compiled
source. That audit passed for all 48 processes. Raw packets, generated keys,
logs, anchors and configuration remain outside Git.

The [encrypted extension](../encrypted-zero-denial/README.md) now repeats
this workload on default, conditional and named DoT/DoH2 routes with live
route controls. Its original global validation setting follows the target.

Other transport positions, cross-view reuse, other signed RRsets, BIND/PQ
failure paths, structural coverage and production load remain separate
requirements. Keep the UDP observations here distinct from that extension.
