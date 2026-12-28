# Absent peer ECS across private views

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
The [comparison](comparison-0ffdc971.json) recorded no TTL differences across 960 replies.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
384 stock and observer processes.
The [comparison](comparison-a7330b6f.json) recorded 192 TTL differences
across 960 paired replies, compared with 167 in the [original comparison](comparison.json).
All other field counts matched.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This `S05-ECS-001` matrix repeats the [alternating-view schedules](../short-source-views/README.md)
with **no ECS option in any peer response**. It covers all 12 supported
native default, conditional and named UDP/TCP/DoT/DoH2 positions, both
client/ECS families, validation off/on and two repetitions in fresh processes.

[Inputs](inputs.json) · [Original parent comparison](parent-comparison.json) ·
[Original/Rust comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_absent_peer_ecs_views.py) ·
[Verifier](../../../tools/reference/verify_absent_peer_ecs_views.py) ·
[Raw audit](../../../tools/reference/audit_absent_peer_ecs_views.py)

Two clients lie inside the same public prefix but select different static
views. Requests alternate left, right, left, right, left. Left primes `.25`
using /25 IPv4 or /64 IPv6 source; right primes `.24` using the shorter
/24 or /56 source. Later requests use that shorter source. Live schedules
use TTL 120. Expired schedules use left TTL 1, wait at least 1,500 ms and
hold a `.99` refresh for at least 850 ms, then settle for 500 ms after release.

| Observation | Pinned original app | Rust |
| --- | --- | --- |
| Live alternating reads | Each view keeps its own answer; no warm peer work | Same |
| Expired left lookup | Stale `.25`, TTL 30 and EDE 3 before release | Same |
| Right after left refresh | Live `.24`; no additional peer work | Same |
| Final left read | Fresh `.99`, TTL 89 | Fresh `.99`, TTL 89–90 |
| Warm public scope | Private /32 or /128 host marker | Zero on every reply |
| Peer ECS disclosure | None | Only the declared public client prefix |

AD follows validation. Only validating fixtures supply signatures; every
returned signature independently verifies. Original clears response DO when
validation is off; Rust preserves it. This tests RRset TTL expiry with valid
signatures, not RRSIG expiry. The 100 ms stale wait, 20-second retention and
original/native deadlines match the parent schedules. These are isolated
functional settings; measured ordering is not deployment latency evidence.

The original uses the actual Advanced Forwarding app in one server process,
with two private host groups selecting the same peer. Every native position
maps to that original app primitive. Rust uses a catch-all view and a
host-specific view, with the same target settings. Backend pairs are `0/1`,
`1/3` and `2/5` for default, conditional and named positions. Live default
and competing-rule controls precede native conditional/named workloads.

Before Rust replay, all **192 new original profiles and 960 replies** were
compared with the frozen original view matrix. Client input hashes, selected
answers, flags, diagnostics, peer queries/counts and TTLs matched. Two first
validating replies changed from scope /32 to zero within the earlier observed
variation; both values remain recorded. Fresh fixture keys and wire hashes
are retained independently. The [parent comparison](parent-comparison.json)
does not rewrite these values or derive expected answers from Rust.

Raw auditing checks the option-free peer responses directly. A positive
control passes the original raw data, then substitutes an explicit ECS
**scope-zero option** and updates its correlation hashes. The shared audit
still accepts the packet linkage; the absence check rejects it for the
specific option-policy mismatch. Thus a scope-zero client reply is not used
as indirect proof that peer ECS was absent.

Native snapshots retain `Some(Absent)` provenance, a covering /0 index and
the original public lookup source. They must not be rewritten as
`Some(Reported(0))`. Live snapshots contain one entry per view. During left
refresh, stale selection has one active flight. After refresh, native state
retains three entries: old left under /25 or /64 source, fresh left under
/24 or /56 source, and live right under its own backend. All three index
networks are /0, so `(route, network)` alone cannot identify an object.
The checker also binds stored source, lifetime, actual selection and byte
reservation. The final left read selects the fresh source key; right stays
warm. Original direct state replaces its left private host entry and retains
right, plus leaf DNSKEY/DS objects when validating.

The set has **576 processes**, 2,880 workload replies, 576 local-authority
controls, 384 native route controls, 1,056 original direct observations and
1,248 native snapshots. Native snapshots include 1,056 workload and 192
route-control observations. All captures bind source `728d4513`, the loaded
reference assemblies, runner overlay, native runtime and existing locked
Rust 1.99.1 stock/observer fixture-root builds.

| Position | Original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

Across 192 paired profiles and 960 replies, address, AD and stale EDE agree.
Differences occur in DO (480), ECS (577), arrivals (384), completions (384)
and TTL (167). The original first-reply scopes are zero in 191 profiles and
/128 in one validating profile. Warm original/Rust and stock/observer TTLs
differ by at most one second. Typed stock/observer fields and work counts
agree. Original peer totals are 1,152 versus Rust's 2,160; leaf public ECS
appears in zero original and 480 native requests. Arrivals/completions remain
separate: validating right prime is original `9/9` versus native `16/16`;
held left lookup is `10/9` versus `17/16`; final totals are `10/10` versus
`24/24`. These differences remain pending independent decisions.

Reference pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, with the
parent's hash-checked Advanced Forwarding app. SDK/runtime are
10.0.405/10.0.16. Reports record Python 3.13.5, dnspython 2.9.2,
cryptography 51.0.1, h2 4.3.0 and OpenSSL 3.5.10. Each process has a fresh
loopback-only namespace and independent synthetic trust material. Upstream
sockets use IPv4; client sockets use the declared family. Original capture
requires `TDNS_REFERENCE_ADVANCED_FORWARDING`, `--dotnet` and
`--reference-bin` as described by the parent collector.

Eight mutation tests reject reported-zero provenance, collapsed source keys,
wrong warm selection, private-scope leaks, cross-view reuse, lost flights,
conflated arrivals/completions, altered parent controls and changed source,
build, app or route identity. Raw captures, keys/certificates and generated
configuration remain outside Git. Normalized records are compact JSON;
offline verification requires no .NET or cryptography dependency.

The full offline verifier passed, including 693 tests. The API-plan source
check matched 14 upstream files, 146 registrations and 139 primary URLs.
Raw auditing passed all 576 new trials and 1,764 earlier live/expiry/view
trials after the shared checker changes; the explicit-zero substitution
control also passed.

```sh
python3 -B tools/reference/verify_absent_peer_ecs_views.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained private sidecars:
python -B tools/reference/audit_absent_peer_ecs_views.py LOCAL_RAW_ROOT --controls
```

This closes the stated absent-peer-ECS view evidence gap. It grants no
management-reconfiguration, IPv6-upstream, load, structural-coverage,
independent compatibility approval or integrated slice-acceptance credit.
