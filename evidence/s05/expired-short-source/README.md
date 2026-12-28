# Expired narrow scopes and outside socket clients

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
192 stock and observer processes.
Across 192 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This matrix extends the frozen IPv6 UDP control to both client/ECS families,
both validation settings and all 12 supported native route positions:
UDP, TCP, DoT and DoH/2 with default, conditional and named forwarding.
It checks outside clients after TTL expiry. The [covered-client extension](../expired-inside-source/README.md)
now measures inside stale delivery and completed refresh at all 12 positions.
The alternating-view extension below covers that static-view obligation.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_expired_short_source.py) ·
[Verifier](../../../tools/reference/verify_expired_short_source.py) ·
[Raw audit](../../../tools/reference/audit_expired_short_source.py)

Each process primes narrow A `.25` with TTL 1, waits at least 1,500 ms, then
queries from a socket outside that narrow scope with a broader advertised
source. IPv4 uses /25 then /24; IPv6 uses /64 then /56. The selected peer's
next A reply is held for at least 850 ms. Neither implementation returns an
outside-client answer during that window. After release both return fresh
`.99`, TTL 90 and reported scope zero.

The original and native stale wait are 100 ms and the retention window is
20 seconds. Original client/forwarder deadlines are 3,000/2,000 ms. Native
client/worker deadlines are 2,900/4,000 ms; its adapter reserves time within
the worker budget. These are isolated functional test settings. The held
window is below both client deadlines and exceeds the stale wait.

Main requests use DO=1. Nonvalidating profiles deliberately supply unsigned
A data so the retained answer is eligible for stale use. Validating profiles
supply independently verified A+RRSIG and a complete synthetic chain. The
signatures remain valid during this TTL-expiry test; it does not test RRSIG
expiration. With validation off, original clears response DO while Rust
preserves it. AD and signature visibility agree in this fixture.

Before qualified Rust capture, [two original expiry controls](original-legacy.json)
repeat the frozen IPv6 UDP scenario with byte-identical client queries and
all four replies. Their four upstream exchanges match after DNS ID
normalization. A separate [eight-process control](live-parent-controls.json)
checks that the shared capture refactor preserves all 20 earlier live
socket-client replies and 16 upstream exchanges.

| Position | Pinned original | Rust |
| --- | --- | --- |
| Default | Server default forwarder | View default, backend 0 |
| Conditional | Authoritative forwarder zone | Conditional rule, backend 1 |
| Named | Same original forwarder-zone primitive | Authoritative zone selects `blue`, backend 2 |

Positive TTL-zero controls prove that the native fallback default and the
competing conditional rule work before the named target is selected.
Workload requests then reach only the selected peer. The original mapping
does not imply an identical named-route implementation.

| Records | Original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

The qualified set has 298 processes: 288 main profiles, two expiry parent
controls and eight live parent controls. It records 600 workload replies,
298 local-authority controls, 192 route controls, 314 original direct-state
observations and 288 native snapshots. Native snapshots include 192 workload
publications and 96 control publications with zero retained objects/bytes.

Original snapshots show the narrow entry fresh after priming, expired before
lookup, and still retained beside the new scope-zero answer after refresh.
Its displayed stale TTL is 30 while `original_ttl=1` and `expired=true`.
Validated profiles also retain leaf DNSKEY and DS objects.

Native snapshots show the actual two publications. After refresh, the old
narrow object has `ttl=1`, `fresh=false`, `eligible=true` and
`stale_allowed=true`. The new object is fresh at TTL 90. Its stored lookup
prefix remains /24 or /56 while its indexed covering network is /0.
Both objects remain accounted for in the scope index and byte reservation.
Thus the outside-client check is exercised while stale retention is enabled;
it is not made trivial by discarding the old object. Native snapshots do
not observe the intermediate in-flight state. Failure and flight maps are
empty after each publication.

Nonvalidating cumulative peer counts are `[1,2]` for both servers. Validated
counts are `[8,9]` on original and `[8,16]` on Rust. Across 96 compared
profiles, original uses 528 requests versus Rust's 864. Response DO differs
on 96 paired replies; cumulative peer counts differ on 48. Selected data,
TTL, scope, AD/CD, signature visibility and outside-client exclusion agree.

The held witness is tied to the exact incoming upstream query hash, positive
prior peer work, raw release/response order and the final client reply.
Missing witnesses, early replies, insufficient waits, lost stale objects,
wrong routes and source/build changes are rejected by mutation controls.

Main and expiry-parent captures bind `549a9b93`; the live refactor controls
bind `80eebacc`. Every report binds its source, runner overlay, loaded
assemblies, full native runtime objects and existing locked Rust 1.99.1
fixture-root builds. Original SDK 10.0.405 records actual runtime 10.0.16.
Python 3.13.5, dnspython 2.9.2, cryptography 51.0.1, h2 4.3.0 and OpenSSL
3.5.10 are recorded. Upstream sockets use IPv4; client sockets use the
declared family. Each process runs in a fresh loopback-only namespace.

The shared capture setup owns isolation, executable identity, public fixture
material, synthetic TLS trust and hash-checked shared assemblies. Each
workload owns its fixture, schedule and settings. The shared audit was also
rerun successfully against all 584 earlier live trials. Private captures,
keys/certificates and configuration remain outside Git. Offline verification
requires no .NET or cryptography dependency.

The first native pilot at `80eebacc` rejected the original's 3,000 ms client
deadline because native configuration caps it at 2,900 ms. Its local
`-deadline-rejected` directories are retained and receive no native
qualification credit. `549a9b93` declares the supported native deadline and
recaptures the expiry parent and complete matrix in fresh processes.

```sh
python3 -B tools/reference/verify_expired_short_source.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained private sidecars:
python -B tools/reference/audit_expired_short_source.py LOCAL_RAW_ROOT
```

These are bounded no-early-reply checks. They do not qualify deployment
latency, throughput, structural coverage or compatibility approval.

The [alternating-view extension](../short-source-views/README.md) now covers live and expired
shorter-source reads across static views at all 12 supported native positions.
Other Q043 schedules and independent compatibility decisions remain open.
