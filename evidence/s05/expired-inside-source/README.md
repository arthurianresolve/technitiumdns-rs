# Expired narrow scopes and covered socket clients

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
The [comparison](comparison-0ffdc971.json) recorded 96 TTL differences across 288 replies.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
192 stock and observer processes.
Across 288 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This `S05-ECS-001` matrix complements the [outside-client expiry
comparison](../expired-short-source/README.md). It covers all 12 supported
native route positions: UDP, TCP, DoT and DoH/2 with default, conditional
and named forwarding, both client/ECS families and validation settings,
twice in fresh processes. The later alternating-view extension is linked below.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_expired_inside.py) ·
[Verifier](../../../tools/reference/verify_expired_inside.py) ·
[Raw audit](../../../tools/reference/audit_expired_inside.py)

Each process primes narrow A `.25` with TTL 1, waits at least 1,500 ms,
then queries from the **same covered socket** with a shorter advertised
ECS source. IPv4 uses /25 then /24; IPv6 uses /64 then /56. The selected
peer's `.99` refresh is held for at least 850 ms. After release and a
500 ms settling interval, a final warm read checks actual replacement.

| Phase | Pinned original | Rust |
| --- | --- | --- |
| Prime | `.25`, TTL 1, narrow scope | Same |
| Refresh held | Waits; then `.99`, TTL 90, scope 0 after release | Returns stale `.25`, TTL 30, narrow scope and EDE 3 before release |
| Final warm | `.99`, TTL 89, scope 0; no further peer work | `.99`, TTL 89–90, scope 0; no further peer work |

The EDE text is `lab.example.com A IN` with validation off and
`lab.example.com RRSIG IN` with validation on. AD follows the validation
setting. Validating profiles carry independently verified A+RRSIG and a
complete synthetic chain. The signatures remain valid during this **RRset
TTL expiry** test; it provides no RRSIG-expiration evidence. Nonvalidating
profiles use unsigned data. Original clears response DO in that mode while
Rust preserves it.

The original and native stale waits are 100 ms and retention is 20 seconds.
Original client/forwarder deadlines are 3,000/2,000 ms; native client/worker
deadlines are 2,900/4,000 ms. These are isolated functional settings.
`client_reply_ms` starts when the controller observes the held upstream
query, so a stale reply already queued can record zero. It is not a
client-latency measurement. The raw audit checks delivery before release
independently of that duration.

Incoming peer queries and completed exchanges are separate observations,
sampled when the controller records each client reply:

| Validation | Phase | Original arrivals/completions | Rust arrivals/completions |
| --- | --- | --- | --- |
| Off | Prime | 1/1 | 1/1 |
| Off | Held lookup | 2/2 | 2/1 |
| Off | Final warm | 2/2 | 2/2 |
| On | Prime | 8/8 | 8/8 |
| On | Held lookup | 9/9 | 9/8 |
| On | Final warm | 9/9 | 16/16 |

Native snapshots record `publish, fallback, publish, warm`. Entry counts
are `1,1,2,2`; flight counts are `0,1,0,0`. Fallback selects the actual
stale narrow object with refresh still active. After publication, the warm
read selects the actual fresh global object while retaining the expired
narrow sibling. Byte reservations and scope indexes account for both.
Original direct observations cover prime, pre-lookup expiry, completed
refresh and final warm state; its expired record displays stale TTL 30
with original TTL 1.

| Position | Pinned original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

Original named controls use its forwarder-zone primitive. Native named
controls select backend 2 after positive controls on the default and
competing conditional backends; workload traffic reaches only the selected
peer. This mapping does not claim identical routing implementations.

Before qualified Rust capture, [eight original live controls](live-parent-controls.json)
match all 20 frozen client replies and 16 upstream exchanges. [Two original
outside-expiry controls](original-legacy.json) match four frozen replies
and four upstream exchanges. Peer comparisons normalize only DNS IDs.
These common controls qualify direct assembly linking and independent
mutable trust configuration before the inside schedule is compared.

The qualified set has **298 processes**, 888 workload replies, 298
local-authority controls, 192 route controls, 410 original direct-state
observations and 480 native snapshots. Native snapshots include 384 workload
and 96 route-control observations. All bind collector source `5489b344`,
loaded reference assemblies, runner overlay, native runtime objects and
the existing locked Rust 1.99.1 stock/observer fixture-root builds.
Reference pins are DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`.
Original SDK 10.0.405 uses runtime 10.0.16. Reports record Python 3.13.5,
dnspython 2.9.2, cryptography 51.0.1, h2 4.3.0 and OpenSSL 3.5.10.
Upstream sockets use IPv4; each process has a fresh loopback-only namespace.

Across 96 paired profiles and 288 replies, differences occur in address
(96), ECS (96), EDE (96), DO (144), completed exchanges (144), incoming
queries (48) and TTL (192). Final warm TTLs differ by at most one second.
Original peer totals are 528 versus Rust's 864. Stock and observer typed
replies and work counts agree. These differences remain **pending independent
review** under `S05-ECS-COVERING-SHORT-SOURCE`; no compatibility approval
or integrated slice acceptance is inferred.

The raw audit independently verifies signatures, wire diagnostics, actual
configuration, delivery/release order and arrival/completion accounting.
Mutation controls reject missing/false early witnesses, lost EDE, stale
selection without a flight, wrong warm selection, extra peer work and
changed source/build/route identity. Shared audit changes were also rerun
against all 584 earlier live and 298 outside-expiry trials. Private captures,
keys/certificates and generated configuration remain outside Git. Offline
verification requires neither .NET nor cryptography dependencies.

The full offline verifier passed, including 664 tests. The API-plan check
also matched 14 pinned upstream files, 146 registrations and 139 primary URLs.

```sh
python3 -B tools/reference/verify_expired_inside.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained private sidecars:
python -B tools/reference/audit_expired_inside.py LOCAL_RAW_ROOT
```

These observations provide no deployment load, service-limit or structural
coverage qualification. Other Q043 schedules and IPv6 upstream sockets retain their separate obligations.

The [alternating-view extension](../short-source-views/README.md) now covers live and expired
shorter-source reads across static views at all 12 supported native positions.
Other Q043 schedules and independent compatibility decisions remain open.
