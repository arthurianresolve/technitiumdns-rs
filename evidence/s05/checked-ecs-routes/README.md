# CD-to-checked ECS transitions across native routes

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
192 stock and observer processes.
Across 576 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../SIGNED-ROUTES-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

The frozen six-query schedule passes twice on the pinned original, stock
Rust and the native cache observer across all 12 supported route positions:
UDP, TCP, DoT and DoH/2, each with default, conditional and named forwarding.
Both IPv4 and IPv6 ECS options have valid and deliberately altered Ed25519
signature controls. Sockets use IPv4 loopback; IPv6 here identifies ECS.
These observations support the AD, echo, diagnostic and deferred-work
decisions. They do not approve those differences or accept S05/S06.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_checked_ecs_routes.py) ·
[Offline verifier](../../../tools/reference/verify_checked_ecs_routes.py) ·
[Raw audit](../../../tools/reference/audit_checked_ecs_routes.py)

Each process sends two CD queries in a left scope, two in a disjoint right
scope, then two checked queries in the left scope. IPv4 uses caller /32
and upstream /24; IPv6 uses caller /128 and upstream /56. The A answer,
TTL 60, DO=1, phase order, IDs and observation interval come from the
[pinned parent](../resolver-validation-ecs-inputs.json). IPv4 queries are
byte-identical to that parent. The terminal peer supplies EDE 0 with empty
text; it is a fixture diagnostic, separate from the validator's EDE 6.

Before qualified Rust capture, four fresh original processes reproduced
both parent scenarios twice using the original root forwarder-zone setup.
All 24 common replies, exact client queries and 36 upstream requests match
the frozen reference. [These controls](original-legacy.json) retain their
separate provenance; they do not substitute for the wider route profiles.

| Position | Pinned original | Rust |
| --- | --- | --- |
| Default | Server default forwarder | View default, backend 0 |
| Conditional | Authoritative forwarder zone | Conditional rule, backend 1 |
| Named | Same original forwarder-zone primitive | Authoritative zone selects `blue`, backend 2 |

TTL-zero positive controls prove that the Rust fallback default works on
backend 0 and, for named profiles, that the competing conditional rule
works on backend 1. Workload requests then use only the selected peer.
The original has no identical named-route primitive in this runner.

| Records | Original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

The main matrix has 288 processes, 1,728 workload replies, 288 local-authority
controls and 192 route controls. The parent comparison adds four processes,
24 workload replies and four authority controls. Original direct-state
observations total 600. Native observations total 672: 576 workload snapshots
and 96 route-control publications with zero retained entries or bytes.

| Observation in every profile | Original | Rust |
| --- | --- | --- |
| Valid CD answer | A + RRSIG, AD=1 | A + RRSIG, AD=0 |
| Valid checked answer | A + RRSIG, AD=1 | A + RRSIG, AD=1 |
| Altered CD answer | A + invalid RRSIG, AD=0 | A + invalid RRSIG, AD=0 |
| Altered checked answer | SERVFAIL, AD=0, no answer | SERVFAIL, AD=0, no answer |
| Cumulative peer requests, both scenarios | `[8,8,9,9,9,9]` | `[1,1,2,2,10,10]` |
| Cold CD ECS source | Capped /24 or /56 | Caller /32 or /128 |

The comparison retains 192 AD, 192 ECS, 240 EDE and 576 cumulative-peer-count
differences across 576 paired replies. Answer data and checked failure
results agree. Original invalid-signature replies carry EDE 0 and 6 on
all six reads. Rust carries EDE 0 on cold CD reads, none on warm CD reads,
and EDE 0 and 6 on both checked failures. For valid data, Rust also carries
EDE 0 on its first checked read; the original's checked reads are warm.

Original snapshots retain one then two scoped A objects: Secure data for
the valid fixture, or ten-second BadCache objects for the altered fixture.
Both retain authenticated leaf DNSKEY and DS objects. Native snapshots
show `[1,1,2,2,3,3]` entries: unchecked left, unchecked right and checked
left. Warm reads select the appropriate actual answer object. Scope-index
and byte accounting reconcile with those entries. The separate failure
map remains empty; checked SERVFAIL is an answer object with a five-second
cache lifetime. Observer fields `validating` and `positive` describe route
policy and absence of an SOA respectively; neither asserts a Secure verdict.
Unchecked and failed checked objects are ineligible for stale serving.

For TCP, DoT and DoH/2 the original uses one workload session with nine
requests. Rust uses three sessions with 1, 1 and 8 requests, corresponding
to the three cache/validation contexts. Readiness-control sessions are
separate. These counts do not measure throughput, latency, load impact or
the separate explicit-peer connection-reuse opt-ins.

The first campaign at `1f91ba09` bound captured source files, exact
runner overlays and loaded assemblies. Rust runtime objects remain equal
to the existing locked 1.99.1 fixture-root builds. The original uses SDK
10.0.405 and records actual runtime 10.0.16. Both global and selected-route
validation are enabled. Python 3.13.5, dnspython 2.9.2, cryptography 51.0.1,
h2 4.3.0 and OpenSSL 3.5.10 are recorded. Each trial uses a fresh loopback-only
network namespace and fresh signing material; encrypted trials also use a
fresh synthetic certificate without changing host trust.

The raw audit reconciles every client/peer packet, diagnostic, signature,
stream binding, direct-state sidecar, compiled original source and loaded
identity. It independently authenticates the synthetic chain and checks
validity or expected rejection for peer and returned client signatures.
Raw captures, generated keys/certificates and configuration stay outside
Git. The offline verifier needs none of those dependencies. Mutation
controls reject changed AD/EDE, missing peer work, merged CD partitions,
wrong routes, missing profiles and broken TLS witnesses.

The first legacy collector pilot at `5b06266a` emitted a datagram shutdown
callback exception. It receives no qualification credit. The corrected
protocol lifecycle at `1f91ba09` was recaptured in four fresh processes;
its worker logs contain no callback exception. Both local raw directories
are retained as `checked-routes-original-legacy` and
`checked-routes-original-legacy-final`.

```sh
python3 -B tools/reference/verify_checked_ecs_routes.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained local sidecars:
python -B tools/reference/audit_checked_ecs_routes.py LOCAL_RAW_ROOT
```

Cross-view transitions, other RRset shapes, IPv6 upstream sockets, load
qualification and the remaining Q043 schedules retain their separate
evidence obligations. Compatibility approval remains pending independent review.
