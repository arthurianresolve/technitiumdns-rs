# Shorter-source reads across private views

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
The [comparison](comparison-0ffdc971.json) recorded no TTL differences across 960 replies.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
384 stock and observer processes.
The [comparison](comparison-a7330b6f.json) recorded 192 TTL differences
across 960 paired replies, compared with 168 in the [original comparison](comparison.json).
All other field counts matched.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This `S05-ECS-001` comparison adds static policy views to the [live
socket](../short-source-routes/README.md) and [covered-client expiry](../expired-inside-source/README.md)
schedules. It covers all 12 supported native positions: UDP, TCP, DoT and
DoH/2 with default, conditional and named forwarding, both client/ECS
families, validation off/on and two repetitions in fresh processes.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_short_source_views.py) ·
[Verifier](../../../tools/reference/verify_short_source_views.py) ·
[Raw audit](../../../tools/reference/audit_short_source_views.py)

Two socket clients fall inside the same narrow public ECS scope but select
different private views. Each process alternates left, right, left, right,
left. Left primes `.25` with /25 IPv4 or /64 IPv6 scope; right primes `.24`
with scope zero using the shorter /24 or /56 source. Subsequent requests
advertise that same shorter source. Thus both public entries could cover
both clients, while their private namespaces must keep the answers separate.

| Schedule | Left short-source read | Right warm read | Final left read |
| --- | --- | --- | --- |
| Live, prime TTL 120 | `.25`, no new peer work | `.24`, no new peer work | `.25`, no new peer work |
| Expired, left prime TTL 1 | Stale `.25`, TTL 30 and EDE 3 during held refresh | Live `.24`, TTL 117–118 after release | Fresh `.99`, TTL 89–90 after release |

Both implementations produce those addresses and keep AD tied to validation.
Only validating profiles supply signatures, which independently verify.
Nonvalidating profiles deliberately supply unsigned data. Original clears
response DO with validation off; Rust preserves it. This is RRset TTL
expiry with valid signatures, not RRSIG-expiration evidence.

Expired schedules wait at least 1,500 ms, then hold the selected refresh
for at least 850 ms. Stale wait is 100 ms and retention is 20 seconds.
Original client/forwarder deadlines are 3,000/2,000 ms; native client/worker
deadlines are 2,900/4,000 ms. After release, the collector waits 500 ms
before the final reads. `client_reply_ms` starts after observing the held
query; a queued reply can record zero. The raw audit separately proves
delivery before release. These settings provide functional ordering
evidence, not deployment latency or service limits.

The original uses the actual pinned **Advanced Forwarding app** in one
server process. Its two network groups select the same peer through separate
shadow ECS markers. All three native position mappings use that original
app primitive; they do not claim original default forwarders support native
policy views. Rust uses two configured views with the same target settings,
one catch-all and one host-specific view. Positive default/competing-rule
controls run before conditional/named workloads. Native backend pairs are
`0/1`, `1/3` and `2/5` for default, conditional and named positions.

| Position | Pinned original app | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

Original sends **no public ECS** in any of the 480 leaf requests. Its warm
responses expose the private host marker as scope /32 or /128, while keeping
the client's public address/source fields. Rust sends only the declared
public prefix, never either private host marker, and reports the narrow or
zero public scope. The native peer supplies an ECS option, including scope
zero; this matrix does not extend the separate absent-peer-ECS reply case.

The first original validating response has an observed scope variation:
189 first replies use zero, two use /32 and one uses /128 across the whole
192-process original set. The nonzero cases are validating first replies
rendered with the private cache marker. Every value is retained in the
normalized records and raw audit; comparison does not rewrite it to zero.
The checker bounds this variation to zero or the matching host marker on
the first validating reply. Other cold and warm scopes remain fixed.

| Validation | Phase | Original arrivals/completions | Rust arrivals/completions |
| --- | --- | --- | --- |
| Off | Left prime | 1/1 | 1/1 |
| Off | Right prime | 2/2 | 2/2 |
| Off | Held left lookup | 3/2 | 3/2 |
| Off | Final warm reads | 3/3 | 3/3 |
| On | Left prime | 8/8 | 8/8 |
| On | Right prime | 9/9 | 16/16 |
| On | Held left lookup | 10/9 | 17/16 |
| On | Final warm reads | 10/10 | 24/24 |

Live schedules stop peer work after the right prime. Arrival/completion
counts are sampled when each reply is recorded. Repeated original leaf
queries can have identical wire hashes because public ECS is suppressed;
the auditor binds the held exchange by event order as well as its hash.

Native live snapshots record two publications and three warm selections.
Expired snapshots record two publications, stale fallback with one active
flight, refreshed publication, and two warm selections. The stale narrow
left object remains beside the fresh global left object and the separate
global right object. Actual selection, source prefixes, backend IDs, scope
indexes and byte reservations are checked. Original observations show two
private host entries, left expiry before lookup, then replacement of left
without losing right. Leaf DNSKEY/DS state is also checked when validating.

Before qualified Rust capture, [eight plain-core controls](original-parent.json)
match all 20 frozen client replies and 16 upstream exchanges from the earlier
socket fixture. The three original app matrices were inspected and checked
before Rust replay. All **584 processes** bind source `fa89b590`: 576 main
trials plus those eight parent controls. The set records **2,900 workload
replies**, 584 authority controls, 384 native route controls, 1,076 original
direct observations and 1,248 native snapshots. Native snapshots include
1,056 workload and 192 route-control publications.

The 192 paired profiles contain 960 replies. Address, AD and stale EDE
agree. Differences occur in DO (480), ECS (768), arrivals (384), completions
(384) and TTL (168). Warm TTLs differ by at most one second. Stock and
observer typed replies, TTLs and counts agree. Original peer totals are
1,152 versus Rust's 2,160. Public ECS appears in zero original and 480
native leaf requests. These differences remain pending independent review.

Every process has a fresh loopback-only namespace and independent synthetic
trust material. Reports bind the loaded core, library, common, BouncyCastle
and app assemblies, runner overlay, native runtime and locked Rust 1.99.1
fixture-root builds. Reference pins remain DnsServer
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`. App digest is
`bbceb861a835a54d0257ec27345e9eba6e155fba9c3814d551512ef5c6523806`.
Original SDK/runtime are 10.0.405/10.0.16. Reports record Python 3.13.5,
dnspython 2.9.2, cryptography 51.0.1, h2 4.3.0 and OpenSSL 3.5.10.
Upstream sockets use IPv4; client sockets use the declared family.

The first pilot at `f38fe2a2` stopped before server execution because the
shared peer expected a `narrow` fixture label. The `b2a2f596` retry stopped
while copying the app across filesystems. Both private rejected folders are
retained and receive no qualification credit. `fa89b590` supplies the label
and an EXDEV-only copy fallback; same-filesystem assemblies still share
storage, while mutable trust/configuration stays independent. Five filesystem
tests cover both modes, symlinks, permissions and trust isolation.

All 584 raw trials passed independent wire, signature, state, loaded-app and
actual-configuration auditing. Eight mutation tests reject cross-view answer
reuse, lost sibling state, wrong namespaces, stale flight/counter errors,
unsupported scope variation, missing route controls and changed source,
build or app identity. Raw captures, keys/certificates and generated
configuration remain outside Git. Offline verification needs no .NET or
cryptography dependencies.

The shared raw auditor also passed all 584 earlier live, 298 outside-expiry
and 298 covered-client expiry trials after the parent lookup was restricted
to legacy controls.

After reconciling remote S03 evidence, the full offline verifier at
`59ea1730` passed, including 685 tests. Runtime and Cargo inputs were unchanged
by that merge. The API-plan source check also passed against 14 upstream
files, 146 registrations and 139 primary URLs.

Original capture requires `TDNS_REFERENCE_ADVANCED_FORWARDING` to point to
the pinned `AdvancedForwardingApp.dll`; its digest is checked before use.
Supply the matching .NET executable and core assembly directory with the
collector's `--dotnet` and `--reference-bin` options.

```sh
python3 -B tools/reference/verify_short_source_views.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained private sidecars:
python -B tools/reference/audit_short_source_views.py LOCAL_RAW_ROOT
```

This closes the stated alternating-view evidence gap for shorter-source
socket eligibility. It does not qualify management reconfiguration, IPv6
upstream sockets, other Q043 schedules, load, structural coverage or slice
acceptance. Compatibility differences still require independent decisions.

The [absent-peer-ECS extension](../absent-peer-ecs-views/README.md) now verifies that separate reply
case across all 12 supported native positions, both client/ECS families and
validation settings with direct absence, private-state and refresh observations.
Independent decisions and broader Q043 obligations remain open.
