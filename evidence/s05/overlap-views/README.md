# Public overlap across private views and both upstream families

The [Rust replay at `608c18b5`](../ECS-ROUTE-REPLAY-608C18B5.md) adds
[stock and observer reports](rust-608c18b5.json.gz) from 1,536 new processes
and [matching trial observations](witnesses-608c18b5.json.gz).
The verifier reproduced the [field comparison](comparison.json) against
the same Technitium controls. The original capture details follow.

Case `S05-ECS-001`, Q043/Q044. Capture source `03e2638a`. The campaign
combines two real client groups, overlapping public scopes, DO-set/DO-clear
queries, warm AD requests and explicit IPv4/IPv6 upstream sockets. It covers
all 12 default, conditional and named UDP/TCP/DoT/HTTP2-DoH positions, both
client/ECS families, validation off/on, either view primed first and two
fresh-process repetitions. Compatibility decisions remain pending.

## Observed behavior

| Field | Pinned Technitium with Advanced Forwarding groups | Native Rust views |
| --- | --- | --- |
| Leaf requests | Two, one per private group; public ECS omitted | Four, two per view; only public ECS disclosed |
| Retained A objects | Two private host-keyed objects | Four route-local objects, narrow and broad in each view |
| Warm answer | The group's first narrow answer, including the public broad-query form | Narrow inside both scopes, broad outside the narrow scope |
| Public response scope | Private /32 or /128 on warm reads | The selected peer's /24 or /16, or /56 or /48 |
| Further warm peer work | Zero | Zero |
| Validating final peer exchanges | 9 | 32 |
| Nonvalidating final peer exchanges | 2 | 4 |

Original group caching prevents a second broad publication in each group.
That is an observed difference from the original core-forwarder overlap
primitive, whose broader-scope selection remains documented in the earlier
[narrow-first](../exact-overlap-routes/README.md) and
[held broad-first](../broad-first-routes/README.md) campaigns. This campaign
does not claim that both original public scopes coexist in a private group.

All six native warm lookups select the actual expected object. Snapshots
retain each route/source key, reported scope, covering network, proof state,
scope index and byte charge. Alternating reads preserve all four entries and
their reservations. No view selects its sibling's answer. Original direct
observations independently retain both private host objects.

Original first-reply scope is bounded to zero or the group's host width.
Six of 768 original main profiles returned the private host marker on that
first reply; **all six had validation disabled**, on TCP routes. The exact
profiles remain in [the field comparison](comparison.json). Other cold
first-view replies used scope zero, and warm replies used the private host
width. The scope observation is retained, not normalized to zero or described
as requiring validation. Its privacy/compatibility decision remains pending.

DO/AD behavior repeats `S05-ECS-AD-REQUEST`: original checked DO-clear cold
replies set AD, but its warm AD-request replies clear it. Rust follows the
request's DO-or-AD preference. Both omit signatures with DO clear. Original
nonvalidating replies clear DO; Rust preserves it. Served signatures and
chains were verified independently of both executables.

## Physical sockets and live route controls

[Socket witnesses](upstream-sockets.json) bind each main/parent process and
raw-capture digest to the actual selected/fallback listeners, socket families,
ports, packet source addresses and configuration digest. IPv6 uses native
AF_INET6 sockets at `::1`, with distinct selected/fallback ports 8854/8855;
IPv4 uses separate loopback addresses on port 8854. IPv6 outbound sources
are explicitly bound to `::1`. No IPv4-mapped connection substitutes for an
IPv6 observation. Each nondefault native view also exercises its competing
default and, for named routes, rule controls from that view's bound client.
Local authoritative replies make zero upstream requests.

This verifies static live positive overlap over both upstream families.
It does not discharge IPv6-upstream denial, shorter-source/cap combinations,
source-zero cross-view expiry, held broad-first publication across views,
management reconfiguration, load, structural coverage or integrated S05/S06
acceptance. Sequential connection counts are functional observations only.

## Qualification and retained evidence

[Inputs](inputs.json) · [Parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_overlap_views.py) ·
[Verifier](../../../tools/reference/verify_overlap_views.py) ·
[Raw auditor](../../../tools/reference/audit_overlap_views.py)

There are **2,320 qualified target processes**: 2,304 main trials, eight
original private-group parent controls and eight original core controls for
the shared endpoint extension. The private-group controls reproduce all 40
frozen input hashes and typed replies, retained state and peer work. The core
controls preserve the prior raw-auditor contract. Independent signature
auditing accommodates fresh trust material; it does not replace these common
input checks.

The campaign retains 23,100 workload replies, 2,320 authority controls and
3,072 native competing-route replies. State comprises 7,740 original
observations and 9,216 native snapshots, including 1,536 route controls and
4,608 actual warm selections. Across the 768 original/stock paired main
profiles, 7,680 replies contain 3,072 answer, 7,680 ECS, 1,152 AD, 1,536 DO
and 6,912 peer-count differences. Main peer totals are 4,224 original versus
13,824 Rust exchanges. These workload-specific counts carry no speed claim.
Stock and observer typed results and work agree within the frozen TTL bounds.

All 2,312 main/private-parent trials passed full raw auditing of wire data,
independent signatures, fixture answers, actual route settings and physical
sockets. The eight core controls passed their separate full raw audit.
After extending the shared route-settings auditor, all 1,170 earlier
exact/overlap and 580 broad-first trials passed fresh raw audits. Eleven
offline tests reject missing profiles, substituted views, selection/charge
changes, public/private scope substitution, wrong disclosure, lost bound
route controls, changed request flags/work and invalid socket witnesses.
The full offline verifier passed **858 tests** with exit zero. The API-plan
check passed against the pinned upstream with `--server`; all 16 synthetic
JSON documents parsed, 635 local Markdown links resolved and packet/key/
private-path checks passed. No compatibility deviation was approved.

Remote reconciliation merged the S03-only update `4f67620d` into `8a4dd1be`
without conflicts or S05 runtime changes. The merged S03 evidence verifier,
all **268 S03 tests**, this campaign's 2,320-process verifier and the three
deviation-ledger tests passed. The full 858-test result above precedes that
merge; these focused checks qualify its changed inputs.

Original pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, with the
recorded Advanced Forwarding assembly, .NET SDK 10.0.405/runtime 10.0.16.
Reports bind loaded assemblies, compiled harness sources, independent trust
material, locked Rust 1.99.1 stock/observer builds and runtime object hashes.
The S05 runtime remains unchanged from `68700e9`; the capture extends its
evidence. Each target used an isolated loopback namespace on the designated
VM108 host. Raw packets, generated keys/certificates and configuration remain
outside Git.

```sh
python3 -B tools/reference/verify_overlap_views.py
python3 -B -m unittest discover -s tools/reference -p test_overlap_views.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained sidecars and capture libraries:
python -B tools/reference/audit_overlap_views.py LOCAL_RAW_ROOT
```
