# Signed scoped denial over native IPv6 encrypted sockets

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

Cases `S05-STALE-002` and `S05-ECS-001`, Q027/Q043/Q044. The first capture used
`d8b9569d`. This campaign repeats the frozen signed TTL-zero denial schedule
on **native IPv6 DoT and HTTP/2 DoH upstream sockets**. It covers default,
conditional and named routes, IPv4/IPv6 ECS options, validation off/on,
NXDOMAIN/NODATA and two independent repetitions. Client sockets remain IPv4;
ECS families and physical upstream families are separate observations.

The 384 qualified processes comprise 96 fresh original IPv4 common-input
controls, 96 original IPv6 trials and 192 stock/observer IPv6 trials. This
supplies the IPv6 signed-denial evidence for `S05-NATIVE-DOH-ECS`. The earlier
[two-view overlap campaign](../overlap-views/README.md) supplies positive
IPv6 view selection. Independent compatibility decisions, other Q043
combinations and integrated S05/S06 acceptance remain open.

[Inputs](inputs.json) · [Independent parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_ipv6_encrypted_zero_denial.py) ·
[Verifier](../../../tools/reference/verify_ipv6_encrypted_zero_denial.py) ·
[Raw auditor](../../../tools/reference/audit_ipv6_encrypted_zero_denial.py)

## Workload and observed results

Each route position has 32 trials per executable. A DNSKEY warm-up precedes
broad and disjoint A publications. After broad expiry, the peer sends a
signed TTL-zero denial for the covered source. The next covered read
refetches fresh A data; the disjoint answer remains warm with no extra work.
Every process also answers a synthetic local-authority control with zero
upstream requests. Conditional and named Rust routes exercise live competing
backends, whose answers are deliberately distinct and uncacheable.

| Observation | Pinned Technitium | Rust |
| --- | --- | --- |
| Checked negative response | Correct NXDOMAIN/NODATA, AD set | Same negative result, AD set |
| Nonvalidating response | AD clear; DO clear and supplied proofs omitted | AD clear; preserves DO and supplied proofs |
| First denial SOA TTL | 30 | 0 |
| Retained covered state | Original stale/negative state remains directly observed | No admitted zero-TTL denial; covered data refetched |
| Disjoint live answer | Remains usable without another query | Remains usable without another query |
| Cold capped echo | Original /24 or /56 | Caller /25 or /64 |
| Warm disjoint peer work | Zero | Zero |

Original and native replies preserve the earlier IPv4 differences, with
unchanged client input bytes. New original IPv6 replies match all 576 fresh
original IPv4 control replies, including state and peer work; the IPv4
controls also match all 576 frozen parent replies. Both comparisons measured
**zero client TTL differences**. Wire signatures use independent fresh keys,
so signed reply hashes are retained individually rather than claimed equal.

The 96 paired original/stock profiles compare 576 replies. Differences are
240 answer fields, 96 authority fields, 288 DO fields, 384 ECS fields and
288 peer-count fields. Main peer totals are 816 original and 1,536 Rust
exchanges; stock and observer typed results and work agree within the frozen
TTL bounds. These are functional counts, with no speed or load claim.

Across controls and main trials, reports retain **2,304 workload replies**,
384 local-authority controls, 192 native competing-route replies, 1,152
original state observations and 672 native snapshots: 576 workload snapshots
plus 96 route controls. The exact negative/covered/disjoint objects, route
indices, sources, scope indexes, proof states, byte accounting and completed
flights remain checked by the shared denial verifier.

## Physical and independent proof observations

Each IPv6 trial records the actual selected/fallback listener socket family,
address, port and protocol before requests begin. Both listeners use native
AF_INET6 at `::1`, on ports 8854 and 8855. All peer packets and TLS session
records have source `::1`; configured native targets explicitly bind that
source. The raw auditor joins these observations to actual original/native
configuration and selected route. An IPv4 connection or changed fallback
port cannot satisfy the contract. TLS is 1.3, with `h2` on DoH; DoT accepts
its measured absent ALPN.

The raw sidecar contains public synthetic trust material. Its root matches
the reported anchor. Independent library verification authenticates every
DS/DNSKEY link and every served A, SOA and NSEC signature, including when
resolver validation is disabled. The semantic denial oracle checks the
closest encloser, wildcard/name interval or NODATA bitmap. Client RRsets must
come from the authenticated peer objects; original TTL rewriting is checked
separately. Raw query correlation, ECS disclosure, response flags, actual
binary/assembly identities, compiled original source, route controls and
cache snapshots are also reconciled.

All **288 IPv6 main trials** passed this full raw/proof/socket/configuration
audit. All 96 fresh original IPv4 controls passed their raw/identity audit.
The shared auditor also reverified the earlier 288 encrypted and 48 UDP
trials after parameterization; its unchanged default contract passed all
eight existing encrypted-denial tests. Nine new offline tests reject altered
independent inputs, IPv4 listener/session substitution, changed caps,
zero-TTL or sibling-selection changes, dropped route controls and substituted
source/profile/cache state.

The full offline verifier passed **877 tests** with exit zero. The API-plan
check passed against the pinned upstream with `--server`; all 15 synthetic
JSON documents parsed, 633 local Markdown links resolved and packet/key/
private-path checks passed. The ledger contains 40 decision-only rows and
40 rows with evidence gaps. No deviation was approved.

## Capture qualification and limits

The producer and recipe were frozen before qualified captures. Original
common-input controls passed before qualified IPv6 capture, and original
IPv6 raw/proof audits passed before qualified candidate replay. Four earlier
IPv6 development pilots passed but are excluded from the qualified count.
An initial IPv6 original batch stopped when the evidence volume filled.
Its partial directories and errors remain retained and excluded. Byte-identical
generated binary copies were verified and deduplicated with hard links;
source, packets and reports were preserved. All three original batches were
then rerun from fresh directories and completed with exit zero. The same
frozen producer and inputs were used throughout.

Original pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK
10.0.405/runtime 10.0.16. Reports retain loaded assembly, tool, fixture,
binary, build and source identities. Locked Rust 1.99.1 stock/observer builds
retain the unchanged S05 runtime. All target processes used fresh
loopback-only namespaces on the designated VM108 host. Raw packets,
configuration, generated keys/certificates and deployment details remain
outside Git.

This is one-view signed-denial evidence. It does not establish negative
cross-view transitions, other RRsets or policies, source-zero expiry across
views, cancellation/disconnect behavior, default deployment trust, load,
MC/DC, independent deviation approval or slice acceptance. The connection
records are reusable original baselines for a later same-input opt-in
session-reuse replay; this run used Rust's default session policy.

```sh
python3 -B tools/reference/verify_ipv6_encrypted_zero_denial.py
python3 -B -m unittest discover -s tools/reference -p test_ipv6_encrypted_zero_denial.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained sidecars and capture libraries:
python -B tools/reference/audit_ipv6_encrypted_zero_denial.py LOCAL_RAW_ROOT
```
