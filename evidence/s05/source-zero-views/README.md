# Source-zero coexistence and independent expiry across two views

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
The [trial observations](witnesses-0ffdc971.json.gz) accompany the reports.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`946a9264` replay](rust-946a9264.json.gz) and
[trial observations](witnesses-946a9264.json.gz) cover 1,536 stock and observer processes.
Across 12,288 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned.

## Replacement of the incomplete attempt

The first attempt at `946a9264` left 51 completed trials and 30 started
trials without a report. We excluded all six runs. The [sequential repeat](../ECS-ROUTE-REPLAY-A7330B6F.md#repeating-the-six-captures)
completed 256 trials for each build at each route position. All 81 started
profiles have fresh observations in the replacement, each linked to its
raw capture digest. The repeat retained four workers per capture and the
original deadlines. The stock and observer binaries matched the preceding
builds byte for byte.

All 30 trials without reports used UDP, IPv4 clients and validation off.
Each row applies to both the stock and observer builds. The route and
`kind` values identify the [scheduled profiles](inputs.json) in each
[replacement report](rust-946a9264.json.gz).

| Route | Kind | Repeats | Trials per build |
| --- | --- | --- | ---: |
| Default | `u6-cover-v0`, `u6-cover-v1` | a, b | 4 |
| Conditional | `u6-cover-v0`, `u6-zero-v0`, `u6-zero-v1` | a, b | 6 |
| Conditional | `u6-cover-v1` | a | 1 |
| Named (`native`) | `u4-zero-v0`, `u4-zero-v1` | a, b | 4 |

## Original capture

Case `S05-ECS-001`, Q043/Q044. Capture source `a7eb70ea`. The matrix covers
the 12 declared default, conditional and named UDP/TCP/DoT/HTTP2-DoH positions,
both client/ECS families, both physical upstream families, validation off/on
and two fresh-process repetitions. Either view is populated first; its
source-zero or covering entry receives the short TTL. The other view remains
live. First-view order and expiring view vary together, rather than forming
an independent full cross-product.

There are **2,344 qualified target processes**: 2,304 main original/stock/
observer trials and 40 original common-input controls. The 8 private-view
controls match 40 frozen replies, while 32 core-forwarder controls match
128 frozen replies. All 168 input hashes, typed results, retained state and
peer work agree, with zero measured client TTL differences. Original main
trials and raw audits completed before qualified candidate replay.

This completes the stated `S05-ECS-ZERO-COLLISION` cross-view/expiry evidence
cell. Its compatibility decision, the wider Q043 matrix and integrated
S05/S06 acceptance remain open. No deviation was approved.

[Inputs](inputs.json) · [Parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) · [Lifecycle witnesses](lifecycle-witness.json) ·
[Collector](../../../tools/reference/capture_source_zero_views.py) ·
[Verifier](../../../tools/reference/verify_source_zero_views.py) ·
[Raw auditor](../../../tools/reference/audit_source_zero_views.py)

## Controlled sequence

Each route position has 256 trials per executable. Each process runs 16
serial client queries, plus a local authoritative control. Conditional and
named native positions also exercise each view's bound competing routes.
The selected peer independently signs the declared A variants when validation
is enabled; expected values and lifetimes come from the frozen recipe.

1. Send source-zero and ordinary-prefix prime queries in the first view, then
   in its sibling. The peer reports host width for requested source-zero ECS
   and covering scope zero for ordinary ECS. It returns no ECS when the
   original app omits it.
2. Alternate zero/ordinary warm reads in both views.
3. Wait at least 2,400 ms from the short prime, with stale serving disabled.
   Read the surviving class and the sibling view.
4. Refetch the expired covering class if needed, then repeat both forms and
   the sibling reads. An expired special-zero entry need not be refetched
   while a live covering answer can satisfy source zero.

IPv4 uses ordinary source /24, IPv6 /56, with maxima /32 and /64. Source-zero
queries disclose family/source-zero and no address bits in Rust. Both native
classes have the same /0 index network but distinct source keys and scope-use
metadata: `ExactSource(0)` and `Covering`.

## Observed selection and lifetime

| Phase | Native Rust | Original Advanced Forwarding groups |
| --- | --- | --- |
| Four primes | Four distinct objects, two per route/view | Two private host-keyed objects, one per group |
| Warm source zero with both classes live | The view's covering answer | The group's first zero-prime answer |
| Short special-zero object expires | Covering answer stays warm; expired key/index/charge removed | The first private answer expires and is refetched |
| Short covering object expires | Zero selects the live special object; ordinary query refetches covering data | The original never requested that covering answer; its private zero-prime object stays live |
| Final sibling reads | Correct unchanged sibling objects; no new work | Correct unchanged sibling group answer; no new work |

The original app omits public ECS upstream and uses private /32 or /128 keys.
It therefore does not retain both public classes within a group. Its warm
replies expose the host-width marker even for source-zero clients; all main
cold replies in this run reported scope zero. The measured cold-marker count
is zero. Earlier nonzero-source first-reply variability remains in the
separate [overlap report](../overlap-views/README.md), and is not inferred to
have occurred here.

The fresh core-forwarder controls separately preserve the original's two
unscoped/covering entry classes and its warm unscoped selection. They do not
turn the app's one-object-per-group behavior into public-scope coexistence.
The compatibility observations remain distinct by original path.

All 768 observer profiles show exact release of the expired entry's byte
charge, one scope-index member and one retained key. The other three keys
remain fresh and intact. The 384 covering-expiry profiles then restore a fourth entry;
the 384 zero-expiry profiles keep three. Warm reservations and all sibling
charges remain unchanged. Internal accounting is directly observed; these
checks do not establish production RSS accounting.

The 768 original/stock profile comparisons retain 12,288 paired replies.
There are 10,368 address, 6,144 DO, 11,520 ECS and 11,520 peer-count differences;
AD agrees for the configured modes. Original main peer work totals 4,608
exchanges; Rust totals 14,400. Checked profiles finish at original 9/10 versus
native 32/34 exchanges, depending on which class expires. Nonvalidating
profiles finish at original 2/3 versus native 4/5. These different answer and
cache semantics cannot establish a performance advantage.

Across controls and main trials, reports retain **37,032 workload replies**,
2,344 authority controls, 3,072 native competing-route replies, 12,456 original
state observations and 13,824 native snapshots: 12,288 workload snapshots and
1,536 route controls. Actual warm selections total **8,832**. Each selection
is checked against its route, source key, class and reported scope.

## Physical and timing witnesses

The packet-free lifecycle export binds every main process to its source
commit, raw digest, actual listener family/address/port, actual outbound
source, configuration digest and measured expiry window. The raw auditor
places the wait after the last pre-expiry read and before the first survivor
read. It checks declared short TTLs against independent peer wire data and
requires a 2,400–10,000 ms elapsed window. This is a functional expiry bound,
not a latency benchmark.

Both C#'s actual startup `ServeStale` property and Rust's configuration disable
stale service. IPv6 uses AF_INET6 listeners at `::1`, with distinct selected/
fallback ports 8854/8855 and explicit `::1` source binding. IPv4 uses separate
loopback peer addresses on port 8854. Client families are varied separately.
Raw public trust material, signatures, exact served values, request/response
ECS, client correlation, per-reply peer counts, selected routes, compiled
original source, shared runner binaries and cache snapshots are independently
audited. All 2,304 main and 40 common-control trials passed their full audits.

## Capture reliability and limits

The shared collector now supports bounded parallel profiles while publishing
results in declared input order. This recipe configures four workers per
capture, with up to three captures active concurrently. Each trial has its
own output directory, process, trust material
and loopback-only namespace; failed batches cannot publish a complete manifest.
Existing collectors retain their serial default. Fresh common-input controls
qualify the unchanged protocol results after this orchestration refactor.

The [capture process helper](../../../tools/reference/capture_process.py)
stops owned descendants after success, nonzero exit and timeout. It observes
the leader's exit without reaping, keeping the process-group ID reserved
until cleanup. Four tests cover actual parallel overlap and result order,
worker bounds, retained native exits/logs and absence of running descendants
on all three paths. This hardens the former top-process-only timeout cleanup;
it makes no guarantee about an external crash of the coordinating process.

Eleven new evidence tests reject conflated classes, wrong selected objects,
lost byte/index release, sibling replacement, altered disclosure/work,
substituted original inputs, missing profiles/source bindings and fabricated
physical or expiry witnesses. Nine development pilots preceded qualification
and are excluded. The original overlays compiled and all four policy-matched
pilots passed before capture. No qualified batch required a retry.

The full offline evidence verifier passed all **892 tests** in 265.313 s
before reconciliation with the remote S03 update. The pinned-server API-plan
check and all three deviation-ledger tests passed. Privacy checks of all 15
JSON artifacts, 640 local Markdown links and `git diff --check` also passed.

Reconciliation retained remote S03 updates `160bd5ec` and `adfcd043` in
merged candidate `b45eeb0c`. Neither changes the campaign's daemon sources,
workspace manifests or lockfile. The S03 transport verifier passed after
each merge; 281 S03 tests passed after the first merge and all 11 newly added
construction tests passed after the second. The source-zero verifier and
four process-helper and three deviation-ledger tests also passed on the
merged tree. These checks do not transfer S03 coverage credit to S05.

Original pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, with the
recorded Advanced Forwarding assembly and .NET SDK 10.0.405/runtime 10.0.16.
Locked Rust 1.99.1 stock/observer builds retain the unchanged S05 runtime.
All trials ran on the designated VM108 host. Raw packets, generated keys,
configuration and deployment details remain outside Git.

This supplies static source-zero view/lifetime evidence. Mixed-family entries
in one process, other publication orders, management reconfiguration, CD and
other RRset transitions, load, structural coverage and independent approval
remain separate obligations.

```sh
python3 -B tools/reference/verify_source_zero_views.py
python3 -B -m unittest discover -s tools/reference -p test_source_zero_views.py
python3 -B -m unittest discover -s tools/reference -p test_capture_process.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained sidecars and capture libraries:
python -B tools/reference/audit_source_zero_views.py LOCAL_RAW_ROOT
```
