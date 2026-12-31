# Paired daemon caller deadlines over UDP and TCP

This report remains frozen at `30c21bae`. The [replay at `9600a22b`](../waiter-deadlines-9600a22b/README.md)
repeats the schedule against the changed runtime. The verifier checks this
historical record at its recorded source and requires current-source identity
for the refresh. Audit this report's private raw captures from its frozen recipe
checkout; the raw auditor retains its default current-runtime check.

## Current-source requalification

The [current caller-deadline report](../waiter-deadlines-b941cd4b/report.json)
was captured against source `b941cd4b`. All 32 isolated processes passed,
including the original controls and the stock and instrumented Rust matrices.
The 32 paired replies have no measured differences. The earlier `63a2c9c9`
report remains archived; independent review and acceptance are still open.

`S05-WAITER-CAP`, admission/shared-work cases under Q025/Q026. Recipe source
**`30c21bae`**. All **32 qualified processes** passed on the designated VM108
host, each in a fresh loopback-only namespace. The matrix has eight common
controls and 24 deadline trials across original, stock Rust and observer Rust.
Each deadline trial uses two callers on UDP/UDP, UDP/TCP, TCP/UDP or TCP/TCP;
every combination runs twice per executable.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_deadlines.py) ·
[Native observer](../../../tools/reference/waiter_deadline_observer.rs)

## Observed behavior

Both callers have a **2,000 ms** server-side client limit. The second query is
sent at least 500 ms after the first. The peer holds its single response until
the first caller has actually received SERVFAIL, then waits at least another
150 ms before release. The second caller must receive its answer before its
own deadline. A fresh third client then performs a warm UDP lookup.

| Observation | Original server | Native Rust daemon |
| --- | --- | --- |
| Both callers attached | Two actual pending `Task.WhenAny` promises on one task | Two waiter permits and three actual watch receivers, including the flight's retained receiver |
| First caller expires | SERVFAIL, EDE 0, `Waiting for resolver. Please try again.` | The same client response bytes |
| Shared work after expiry | The same pending root task and one surviving promise | One occupied worker, one flight, one remaining waiter and two receivers |
| Held response released | The second caller receives A `192.0.2.73` | The same client response bytes |
| Warm read and cleanup | No later peer request; empty task map/queue; one cache entry | No later peer request; zero flights/workers/waiters; one entry and exact retained charge |

There are **104 client replies** across the controls and deadline trials.
The original/stock comparison contains **32 paired replies**, all matching
byte-for-byte, with **zero measured TTL difference**. Stock/observer replies
also agree, including bytes at equal TTL. Every process performs one peer
exchange. The existing original DO=0 versus native DO=1 upstream difference
occurs in all ten compared profiles and remains under its existing decision.
No new compatibility difference was observed in the client replies.

Native observer trials retain **54 lifecycle snapshots**. The first caller's
receiver and permit disappear while the second caller and worker remain.
After completion, warm lookup selects the actual retained answer object;
the entry charge, byte count and order entry remain unchanged. The original
counter verifies the same root identity before release and observes its two
promises becoming one. These are direct daemon observations, supplementing
the earlier [native library](../native-waiter-lifecycle/README.md) and
[original attachment](../original-waiter-lifecycle/README.md) campaigns.

## Budgets and scope

The qualified native worker limit is **6,000 ms**. Its 250 ms outer margin
leaves a 5,750 ms peer budget, divided into 2,875 ms EDNS/plain attempts on
this nonvalidating UDP route. The original forwarder timeout is **2,875 ms**.
The release occurs before either first peer attempt expires. Native ingress
allows 3,000 ms, keeping the 2,000 ms resolver deadline observable as a reply.
One worker, zero queued independent lookups, four waiter permits and one
cache entry are configured in native trials. All DNSSEC validation, ECS,
stale serving and prefetch are disabled for this schedule.

A development pilot at the native **default 4,000 ms worker limit** detected
an additional peer datagram before release. A separate retained diagnostic
decoded the EDNS request followed by a plain request, consistent with the
source's 1,875 ms first-attempt budget. The qualified 6,000 ms schedule isolates
caller expiry from that established retry. That pilot did not qualify the
default-worker deadline edges. The [separate default-worker matrix](../waiter-retry-deadlines/README.md)
now measures its 2,000 ms caller schedule and both late-response orders;
this earlier report gives those schedules no inherited credit.

Socket witnesses come from the actual client socket type, protocol and bound
source/destination addresses. TCP replies are read as exact length-prefixed
wire frames. Two separate connections are used for TCP/TCP callers. This
proves functional transport combinations; it is not representative mixed-load
or throughput evidence. Client socket closure and server cancellation remain
separate scenarios.

## Independent controls and provenance

Two unchanged legacy original runners and two new original observer controls
repeat the frozen three-caller 150 ms schedule. Their exact input packets and
typed outcomes match the independent original parent. Two stock and two
observer Rust controls repeat that common contract. All twelve original
processes and their raw parsing complete before native qualification starts.

Original pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`,
TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, SDK 10.0.405
and runtime 10.0.16. Loaded reference assemblies are checked before and after
each workload. The original observer reuses the calibrated read-only runtime
counter; its binary reports its own hash. Physical binaries are checked before
and after every trial. The native stock binary retains its qualified complete
runtime/build identity; the observer is built with locked offline Rust 1.99.1
and the same explicit fixture-roots feature.

Production Rust, vendor code, workspace manifests and lockfile are unchanged.
In a disposable copy, the native observer adds a sender handle to each flight,
wraps each waiting receiver/permit in a guard, and emits state on attachment,
guard drop and warm selection. The guard drops its receiver and permit before
observing the remaining state. An additional diagnostic argument carries the
actual ingress client address without changing cache keys. Exact overlay
hashes, source inventories, executable hashes and build artifacts are bound
in the report. The changed copies remain outside Git and production builds.

The guard and logging affect scheduling and allocations. Stock/observer
controls support the stated application outcomes; they establish no general
noninterference, performance or structural-coverage credit. Fourteen evidence
tests reject early release, restarted/missing clocks, wrong physical transports,
changed diagnostics/inputs, lost original roots, leaked native waiters, aborted
shared work, fabricated warm selection/accounting, incomplete phases, mistyped
zero counts, changed source/overlays, reused processes and altered comparisons.

All 32 raw profiles and exact copied-source/build artifacts passed their audit.
The fourteen new evidence tests, three deviation-ledger tests, pinned-server
API-plan check, Rust probe formatting, two-JSON privacy checks, 698 local
Markdown links and `git diff --check` passed.
The full offline evidence verifier passed; its unittest suite ran **983 tests**
in 226.382 s. This check included the reconciled S03 evidence through `a8f7d2b5`.
The subsequent S03 planning-only update `de5a0d8c` was reconciled in candidate
`a047f92a`. Its local links passed, and the deadline verifier and full raw audit
passed again. It changes no producer, comparator or runtime input used here.

All 32 final processes passed without retry. Development pilots and the
default-budget diagnostic are retained separately and excluded. Raw packets,
configuration, copied sources, local paths and generated test artifacts remain
private. Only packet-free reviewed synthetic observations and recipes enter Git.

The queue remains **41 decision-only / 39 evidence rows**. This supplies the
declared paired deadline and transport cell. Original capacity beyond 513,
default-budget retry/deadline combinations, daemon socket cancellation,
representative mixed load, structural coverage, independent review and
integrated acceptance remain open. No question or slice acceptance changes.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_deadlines.py
python3 -B tools/reference/audit_waiter_deadlines.py LOCAL_CAPTURE_DIRECTORY
```
