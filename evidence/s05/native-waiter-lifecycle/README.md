# Native waiter attachment, cancellation and independent deadlines

For the [library replay at `6d33d34d`](../waiter-retry-deadlines-6d33d34d/README.md#native-library), see the shared waiter results.
This report retains its frozen `2e79c4d5` observations. The verifier checks it
at its recorded source and requires current-runtime identity for the refresh.
Audit these historical raw captures from their frozen recipe checkout; the
raw auditor retains its default current-source check.

Candidate evidence for `S05-WAITER-CAP`, admission cases `S05-ADMISSION-001`
and `S05-ADMISSION-002`, and shared-work questions Q025/Q026. The source and
recipe are frozen at `2e79c4d5`. **26 fresh test processes passed** in separate
loopback-only namespaces on the designated VM108 host. The ten new probe
processes retain **2,128 direct state snapshots**. Sixteen stock/observer
control processes repeat four existing lifecycle tests twice per executable.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/native_waiter_lifecycle.py) ·
[Test module](../../../tools/reference/waiter_lifecycle_probe.rs) ·
[Offline verifier](../../../tools/reference/verify_native_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_native_waiter_lifecycle.py)

## Direct observations

| Schedule | Observation |
| --- | --- |
| Same-key limits 1, 2, 4 and 512; twice each | Each admitted caller adds one actual watch receiver and consumes one waiter permit. The stored flight retains one additional receiver. The next caller is rejected at the configured waiter limit. |
| Cancel one caller, then request another name | Only that caller's receiver and permit disappear. The single occupied worker rejects the independent miss without leaving another flight. A same-key replacement attaches successfully. |
| Cancel every caller | Zero caller permits remain, while the sole flight, its stored receiver and the running worker remain. The controlled peer sees no second request during the bounded quiet window. |
| Release the peer after every caller has left | The worker publishes one positive entry and finishes. A subsequent warm lookup selects that exact answer object. The cache has one order entry and its byte count equals the retained entry's charge. No later peer request occurs in the quiet window. |
| Short deadline 120 ms, long deadline 2,000 ms; twice | Both callers attach to one flight. The short caller returns `Deadline`; the long caller remains pending with its receiver, permit and worker intact. A replacement joins, both survivors receive the held result, and the next lookup is warm without additional peer traffic. |

Capacity profiles use an ingress deadline of 2,900 ms, subject to the native
pool's independently reported **2,500 ms** client limit. The worker deadline
is **4,000 ms**; one worker and zero queued independent lookups are configured.
The deadline profile's 120/2,000 ms caller deadlines fall below the pool limit.
The 30 ms peer quiet checks are bounded functional observations, not proof
that arbitrary future traffic is impossible or measurements of throughput.

The stock/observer controls execute these existing tests without changing
their assertions:

- `cancelled_waiter_releases_only_its_slot_and_failed_reservations_leave_no_orphan`
- `a_full_queue_allows_joining_but_rejects_an_independent_miss`
- `peer_timeout_releases_capacity_and_a_late_answer_cannot_repopulate_the_cache`
- `native_admission::native_publication_at_capacity_keeps_workers_and_waiters_independent`

They cover queue joining, worker and waiter limits, late peer data after worker
timeout, cache cleanup, separate policy views and authority publication while
resolver work is saturated. The publication test drives the real dispatcher
and authority store with UDP/TCP ingress metadata; it does not transmit those
client requests over UDP/TCP sockets.

## Observer and provenance

The repository's production Rust sources, workspace manifests, dependencies
and lockfile are unchanged. Rust 1.99.1 builds a stock library-test executable
and a separate observer executable with the default Cargo feature selection,
locked offline dependencies, debug information disabled and incremental
compilation disabled. The report binds both executable digests, compiler and
Cargo versions, build logs, compiler artifact streams, runtime source objects
and exact overlay hashes.

Both executed ELF images were checked as little-endian 64-bit x86-64.
The frozen workspace `Cargo.lock` SHA-256 is
`ecc339ea8700bea9f88e29f8b2ad45a7f35cec6f47c32d98560df7aa925a0f52`.

In a disposable checkout, the observer adds a development-only test module
and three `cfg(test)` additions in `pool.rs`: a sender field in each flight,
a sender clone before ownership moves to the worker, and its initialization.
Tokio exposes receiver counts on the sender. The extra handle remains only
until the existing flight is removed. It does not create another receiver.
Its source and lifetime are explicit; the unchanged controls pass in both
executables. This supports the stated test observations, not unrestricted
noninterference or release coverage claims.

The launcher verifies every required test is compiled exactly once. Capture
rejects a zero-test run and refuses to overwrite an existing trial. The shared
process helper bounds each owned process group. The raw auditor re-reads all
26 log files, actual binaries, build artifacts and exact source overlays, then
matches every exported process and snapshot to its retained log.

Preparation retained one failed probe build (receiver-count API selection),
one zero-test launcher pilot and one successful capacity-one pilot. None is
included in the qualified matrix. No qualified process failed or was retried.
Twelve offline tests reject missing receivers/phases, retained permits, early
worker release or cache publication, altered deadlines/accounting, missing or
boolean zero counts, changed source/overlay identity, reused processes,
omitted profiles, zero-test captures and stock substitution.

The pinned-server API-plan check, three deviation-ledger tests, formatting,
privacy checks for both JSON artifacts and 672 local Markdown links passed.
The full offline evidence verifier passed; its unittest suite ran **928 tests**
in 242.013 s. Remote documentation updates through `6da90bb5` were reconciled
in candidate `a3e416c2` before this check. They leave the campaign's frozen
production runtime inputs unchanged.

## Remaining work

This supplies direct **native library** attachment, task/cache state,
configured saturation and caller-deadline evidence within its frozen source.
The [transport-counter refresh](../native-waiter-lifecycle-counter-refresh/README.md)
repeats these inputs after the transport-counter change. The [original campaign](../original-waiter-lifecycle/README.md)
separately observes attachment through 513 callers. Original capacity beyond
513, other daemon expiry schedules, socket disconnects, mixed UDP/TCP load,
structural coverage, independent review and integrated acceptance remain open.
The [adjudication queue](../COMPATIBILITY-ADJUDICATION.md) tracks remaining gaps.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B -m unittest discover -s tools/reference -p test_native_waiter_lifecycle.py
python3 -B tools/reference/audit_native_waiter_lifecycle.py LOCAL_CAPTURE_DIRECTORY

# Fresh development capture; use separate, nonexisting working directories.
python3 -B tools/reference/native_waiter_lifecycle.py --prepare LOCAL_WORK --target LOCAL_TARGET
python3 -B tools/reference/native_waiter_lifecycle.py --collect LOCAL_WORK
```

Raw logs, copied sources, local paths and generated test data remain outside
Git. Only the reviewed packet-free synthetic inputs and observations are
committed. No compatibility decision, question status or slice acceptance
changes.

The later [paired daemon deadline matrix](../waiter-deadlines/README.md) supplies
its 2,000 ms client / 6,000 ms native worker schedule across all four UDP/TCP
pairings. The [default-worker matrix](../waiter-retry-deadlines/README.md) separately
measures its 2,000 ms caller schedule and both late-response orders. Other expiry
schedules, socket cancellation and representative load remain open; this
archived campaign's observations are unchanged.
