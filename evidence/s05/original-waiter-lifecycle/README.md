# Original-server caller attachment and bounded same-key admission

`S05-WAITER-CAP`, admission cases `S05-ADMISSION-001`/`002`, Q025. Capture
recipe source **`2b496c17`**. Fourteen fresh original-server processes passed
in separate loopback-only namespaces on the designated VM108 host. There are
**2,076 held caller replies and 14 warm replies**. Twelve observer processes
directly observe **2,070 pending caller continuations** across the matrix.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/original_waiter_lifecycle.py) ·
[Read-only observer](../../../tools/reference/original_waiter_observer.cs) ·
[Verifier](../../../tools/reference/verify_original_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_original_waiter_lifecycle.py)

## Independent controls and measured range

Two fresh processes execute the frozen, unchanged legacy runner for three
callers. Two observer processes repeat those same client packets and typed
outcomes. All four reproduce the reviewed original parent: three answers,
one peer request, one task-map entry, zero queued workers, one retained cache
entry and no later peer work. The counter is additional evidence; the older
capture's explicit attachment gap remains intact within its historical scope.

The observer then measures **1, 2, 3, 4, 512 and 513 callers**, twice each.
Every caller receives its own correlated answer. Each held observation has
one resolver task and zero queued workers. The actual shared task has one
pending `Task.WhenAny` continuation per offered caller. All inspected promises
reference that exact resolver task and a still-pending delay task. The peer
has one request and no additional datagram. After release, all callers receive
A `192.0.2.73`; the next read is warm, and the task map and queue are empty.

This establishes an observed **lower bound of 513 admitted same-key callers**
in this configuration. No saturation point was found within the declared
range. It does not establish unlimited capacity or capacity on another host,
route, transport or rate-limit configuration. The inspected [locking and wait
path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5104)
queues a worker only when a new resolver-task key is added; these same-key
calls join the existing task. The measured result remains separate from a
review of all possible admission paths.

The companion [native library campaign](../native-waiter-lifecycle/README.md)
supplies configured waiter limits, actual receivers, cancellation and separate
caller deadlines. These are separately scoped observations. Original capacity
beyond 513 and a paired original/native timeout-edge comparison remain open.

## Observer qualification

The original server and library assemblies are unchanged. Each process
checks the three loaded assembly hashes against the pinned S00/S04 reference
before and after its workload. Pins remain DnsServer
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, SDK **10.0.405**, runtime
**10.0.16**. Only the development runner gains read-only observation and
bounded client construction. The runner identities are checked before and
after every trial; the observer also reports its own executing assembly hash.

The observer reads the pinned runtime's private `Task.m_continuationObject`.
It copies a continuation list while holding its lock and rejects a completed
root or a changed collection. Every non-null entry must be a pending
`Task.TwoTaskWhenAnyPromise<Task>` whose `_task1` is the actual root and whose
`_task2` is a pending delay. Unknown entry types fail observation rather than
being counted as zero. This interpretation is restricted to the recorded
`System.Private.CoreLib` identity and hash.

Each observer process first calibrates a separate synthetic task: measured
counts **0, 1, 2**, then **1** after the short delay completes. Completed roots
and an unknown continuation type must both be rejected. This verifies the
counter's zero and rejection paths. The synthetic delay control gives no
credit for an original DNS caller deadline.

Taking the list lock and reading runtime internals can affect scheduling.
Fresh legacy/observer controls reproduce the stated application outcomes;
they do not establish general observer noninterference, performance or
structural coverage. No original binaries are rewritten or instrumented.

## Functional schedule and audit

All profiles retain the parent's 150 ms peer hold, 100 ms quiet window,
3,000 ms client deadline, 1,000 ms forwarder timeout and one affinity-limited
worker. The expanded sender yields 2 ms after each 16-packet batch to avoid
an uncontrolled local burst; the three-caller control never reaches a batch
boundary. This is a functional admission schedule, not representative load.

The independent packet auditor checks every client ID/question/input hash,
flags, address and TTL, the supplied peer answer, actual loopback source,
warm work and cleanup. All client TTLs lie in the declared **58–60 s** range.
Raw namespace evidence, packet bytes and runtime observations reproduce the
exported report. Ten evidence tests reject missing or incorrect continuations,
wrong root/delay/state, additional work, incomplete cleanup, substituted client
inputs or lifetimes, mistyped zero counts, failed runtime calibration, changed
executing binaries, missing common controls and reused processes.

The full offline evidence verifier passed before reconciliation with the
remote S03 EDE extension; its unittest suite ran **938 tests** in 187.152 s.
The pinned-server API-plan check, three deviation-ledger tests, privacy checks
for both JSON artifacts, 676 local Markdown links and `git diff --check` passed.
Remote S03 EDE work through `b6329e98` was then reconciled in candidate
`272fe92f`. The S03 transport verifier and all **308 S03 tests** passed on that
merge, as did the original waiter verifier, full raw audit and three ledger
tests. The merge changes no production Rust, vendor or root build inputs
used by these waiter observations. No S03 coverage credit transfers here.

Development calibration/live pilots and an earlier 14-process development
batch are retained separately and excluded. All fourteen final qualified
processes passed without a retry. The private raw captures, configuration,
copied assemblies and paths remain outside Git. Only packet-free synthetic
observations and input recipes are committed.

The queue retains **41 complete scoped campaign cells / 39 row-specific gaps**.
This narrows the original attachment and bounded-admission gap. Original capacity
beyond 513, other caller/worker expiry, daemon socket cancellation and mixed UDP/TCP
load, structural coverage, independent review and integrated acceptance remain
separate. No question, compatibility deviation or slice is approved here.

```sh
python3 -B tools/reference/verify_original_waiter_lifecycle.py
python3 -B -m unittest discover -s tools/reference -p test_original_waiter_lifecycle.py
python3 -B tools/reference/audit_original_waiter_lifecycle.py LOCAL_CAPTURE_DIRECTORY

# Use the established private reference SDK and a fresh work directory.
export TDNS_REFERENCE_DOTNET=LOCAL_REFERENCE_DOTNET
python3 -B tools/reference/original_waiter_lifecycle.py --prepare LOCAL_WORK \
  --reference PINNED_REFERENCE_BIN --legacy FROZEN_LEGACY_RUNNER_DLL
python3 -B tools/reference/original_waiter_lifecycle.py --collect LOCAL_WORK
```

The later [paired daemon deadline matrix](../waiter-deadlines/README.md) supplies
its 2,000 ms client / 6,000 ms native worker schedule across all four UDP/TCP
pairings. The [default-worker matrix](../waiter-retry-deadlines/README.md) separately
measures its 2,000 ms caller schedule and both late-response orders, and the
[native-library refresh](../native-waiter-lifecycle-counter-refresh/README.md)
restores its library limit/cancellation scope. Other expiry schedules, socket
cancellation and representative load remain open; these observations are unchanged.
