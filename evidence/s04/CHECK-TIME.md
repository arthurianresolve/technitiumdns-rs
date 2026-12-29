# Q022 per-feed check activity windows

For `S04-LISTS-001`, the pinned Core and Advanced Blocking implementations
were observed again with the same seven feed schedules as the reviewed
[refresh baseline](LIST-REFRESH.md). The reference runner bracketed each
initial check, update and restart stage with .NET UTC ticks. The isolated
HTTP peer recorded when it received and completed each A or B response.
Each stage then observed the peer for a configured 150 ms quiet interval.
The comparator checks the actual interval, requiring at least 140 ms, and
stores its measured length. The submitted pair's shortest was 148.3568 ms.

[Machine-readable observations](list-check-time-observations.json) · [Capture runner](../../tools/reference/capture_policy_lists.sh) · [Comparator and controls](../../tools/reference/compare_policy_check_time.py)

Each of two independent paired runs used four distinct .NET processes in
fresh loopback-only namespaces. The submitted pair used processes
`953866`, `954014`, `954172` and `954323`; the confirming pair used
`953133`, `953284`, `953440` and `953590`. Each capture recorded 42 stage
windows and 57 HTTP exchanges. Of the 14 restart windows, Core made zero
requests in seven and Advanced Blocking made zero in six. Advanced Blocking
retried B in the `error-without-cache` restart window. Initial and updated
stages gave the same peer a positive control before these zero windows.
The comparator rejected a request shifted before its window, a missing
timing event, a response placed before its request and reused process IDs.

All 42 membership and cache states, 57 HTTP response descriptions and four
loaded assembly digests matched the frozen S04 reference in both runs.
The aggregate Core check clock fell inside all 14 initial and updated
action windows. The per-feed HTTP event times are external activity
observations. The original source has only aggregate update clocks and
per-feed file modification times; neither gives an internal per-feed check
clock. Q022-CHECK-TIME remains **open and unverified** for internal clock
parity. The [Rust daemon observation](../S00-S04-REVALIDATION.md#s04-policy) now
covers publication, failed fetches and restart. Original internal clock
evidence remains unavailable. S05 resolver selection is unaffected.

The raw wall-clock ticks and peer logs remain in the ignored run directories.
The committed report retains relative 100 ns offsets and measured quiet
durations, along with input, baseline and capture-code digests. The first
comparison represented submillisecond request durations as zero whole
milliseconds. Reprocessing the same raw observations at 100 ns precision
preserved every other report field. A second comparator revision added
action-end bounds and the offline report validator. Its four controls passed
on both complete paired runs. These exploratory reports remain in their
ignored run directories.
This supplemental observation is outside the frozen S04 input/reference
digest list in [REVIEW-02.md](REVIEW-02.md#fixture-identity); it does not
revise the accepted functional result.

```sh
bash tools/reference/capture_policy_lists.sh --check-time
PYTHONDONTWRITEBYTECODE=1 python3 tools/reference/verify_evidence.py
```


## Real periodic and automatic warm restart observations

The [schedule archive](feed-schedule/README.md) now records the original Core
aggregate `last_updated_on_utc` and .NET UTC alongside monotonic elapsed time.
In two real-hour runs, it advances on CURRENT publication, resets to the zero
.NET date on warm restart while rules and cached validators recover, and
advances on the final manual 304. A separate pair uses four new original
processes and no manual refresh: the unchanged startup timer sends NEW after
4,658 / 4,665 ms, and its automatic 304 advances the previously zero aggregate
clock without changing accepted bytes.

This observation does not expose an original internal per-feed check clock.
Rust persists successful publication time and keeps fetch attempts local to
the process. An unchanged canary whose publication is already due can therefore
fetch during startup while a newly published subject stays warm. The initial
hourly collector lacked pre-readiness request counts; the separate short
observer controls reproduce that distinction. Neither missing phase timing
nor a cache digest may be represented as a measured zero or as per-feed clock
parity. Q022-CHECK-TIME and the new supplemental disposition remain pending.
