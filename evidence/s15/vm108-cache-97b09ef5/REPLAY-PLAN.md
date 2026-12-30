# VM108 mixed-TTL replay at `97b09ef5`

**Superseded plan.** This directory retains the predeclared schedule.
No completed measurement report is recorded here. The [later plan](../vm108-cache-83de0832/REPLAY-PLAN.md)
and [completed report](../vm108-cache-83de0832/report.json) apply to
`83de0832` only.

Repeat the [frozen VM108 workload](../VM108-CACHE-QUALIFICATION-PLAN.md)
for S15-IO-001 and S05-NATIVE-EXPIRED-EVICTION on the user-confirmed VM108.
Use the retained, independently rebuilt `825426c5` baseline and the ordinary
[release daemon](../../s05/integrated-forwarder-97b09ef5/build.json).
Require byte identity with the original baseline executable. Retain its
Cargo log digest and schema-three runtime manifest for this rebuild.

Use the same five workload files and locked offline Rust 1.99.1.
Check DNS ID wrap twice per binary. In an isolated loopback namespace,
pin the four serial processes to CPU 7 in baseline, candidate, candidate,
baseline order. Run 256 cycles of 544 replies each. Require one hot
refetch in each baseline cycle and zero in each candidate cycle.
Stop on any incorrect reply, unexpected peer work or changed binary.
Keep incomplete attempts separate.

Pause other builds and tests for this task while timing. The VM is shared.
Record load and available memory every five seconds, sample RSS and the
high-water mark together, and retain every cycle. There is no agreed
service limit or performance margin. Q042 deployment qualification stays open.

## Disposition

The persistence implementation at `7e146ed1` superseded the candidate before
measurement began. This plan has no runs and supplies no results. The previous
measured replay remains bound to `6e772bdb`.
