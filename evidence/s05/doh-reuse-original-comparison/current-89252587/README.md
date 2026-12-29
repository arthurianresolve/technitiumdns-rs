# MI-003 active upstream TCP FIN checkpoint

Both [original observations](../README.md) remain byte-identical to the frozen
pair captured at `aaf22e8c`. Four fresh Rust processes used an immutable
standalone default-feature daemon built at `89252587`, with its hash checked
after every capture. Each process used a fresh isolated loopback network. No
original runner was executed. [Execution metadata](execution.json) pins runtime
objects, producer inputs, binaries and observation digests.

The six records match 48 client replies within the declared TTL bounds, with
24 cold POSTs and zero warm POSTs. TLS connections per process remain one for
the original, four for Rust default and two for Rust reuse. No peer TLS owner
remains after shutdown. The view-isolation count difference awaits review.

The separate [active FIN record](../../doh-tcp-fin-89252587.json) adds 27 schedules
across explicit and native managed/unpooled routes, TLS 1.3 tickets, TLS 1.2
session IDs and stateless tickets, plus disabled controls. Acknowledged TCP
write-half shutdown follows valid DNS DATA without HTTP END_STREAM. Managed
routes fail without replay; unpooled routes preserve one automatic replay,
then fail on a second FIN on the fresh connection without another automatic
send. Failure must precede caller/worker deadlines; a no-FIN control is rejected.
All 1,500 repeated DoH executions and 1,290 workspace tests pass, with 16 ignores.
Rust 1.99.1 formatting, locked offline build and all-target Clippy pass.

The record retains the first fixture's incorrect no-replay expectation and its
correction against existing Hickory policy. Production behavior is unchanged.
The original `60218123` and `f6bb6db6` unlogged receive outcomes stay unclassified.
Original FIN counterparts, other active-close/write boundaries, client FIN
(MI-009), ECS/cross-view/native trust lifecycle, matched load, MC/DC, independent
review and acceptance remain open. No campaign baseline advances; all 29
registered campaigns require requalification.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-89252587
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

Both commands passed. The same four test methods and 24 rejection controls
also pass with this directory selected as their input cohort.
