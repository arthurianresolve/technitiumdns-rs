# MI-003 TLS 1.2 qualification checkpoint

Both [original observations](../README.md) remain byte-identical to the frozen
pair captured at `aaf22e8c`. Four fresh Rust processes used one immutable
standalone default-feature daemon built at `dd714f96`; its hash was checked
after every capture. Each process used a fresh isolated loopback network. No
original runner was executed. [Execution metadata](execution.json) pins runtime
objects, producer inputs, binaries and observation digests.

The six records match 48 client replies within the declared TTL bounds, with
24 cold POSTs and zero warm POSTs. TLS connections per process remain one for
the original, four for Rust default and two for Rust reuse. No peer TLS owner
remains after shutdown. The view-isolation count difference still needs
independent review.

The separate [TLS 1.2 lifecycle record](../../doh-tls12-resumption-dd714f96.json)
contains nineteen new schedules: eight stateful session-ID positives, eight
stateless-ticket positives and three controls with both mechanisms disabled.
These observe actual protocol and handshake kinds, incomplete-response reset
recovery and explicit-only CA reload after resumption. All 960 fixed-artifact
DoH executions, 140 resource-counter executions and 1,263 workspace tests pass,
with 16 ignores. Formatting, locked offline build and all-target Clippy pass on
Rust 1.99.1. The record preserves the failed pre-fix resource receive, its
unclassified error kind and the shared-observer correction with real-signal
controls. It also retains both completed preliminary qualifications and the
Q046/Q047 revision corrections with both questions open.

Original reset/resumption/reload counterparts remain uncaptured. The older
`60218123` receive outcome stays unclassified. Other active-close/write and
ECS/cross-view/native trust variants, matched load, MC/DC, independent review
and acceptance remain open. No campaign baseline advances; all 29 registered
campaigns require requalification.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-dd714f96
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_reuse.py
```

Both commands passed. Four test methods exercise 24 rejection controls; the
same methods also pass with this directory selected as their input cohort.
