# Native resolver cache budget correction

17 December 2026. This is a candidate-side operational correction under S05,
not an original-server comparison or slice acceptance record.

The native resolver pool previously charged each retained answer only its
serialized DNS message length. The pool also retains two copies of the query
key (map and eviction order), a parsed `Message`, record and query vectors,
an `Arc<Answer>` allocation, and cache metadata. Its byte setting therefore
understated retained data even before allocator overhead. The separate
failure cache is limited by entry count and is outside this answer budget.

`State::charge` now estimates the retained answer and index reservation from
those structures and the encoded variable data. Each cached entry stores its
charge so replacement and eviction subtract the same value that admission
added. A response too large for the configured budget is returned to its
caller but is not retained. The admission comparison uses subtraction after
checking the candidate charge, avoiding a sum that could overflow. The
existing entry limit remains independent of this byte budget.

The synthetic unit regression sets a budget that would hold two serialized A
replies under the old accounting. It requires the second insertion to evict
the first, checks the charged total, and confirms that a larger RRset is not
retained or allowed to evict the smaller cached answer. The full resolver
library suite passed 33 tests; the native daemon passed 19 focused ECS tests
and six resolver-failure tests. Strict Clippy passed on Rust 1.99.1 with locked
offline dependencies. Formatting and `git diff --check` passed. These checks
cover eviction arithmetic and selected resolver paths; they do not measure
process RSS.

The first broad package test attempt failed during linking because the host
filesystem had zero free space; it did not reach the regression.
`cargo +1.99.1 clean --profile dev` removed 90.4 GiB of generated build output,
and the focused and library tests then passed with `CARGO_INCREMENTAL=0` and
two build jobs. This environmental failure is retained here rather than
counted as a test pass.

The reservation is an estimate, not a measured RSS cap: allocator buckets,
capacity slack, flight state, transport buffers and the failure cache consume
additional memory. No pinned original-server observation measures this budget
or its resulting eviction and peer traffic. The S05 integrated memory and
work-limit gate, Q027, Q043 and independent review remain open.
