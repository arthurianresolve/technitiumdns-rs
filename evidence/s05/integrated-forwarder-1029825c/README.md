# Integrated forwarding after reload

The [five build roles](build.json) use runtime `1029825c`. Rust 1.99.1
passed all 62 locked release tests. The two stock passes
([A](run-a.json), [B](run-b.json)) repeated the cache and retry schedules.
Across the campaign, 162 distinct processes supplied 94 authority controls,
512 signed ECS replies, 256 observed selections and 16 denial publications.

The [signed passes](integrated-a.json) and [reverse order](integrated-b.json)
retain the peer observations. The [comparison](comparison.json) retains the
pinned original results. Recheck with
`python3 -B tools/reference/verify_integrated_forwarder.py` from the repository root.
Review the signature, ECS, DO and lifetime differences separately.
The startup schedules give no reload latency or throughput guarantee.

The first release test attempt on an earlier revision lost its build directory
during execution. Its failures were excluded. The complete serial run above
used a fresh build and retained both test and daemon identities.
