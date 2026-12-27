# Signed and scoped cache comparisons after the signature-expiry correction

Six schedules used the same two Rust binaries at `a7330b6f`. They
covered 760 Rust processes and 2,564 client replies compared with
pinned Technitium results. The ordinary daemon supplied each comparison.
A separate daemon with [cache instrumentation](../../tools/reference/observe_s05_cache.py)
checked retained state and selection. Its replies do not add to the
paired reply count.

| Workload | Rust processes | Paired replies | Evidence |
| --- | ---: | ---: | --- |
| Zero-cap coexistence | 128 | 704 | [Reports](native-zero-coexistence/rust-a7330b6f.json.gz) · [Comparison](native-zero-coexistence/comparison.json) |
| Signed UDP denial | 32 | 96 | [Reports](signed-zero-denial/rust-a7330b6f.json.gz) · [Comparison](signed-zero-denial/comparison.json) |
| Encrypted denial over IPv4 | 192 | 576 | [Reports](encrypted-zero-denial/rust-a7330b6f.json.gz) · [Comparison](encrypted-zero-denial/comparison.json) |
| Encrypted denial over IPv6 | 192 | 576 | [Reports](ipv6-encrypted-zero-denial/rust-a7330b6f.json.gz) · [Comparison](ipv6-encrypted-zero-denial/comparison.json) |
| CD and checked queries | 192 | 576 | [Reports](checked-ecs-routes/rust-a7330b6f.json.gz) · [Comparison](checked-ecs-routes/comparison.json) |
| Positive DNSSEC chains | 24 | 36 | [Reports](pinned-pq-positive/rust-a7330b6f.json.gz) · [Comparison](pinned-pq-positive/comparison.json) |

The refreshed trials reproduced all six frozen comparison summaries.
The [original zero-cap check](native-zero-coexistence/README.md#matching-pinned-original)
uses the same ordinary daemon results. It contributes no extra trials.
The [adjudication queue](COMPATIBILITY-ADJUDICATION.md) retains the
observed differences and pending decisions.

The verifiers also check separate repeats for [zero-cap coexistence](native-zero-coexistence/rust-937718fd.json.gz)
and [signed UDP denial](signed-zero-denial/rust-8eb967d1.json.gz). The repeats
used 128 and 32 additional Rust processes and covered 704 and 96 paired
replies respectively. Both reproduced the original comparison summaries.
The table counts only the `a7330b6f` runs.

Across these six schedules, the [twelve ECS schedules](ECS-ROUTE-REPLAY-A7330B6F.md)
and the two independent repeats, all 9,752 Rust process IDs were distinct.
The primary schedules account for 9,592 processes and 33,284 paired replies.

## Reproduction and integrity

Both binaries used locked, offline Rust 1.99.1 with the fixture-root
feature in separate targets. Each report records its build log digest,
source objects and executable identity. The positive chain replay also
bound the validation peer build and independently checked the fixtures
with the [pinned library](pinned-pq-positive/inputs.json).

We compared the per-trial records with their capture reports and audited
the signed denial, checked/CD and positive chain observations against
the private captures before export. The [reader](../../tools/reference/paired_rust_reports.py)
checks the compressed digests for `608c18b5`, `d91aae8d` and `a7330b6f`
before decoding the current reports. The original reports and their
comparison assertions remain unchanged. The [follow-up command](../../tools/reference/verify_s05_followups.py)
runs the seven checks alongside the other S05 comparisons.
