# MI-028 release-daemon profile on the hybrid ECS candidate

The [source-bound report](report.json) records the current hybrid candidate at
`1f77d6d157356dbd42ab0af67cae3f1f74bb022c`. It used Rust and Cargo 1.99.1
and a locked offline release build. The report binds the runtime source,
collector, lockfile and `tdnsd` binary digest.

Two fresh daemon processes each covered 40 workload cells: IPv4 and IPv6,
1/4/16/64 source-selected policy views, and 1/2/4/16/64 ECS scopes per view.
The second process reversed address-family order. Across 80 cells, the report
retains 172,720 individual latency samples. Every response, answer and returned
ECS scope passed verification. Cold fill generated one controlled-peer query
per entry, warm reads generated none, each mixed workload measured a 90% hit
rate, and every new-scope churn request generated one peer query.

| Phase | Samples | Per-cell p99 range |
|---|---:|---:|
| Cold fill | 29,580 | 204,759–2,736,541 ns |
| Warm reads | 118,320 | 88,528–6,054,521 ns |
| 90/10 warm/miss | 17,000 | 190,355–12,732,486 ns |
| New-scope churn | 7,820 | 204,060–2,576,272 ns |

Process high-water RSS ranged from 43,168 to 43,456 KiB. Per-cell RSS samples
and every raw client-latency value are retained in the report. RSS is
process-wide and does not isolate cache allocation or kernel socket memory.
The host was an eight-CPU KVM guest on an AMD Ryzen 7 5800U. CPU policy was
unavailable and background load was not controlled.

This is current-candidate integration evidence, not a full-daemon comparison
against the scanner. Loopback and synthetic scope, hit and churn distributions
do not establish deployment capacity or speedup. Representative deployment
distributions, target-load tail latency and memory, and independent review
remain open.

The report passed the source, workload, response, peer-count and binary
verifier. The cache crate's 30 locked tests also passed on this candidate.
