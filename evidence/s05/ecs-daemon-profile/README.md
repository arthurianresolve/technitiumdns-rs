# MI-028 live-daemon ECS profile

The [source-bound report](report.json) records the release `tdnsd` binary at
`f65296ac7e3876b86fb1cf0f121639a98d55b775`, built with Rust 1.99.1 using
`cargo +1.99.1 build --release --locked --offline -p tdnsd --bin tdnsd`.
The [collector and verifier](../../../tools/perf/README.md#ecs-live-daemon-profile-mi-028)
bind the binary, harness, lockfile and runtime inputs.

Two fresh daemon processes each covered 40 workload cells: IPv4 and IPv6,
1/4/16/64 source-selected policy views, and 1/2/4/16/64 ECS scopes per view.
The second process reversed family order. Across 80 cells, the report retains
172,720 individual client-latency samples. Cold fills generated one controlled
peer query per scope and view; warm reads generated none; each mixed workload
had a measured 90% hit rate; every churned scope generated one peer query.
Every client response, answer and returned ECS scope passed verification.

The per-cell p99 ranges were:

| Workload | Lowest to highest p99 |
| --- | ---: |
| Cold fill | 200,699–602,763 ns |
| Warm reads | 88,266–2,685,678 ns |
| 90/10 warm/miss | 188,498–7,958,644 ns |
| New-scope churn | 196,060–669,880 ns |

Process high-water RSS ranged from 9,880 to 43,740 KiB. It is process-wide,
not an attribution of ECS cache bytes. The eight-CPU shared host recorded
load averages of 4.92, 7.01 and 8.41, with background load uncontrolled. These
loopback observations are diagnostic and do not establish deployment capacity
or a speedup. Production scope counts, hit and churn distributions, target-load
tail latency, memory and independent review remain open under MI-028.
