# First allocator and LTO comparison

**S15 · Q042 · S15-IO-001 · MI-074**
On `32c3731bdc84d535647b92ff525e0bae3e68b7cc`, mimalloc with fat LTO delivered
98.42% and 97.93% more verified mixed authoritative UDP replies per second
than stock. Saturated daemon CPU per reply fell 50.76% and 51.05%.
In the first series low-load p99 rose 6.44% and post-idle p99 rose 11.27%.
Across all three profiles, the combination lost extra replies in 3 of 72
paired overload bursts. These results motivated an opt-in implementation.

| Build | Allocator | Release LTO | Mixed replies/s, series 1 / 2 | Idle anonymous MiB, series 1 / 2 |
|---|---|---|---:|---:|
| A | System | Default | 44,076 / 42,203 | 1.85 / 1.85 |
| B | mimalloc | Default | 75,772 / 73,775 | 5.70 / 7.32 |
| C | System | Fat | 48,397 / 46,679 | 1.55 / 1.55 |
| D | mimalloc | Fat | 87,600 / 86,925 | 5.39 / 7.03 |

The [build identities](identity.json) cover the stock archive and the
experimental patch adding mimalloc 0.1.52 with `local_dynamic_tls` to
`tdnsd`. C and D set `CARGO_PROFILE_RELEASE_LTO=fat`. All used locked
offline Rust 1.99.1 release builds with six jobs and incremental builds
disabled. The [six-build follow-up](../allocator-lto-d4377384/README.md)
uses Cargo features and a named profile on one source tree.

Each series interleaved 12 blocks of four builds and three profiles
(49 bytes, 1,232 bytes and mixed) in a loopback-only Linux x86-64 VM.
The generator used CPU 2 and the daemon CPU 3. Host load and clocks varied.
The 288 processes used the [same UDP phases and thresholds](../../../tools/perf/Q042.md#local-linux-diagnostic)
as the follow-up. All 6,137,856 replies outside deliberate overload matched.
The [phase counts](counts.csv) include listener drops during overload.
[Absolute medians](medians.csv) and [paired median ratios](contrasts.csv)
answer different questions. A ratio divides the first named build by the
second within each block before taking the median.

In 16 extra processes the mimalloc builds showed 8–10 MiB of idle
anonymous huge pages and the system builds showed zero. That counter
was unmeasured in the original timed series. Separate [Callgrind 3.24.0
counts](profile-counters.csv) cover 2,048 sequential mixed requests after
256 warm-ups. For B and D the footer exceeded the header by 97 instructions
per run. Both fields rank D highest. Instrumented sequential counts cannot
explain the burst CPU measurements alone.

This shared-host diagnostic earns zero deployment credit. It excludes
recursive and encrypted traffic and any Technitium reference comparison.
