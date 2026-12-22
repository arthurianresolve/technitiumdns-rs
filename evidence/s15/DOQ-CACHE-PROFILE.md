# S15-IO-001 DoQ misses and native full-cache admission

Four alternating pairs ran on shared Linux x86-64 (Ryzen 7 5800U, kernel 6.12.121+deb13-cloud-amd64). Each fresh process received 16 warm-up misses and 128 timed unique A queries in batches of four. The driver validated each reply and required one matching peer request per cold query. DoQ paired the same release executable with the switch off and on. Native cache churn used separately built previous and candidate executables with a limit of 16 live entries. The current-peer daemon and trust settings were fixed across DoQ runs.

| Condition | Run p99s (µs), in observation order |
| --- | --- |
| DoQ default | 18,691 / 14,086 / 5,892 / 14,010 |
| DoQ reuse | 1,280 / 1,391 / 1,277 / 1,337 |
| Native cache FIFO | 638 / 598 / 721 / 788 |
| Native cache with expiry lookahead | 668 / 639 / 767 / 1,217 |

A separate optimized unit diagnostic timed `State::publish` while holding its mutex. Each process published 8,192 distinct keys into 512 slots and timed the final 7,680 admissions. Lock acquisition, key construction and network I/O were outside this interval. Both binaries used the same diagnostic. The previous binary's four p50s were 1,523–1,573 ns and its p99s 2,216–2,965 ns. The candidate's p50s were 1,943–1,973 ns and its p99s 2,645–3,367 ns. At occupancy 512 the reserved-byte estimate grew from 575,488 to 583,680 bytes. The cache's demonstrated benefit is one avoided refetch in the mixed-TTL case. All-live churn paid for the bounded search.

These exploratory measurements cover loopback, one host and short runs. They establish neither a production latency budget nor steady-state RSS or remote-network behavior. Review realistic TTL distributions, link delays, concurrency and prolonged pressure before S15 acceptance. [Per-process samples and binary identities](doq-cache-profile.json) · [Driver](../../tools/perf/profile_doq_cache.py) · [Behavioral comparison](../s05/DOQ-REUSE-AND-CACHE-PRESSURE.md)

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B tools/perf/profile_doq_cache.py "$@"' sh /path/to/baseline/tdnsd /path/to/candidate/tdnsd
cargo +1.99.1 test --release --locked --offline -p tdns-resolver profile_native_cache_admission -- --ignored --nocapture
```
