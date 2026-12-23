# S15-IO-001 DoQ misses and native full-cache admission

Four alternating pairs ran on shared Linux x86-64 (Ryzen 7 5800U, kernel 6.12.121+deb13-cloud-amd64). Each fresh process received 16 warm-up misses and 128 timed unique A queries in batches of four. The driver validated each reply and counted one matching peer request per timed query. DoQ paired the same release executable with the switch off and on. Native cache churn compared the previous and candidate executables with a limit of 16 live entries. The peer executable and trust settings were fixed across each set of DoQ runs.

| Final comparison at `68700e9` | Run p99s (µs), in observation order | Observed process peak (KiB) |
| --- | --- | --- |
| DoQ default | 6,036 / 5,817 / 4,887 / 5,056 | 25,440–26,132 |
| DoQ reuse | 964 / 1,081 / 989 / 1,064 | 12,772–13,152 |
| Native cache FIFO at `825426c` | 675 / 712 / 631 / 484 | 11,936–12,112 |
| Native cache with expiry lookahead | 506 / 578 / 568 / 498 | 12,000–12,304 |

A separate optimized diagnostic timed `State::publish` while holding its mutex. Each process published 8,192 distinct keys into 512 slots and timed the final 7,680 admissions. Lock acquisition, key construction and network I/O were outside this interval. Both binaries used the same diagnostic. The original FIFO's four p50s were 1,512–1,543 ns and its p99s 2,245–2,625 ns. The final candidate's p50s were 1,513–1,523 ns and its p99s 2,424–2,885 ns. Its reserved-byte estimate at occupancy 512 grew from 575,488 to 583,680 bytes. The mixed-TTL daemon regression separately observed one avoided refetch. [Final per-process samples and binary identities](doq-cache-profile-68700e9.json) · [Behavioral comparison](../s05/DOQ-REUSE-AND-CACHE-PRESSURE.md)

The first implementation at `94c5de4` scanned the first 16 FIFO positions even when their retention deadlines were already ordered. Its full-cache publication p50 was 1,943–1,973 ns against 1,523–1,573 ns for the baseline in that trial. Tracking the ordered suffix eliminated that scan on the final all-live workload. The four-pair hot-key pressure regression on the final binary also reproduced 736 hot peer calls with explicit FIFO and zero with explicit SIEVE per 4,096-query pressure phase. These policies use a separate explicit-forwarder cache. [Initial profile](doq-cache-profile.json) · [Pressure and backoff driver](../../tools/perf/forwarder_trials.py)

Subsequent paired trials measured DoQ under packet loss, repeated mixed-TTL pressure, allocator work and socket recovery. Target-hardware load, service limits and long-running memory behavior remain open for S15 acceptance. [Qualification results](doq-cache-qualification/README.md) · [Initial profile driver](../../tools/perf/profile_doq_cache.py)

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B tools/perf/profile_doq_cache.py "$@"' sh /path/to/baseline/tdnsd /path/to/candidate/tdnsd
cargo +1.99.1 test --release --locked --offline -p tdns-resolver profile_native_cache_admission -- --ignored --nocapture
```
