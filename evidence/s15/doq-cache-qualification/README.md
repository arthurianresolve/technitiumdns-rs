# S15-IO-001 under packet loss and repeated cache pressure

The Linux x86-64 release binary at `68700e9` ran against an authenticated DoQ peer or a synthetic UDP forwarder. The tests used the existing Ryzen 7 5800U shared host, kernel 6.12.121+deb13-cloud-amd64 and isolated loopback network namespaces. The [earlier profile](../DOQ-CACHE-PROFILE.md) identifies the release binaries and covers loss-free warm-up, cold admissions and lock timing.

## DoQ link delay and loss

Each process answered 512 distinct cold questions in batches of eight. Linux netem added 5 ms delay and 0.5% configured loss to each direction of the QUIC hop. Filters matched the peer's UDP port. The client-to-daemon and peer-to-authority legs remained local. The driver verified each DNS reply and corresponding upstream query, sampled CPU and peak RSS, removed the queue, then checked eight further cold queries. Each seed was used once per mode in alternating order. Actual drops vary with the number of packets and segmentation.

| Reuse | Seed | Verified under loss / after removal | Netem packets sent / dropped | p50 / p99 / maximum (ms) | Daemon CPU ticks / peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Off | 712 | 512 / 8 | 10,095 / 39 | 29.3 / 101.2 / 1,030.9 | 76 / 184,004 |
| On | 712 | 512 / 8 | 643 / 6 | 11.5 / 98.4 / 98.5 | 9 / 14,056 |
| On | 713 | 512 / 8 | 638 / 2 | 11.4 / 95.2 / 95.3 | 9 / 14,060 |
| Off | 713 | 512 / 8 | 10,165 / 49 | 28.1 / 1,025.8 / 1,040.4 | 67 / 177,108 |

Both seeds used fewer QUIC packets with reuse. The one-shot p99 varied by an order of magnitude between seeds. Treat the two pairs as individual observations. A CPU tick was 10 ms. [Per-process reports](netem.json)

## Mixed-TTL native cache pressure

Each process ran 64 cycles with the same 16-entry cache. Each cycle published 512 unique long-lived answers in batches of eight, then one hot 60-second answer and 15 one-second answers. After 1.05 seconds it admitted 15 new 60-second answers and repeated the hot query. The peer observer answered any refetch and the client verified the response either way. Each binary used its default native cache policy. Each cycle recorded process RSS and the 512-query churn p99.

| Binary | Duration (s) | Verified replies | Peer queries | Hot refetches | Observed RSS range (KiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Previous | 75.7 | 34,816 | 34,816 | 64 | 11,852–11,852 |
| Candidate | 73.2 | 34,816 | 34,752 | 0 | 11,916–11,924 |
| Candidate | 71.8 | 34,816 | 34,752 | 0 | 12,472–12,472 |
| Previous | 73.3 | 34,816 | 34,816 | 64 | 12,076–12,076 |

All 139,264 responses passed. The candidate avoided a refetch at all 128 tested pressure boundaries. RSS varied by at most 8 KiB within either candidate run. This observation covers about 72 seconds per candidate process and the specified TTL distribution. Q042 remains open for target hardware, production traffic, soak duration and agreed service limits. [Per-cycle reports](mixed-ttl.json)

## Allocation and saturation controls

A separate instrumented run pinned the daemon and local harness to one CPU. Only the measured daemon loaded glibc 2.41's `libmemusage.so`. Each process primed 16 names. Separate processes then stopped, answered 32 warm reads with zero peer sends, or answered 32 cold reads with one verified peer send each. The two repetitions reversed phase order. Subtract the primed process totals from the corresponding warm or cold process totals and divide by 32. The estimates include asynchronous daemon and shutdown work. They count observed malloc, calloc and realloc calls and the allocator's cumulative requested bytes. They do not measure live heap or latency. The first Valgrind DHAT attempt exceeded the fixture's response deadline and supplied no accepted sample. The glibc observer preserved the configured deadlines for all 24 processes. [Allocation totals](allocations.json) · [Collector](../../../tools/perf/profile_doq_cache_allocations.py)

| Configuration | Warm calls / reply | Warm bytes / reply | Cold calls / reply | Cold bytes / reply |
| --- | ---: | ---: | ---: | ---: |
| Previous native FIFO | 38 | 6,824 | 118 | 34,136 |
| Native expiry lookahead | 38 | 6,824 | 118 | 34,136 |
| Explicit DoQ default | 27.2–27.4 | 2,799–3,349 | 412.9–414.3 | 3,144,094–3,144,444 |
| Explicit DoQ reuse | 26.9–27.0 | 2,870–2,876 | 96.1–96.2 | 13,468–13,485 |

Both mixed-socket replays on the MSRV release served 128 local authority replies, 128 policy replies, 128 warm positives and 128 warm negatives with zero upstream sends in each group. Each mixed schedule served 128 replies with 32 upstream sends. The per-IP 15/16/17 and aggregate 127/128/129 held-work trials each left exactly one over-limit request unanswered in the respective final batch. A subsequent cold recovery lookup passed in each process. [Socket observations](socket-recovery.json) · [Driver](../../../tools/perf/socket_trial.py)

## Reproduction

Use the locked Rust 1.99.1 release builds from the baseline and candidate commits, Linux iproute2 with netem support, and a fresh user/network namespace per invocation. The allocation trial also requires glibc with libmemusage.

```sh
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn python3 -B tools/perf/qualify_doq_cache.py doq /path/to/previous/tdnsd /path/to/candidate/tdnsd
unshare -Urn python3 -B tools/perf/qualify_doq_cache.py cache /path/to/previous/tdnsd /path/to/candidate/tdnsd
unshare -Urn python3 -B tools/perf/profile_doq_cache_allocations.py /path/to/previous/tdnsd /path/to/candidate/tdnsd
```
