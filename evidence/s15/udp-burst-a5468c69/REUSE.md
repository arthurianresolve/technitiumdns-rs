# S15-IO-001 · Which part of UDP buffer reuse helps?

**Keep the ordinary receive and send calls.** Copying each message into
reusable storage passed the [local screen](#measurement-and-controls)
against stock on all six initial comparisons. It missed low-load p99
in both [additional mixed runs](#allocator-sensitivity). With glibc's
trim threshold held at 2 MiB in both builds, the pool added only
2.27% / 0.64% saturation throughput while delivering 64.58% / 66.33%
more overload replies. Keep both factors in the dedicated comparison.
These shared-host results leave [Q042](../../../tools/perf/Q042.md)
open with zero target qualification credit.

The [latency follow-up](LATENCY.md) measures memory retained after idle
and tests whether completing ready requests on the listener helps with
the 5% low-load limit.

## Paired results

Each cell gives the paired median change against stock in A / B, rounded
from the per-process observations. More saturation throughput and more
delivered overload replies are better. Lower CPU and p99 are better.
The final column counts pairs with any extra loss out of twelve in each
series. The mixed schedule alternates 49-byte and 1,232-byte messages.

| Workload and build | Saturation replies/s | Saturation CPU/reply | Low CPU/reply | Low p99 | Overload replies | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|
| Mixed, early | +0.17% / −0.03% | −0.07% / −0.24% | −0.80% / +1.55% | +3.30% / −3.47% | −0.35% / −0.53% | 6 / 7 |
| Mixed, copy-pool | +51.52% / +57.73% | −34.62% / −37.15% | −4.68% / −1.41% | −4.77% / −1.72% | +66.52% / +65.00% | 0 / 0 |
| Mixed, handoff | +44.85% / +49.41% | −31.56% / −33.75% | −3.38% / +1.89% | +2.08% / +1.66% | +65.91% / +66.00% | 0 / 0 |
| Short, early | −0.09% / +1.52% | +0.44% / −1.06% | +0.09% / −0.91% | −3.77% / +3.87% | +0.40% / +1.27% | 5 / 5 |
| Short, copy-pool | +63.37% / +50.62% | −39.82% / −33.87% | +0.96% / +2.52% | +1.90% / −1.88% | +83.39% / +82.13% | 0 / 0 |
| Short, handoff | +50.87% / +42.62% | −35.51% / −30.26% | +1.88% / +1.56% | +0.30% / +0.04% | +82.44% / +82.10% | 0 / 0 |
| Padded, early | +1.12% / −0.14% | −0.89% / +0.44% | −3.17% / +2.92% | −10.53% / +10.42% | −0.95% / −1.90% | 8 / 8 |
| Padded, copy-pool | +45.01% / +26.61% | −31.19% / −20.85% | −2.36% / −1.05% | −1.48% / −0.85% | +53.73% / +52.02% | 0 / 0 |
| Padded, handoff | +41.54% / +30.29% | −29.92% / −23.34% | −2.53% / **+9.08%** | +0.82% / **+14.22%** | +52.17% / +52.49% | 0 / 0 |

Early release alone never reached the 5% throughput threshold. Direct
handoff lost more overload replies than copy-pool in 38 of 72 pairs.
It reduced mixed throughput by 8.56% / 4.44% against copy-pool and
missed both low-load limits against stock on the padded repeat. Avoiding
the payload copy did not justify the added cost of preparing a full
replacement buffer in this implementation.

| Series | Offered | Verified replies | Listener drops | Observer drops | Highest RSS, stock / copy-pool |
|---|---:|---:|---:|---:|---:|
| [A records](reuse-0.json) · [comparisons](reuse-summary-0.json) | 3,658,752 | 2,709,982 | 948,770 | 0 | 14,848 / 15,264 KiB |
| [B records](reuse-1.json) · [comparisons](reuse-summary-1.json) | 3,658,752 | 2,709,047 | 949,705 | 0 | 14,808 / 15,248 KiB |

Across 288 timed processes every query outside the overload burst matched
and no other round reached 100 ms. All losses were listener drops during
overload. Timed admission rejections were zero. Copy-pool's highest
observed RSS exceeded stock's by 416 / 440 KiB. Even with the throughput
gain, copy-pool delivered a median 1,935 / 1,912.5 of the 8,192 mixed
overload queries. The no-extra-loss rule is relative to the paired control.

## Allocator sensitivity

A separate exploratory check of four mixed blocks found 81,408 minor
page faults in each stock saturation phase and fewer in both pool builds.
That check motivated this experiment and contributes no timed pairs.
The [diagnostic](../../../tools/perf/q042/reuse_trim.py) crosses stock
and copy-pool with the glibc 2.41 default and a process-local
`MALLOC_TRIM_THRESHOLD_=2097152`. This 2 MiB threshold exceeds the
roughly 1.24 MiB represented by 318 page faults per 64-query burst at
4 KiB per page. Fault counts can include repeated faults on the same
page. They do not measure unique memory, allocation counts or heap size.
No host or deployment settings changed.

Two further mixed series each used 12 balanced blocks of four processes.
The driver sampled minor and major page faults from Linux
`/proc/PID/stat` outside each phase timer. Major faults were zero.

| Build and trim setting | Median minor faults in saturation, A / B | Median saturation replies/s, A / B | Peak process RSS in KiB, A / B |
|---|---:|---:|---:|
| Stock, default | 81,408 / 81,408 | 43,880 / 44,043 | 14,732 / 14,764 |
| Copy-pool, default | 10,814 / 13,517 | 67,440 / 59,186 | 15,176 / 15,156 |
| Stock, 2 MiB | 0 / 0 | 73,246 / 74,029 | 14,764 / 14,836 |
| Copy-pool, 2 MiB | 2 / 2 | 74,926 / 74,635 | 15,272 / 15,208 |

Paired changes use each block's ratios. Dividing the two overall medians
above yields a different statistic.

| Candidate vs control, A / B | Saturation replies/s | Low CPU/reply | Low p99 | Overload replies | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|
| Copy-pool vs stock, both default | +54.41% / +33.58% | −0.18% / +2.50% | **+11.20% / +6.69%** | +69.31% / +63.32% | 0 / 0 |
| Stock 2 MiB vs stock default | +68.79% / +67.63% | +1.10% / +1.32% | +3.31% / +1.24% | +2.13% / +2.66% | **3 / 4** |
| Copy-pool 2 MiB vs stock default | +71.02% / +68.74% | −2.60% / +1.69% | −0.81% / **+9.69%** | +68.30% / +66.23% | 0 / 0 |
| Copy-pool vs stock, both 2 MiB | +2.27% / +0.64% | +0.22% / +1.48% | +1.70% / +1.11% | +64.58% / +66.33% | 0 / 0 |

The stock executable alone reproduced most of the combined saturation
gain when the allocator setting changed. Its burst delivery improved
little, and it lost additional replies in seven pairs. Pooling retained
a separate burst-delivery advantage. The combined build passed against
default stock once and failed the repeat on p99. Static glibc tuning
also changes its adaptive allocation policy. The experiment establishes
sensitivity to that setting without isolating individual allocator calls.
Before considering any deployment change, repeat on dedicated hardware
and measure memory retained after sustained load and idle recovery.

- [A records](trim-0.json) and [comparisons](trim-summary-0.json)
  reconcile 901,617 replies and 317,967 listener drops.
- [B records](trim-1.json) and [comparisons](trim-summary-1.json)
  reconcile 900,771 replies and 318,813 listener drops.

All 96 processes passed byte and counter checks. No observer drops,
admission rejections or loss outside the overload burst were recorded.

## What changed

The [first daemon trial](README.md) combined buffer transfer with recycling
and tested multiple receive and send strategies in one experimental binary.
This follow-up builds four separate executables. All use ordinary single
receives and sends, the same handler, admission recheck, 16-per-IP and
128-total limits and the default 212,992-byte socket queue. There are no
batch calls, extra sockets, polling windows or writer tasks.

| Executable | Change from the preceding build | Question |
|---|---|---|
| Stock | Unmodified `a5468c69`, byte-identical to the earlier stock executable | How does the ordinary daemon behave? |
| Early | Drop the copied UDP payload immediately after successful decoding | Does shortening its lifetime suffice? |
| Copy-pool | Copy the received bytes into a reusable vector and return it after decoding | Does avoiding a fresh allocation help even with the copy? |
| Handoff | Transfer the receive vector to the handler and prepare a replacement for the next read | Does avoiding the copy also help? |

Both pool builds use the same [thread-local storage](../../../tools/perf/q042/reuse.rs)
on the current-thread runtime. They retain at most 128 vectors of capacity
4,097 bytes each, up to 524,416 bytes of payload capacity excluding allocator
and vector overhead. Handoff resizes a cleared replacement to 4,097 initialized
bytes before receiving. Copy-pool only writes the actual payload into its
cleared vector. Failed decodes take the existing error path. The pool builds
require concrete IPv4 loopback, fixed limits and ordinary non-proxy UDP.
The [build script](../../../tools/perf/q042/reuse_build.py) applies these
changes only in its private archive.

## Measurement and controls

The [driver](../../../tools/perf/q042/reuse_trial.py) holds transaction IDs,
clients and expected replies fixed across 49-byte, 1,232-byte EDNS-padded
and [mixed traffic](README.md#workload-and-interpretation). Each series
has 12 matched blocks across three profiles and four executables, with
25,408 queries per process. Every executable occupies each position three
times per profile. Adjacent blocks reverse order and the repeat changes
the initial order. The generator and observer share CPU 2 and the daemon
uses CPU 3 in an isolated Linux loopback namespace.

Before timing, each binary warms a forwarding cache entry, checks a
4,096-byte request, alternates short and maximum-size queries around
11-byte and 4,097-byte rejected inputs, and shuts down with a pending
upstream request. A fresh process checks the nine existing ingress
scenarios including held limits and recovery. Each control must deliver
1,199 of 1,201 requests and account for both expected admission denials.

The [reporter](../../../tools/perf/q042/reuse_report.py) uses the same
[paired comparison](../../../tools/perf/q042/burst_report.py) as the
first trial. Each profile and series stands alone. The local screen
requires at least 5% more correct saturation replies per second, at most
5% higher low-load CPU per reply and p99 latency, and no additional
loss in any paired phase. The unpaced overload burst measures delivered
counts only. The shared host, uncontrolled frequency, single listener and
local authority timing limit transfer to other workloads.

## Reproduction

The builder pins the source at `a5468c696506856209f9092b46885179f183e512`
and uses locked offline Rust 1.99.1 release builds. Use a fresh private
output directory, a local copy of that commit and no custom Rust flags.

```sh
export CARGO_BUILD_JOBS=6 CARGO_INCREMENTAL=1
mkdir -p .reference
work="$PWD/.reference/udp-reuse"
python3 -B tools/perf/q042/reuse_build.py "$work"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
for series in 0 1; do
    unshare -Urn sh -ec 'ip link set lo up; exec taskset -c 2,3 python3 -B "$@"' sh \
        tools/perf/q042/reuse_trial.py "$work" "$work/series-$series" "$series"
    python3 -B tools/perf/q042/reuse_report.py "$work/series-$series/capture.json"
done
for series in 0 1; do
    unshare -Urn sh -ec 'ip link set lo up; exec taskset -c 2,3 python3 -B "$@"' sh \
        tools/perf/q042/reuse_trim.py "$work" "$work/trim-$series" "$series"
done
python3 -B -m unittest discover -s tools/perf -p 'test_q042_reuse.py'
```
