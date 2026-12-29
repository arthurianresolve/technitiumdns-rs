# S15-IO-001 · Can ordinary UDP stay within the 5% latency limit?

**Yes for mixed authoritative traffic on this host.** Giving an admitted
request one chance to finish on the listener reduced paired median low-load
p99 by **5.42% / 9.46%** against stock. Saturation throughput rose
**66.60% / 73.63%**. Neither series lost additional replies in any pair.
This used ordinary single receives and sends, the default allocator and
no payload pool. **No candidate passed across all packet sizes.** Keep
production unchanged while testing on dedicated hardware.

## First poll on the listener

The [earlier measurements](REUSE.md#allocator-sensitivity) suggested
that keeping many requests alive together could affect allocation and
page faults. An alternative is to avoid spawning a task for a reply
that is ready immediately. The [experiment](../../../tools/perf/q042/first_poll.rs)
polls the full request future once after admission when the listener's
task set is empty. A completed request releases its state before the next
receive. If it returns `Pending`, the same pinned future moves into the
usual task set. New requests use ordinary dispatch while the set is
nonempty. There is no waiting for a batch or spinning on the socket.

The [builder](../../../tools/perf/q042/first_poll_build.py) preserves
the handler, deadline, encoder, send path and admission checks. The
first poll catches a handler panic and counts a task failure. The
existing [UDP panic and slot recovery test](../../../crates/tdns-transport/tests/ingress_recovery.rs)
passed on the first-poll build without a pool. A poll can run expensive
synchronous code before yielding and uses the listener's task context.
Test fairness across clients, cancellation, timer delay, blocked sends
and sustained mixes of ready and waiting work before adoption.

Each cell gives the median of twelve within-block ratios as a percentage
change in A / B. All rows use stock in the same profile and series,
except where a different control is named. Lower CPU per reply and
latency are better. The last column counts pairs with any additional loss.

| Mixed traffic, glibc defaults | Saturation replies/s | Saturation CPU | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Copy-pool | +51.37% / +39.80% | −34.62% / −29.66% | −2.82% / +0.66% | −11.63% / −3.17% | +62.81% / +57.67% | −2.59% / −1.48% | −6.87% / −4.50% | 0 / 0 |
| First poll | +66.60% / +73.63% | −41.65% / −43.95% | −7.68% / −9.59% | −5.42% / −9.46% | +76.60% / +70.06% | −8.84% / −7.46% | −3.52% / −10.04% | 0 / 0 |
| First poll with pool | +66.02% / +69.12% | −41.39% / −42.40% | −8.08% / −10.00% | −8.09% / −12.03% | +72.82% / +69.67% | −7.62% / −8.97% | −1.40% / −12.88% | 0 / 0 |
| First poll with pool vs first poll alone | −0.15% / −0.83% | +0.10% / +0.90% | −2.13% / −2.24% | −13.26% / −7.22% | −1.90% / −1.03% | +0.72% / −2.34% | +2.49% / −7.34% | 11 / 7 |

Pooling improved the mixed low-load p99 comparison against first poll
alone, but reduced overload delivery in **18 of 24 pairs**. First poll
alone delivered a median **2,052 / 2,036.5 of 8,192** overload queries,
versus 1,169.5 / 1,187.5 for stock. Substantial listener loss remains.

Median saturation minor faults fell from 81,408 to zero in both first-poll
builds in both mixed series. Median anonymous resident memory after idle
was 1,820 KiB for each, 1,936 KiB for stock and 4,892 KiB for copy-pool.
The highest observed process RSS for first poll alone was 12,112 KiB
in both series, versus 14,716 / 14,772 KiB for stock. Faults and memory
measurements support investigating task lifetime. They cannot isolate
allocator calls or identify how often requests finished inline.

The original 512-query p99 rose by more than 5% in **5 / 4 individual
pairs** for first poll alone. In A, block 10 measured 3,033,377 ns
versus 98,704 ns for stock. In B, block 10 after idle measured
2,316,135 ns versus 120,307 ns. Both are included. CPU affinity on this
shared host did not isolate cores or control frequency. Treat the median
as a local screening result, with no worst-case guarantee.

## Fixed packet sizes

No build cleared the full rule in all six scheduling comparisons.
The [fixed-size driver](../../../tools/perf/q042/first_poll_sizes.py)
keeps the same IDs and expected replies. A ran short then padded,
and B reversed that order. Each row compares against the corresponding
stock process, with default glibc on both sides.

| Traffic and build | Saturation replies/s | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|
| Short, copy-pool | +40.78% / +50.00% | −0.89% / +1.33% | +13.13% / +14.46% | +65.38% / +68.68% | −1.60% / +7.82% | +3.13% / +7.30% | 2 / 0 |
| Short, first poll | +85.86% / +103.37% | +5.15% / −16.00% | −8.53% / −5.93% | +92.61% / +99.85% | −8.24% / −5.14% | −6.78% / +34.43% | 0 / 0 |
| Short, first poll with pool | +104.06% / +93.87% | −6.26% / −12.32% | −19.45% / −0.33% | +93.00% / +93.99% | −6.66% / −4.86% | +13.07% / +8.43% | 1 / 0 |
| Padded, copy-pool | +30.75% / +19.60% | +16.44% / +5.36% | −4.42% / +31.40% | +52.70% / +50.32% | −2.25% / +18.51% | +13.49% / +155.28% | 1 / 2 |
| Padded, first poll | +49.34% / +63.67% | +3.55% / −8.62% | +28.83% / −8.84% | +70.36% / +67.59% | −6.53% / +1.81% | −18.36% / +41.11% | 0 / 1 |
| Padded, first poll with pool | +53.81% / +62.46% | +0.78% / −9.90% | −7.31% / +17.87% | +66.17% / +57.35% | −2.92% / −0.11% | −4.59% / +61.37% | 0 / 1 |

On 49-byte requests, first poll alone cleared the original p99 check
twice. Low-load CPU missed by 0.15 percentage points in A and post-idle
p99 rose 34.43% in B. Adding a pool lost 563 additional replies in
one A burst. On 1,232-byte requests, first poll alone missed p99 in A.
In B it passed the original p99 check but lost 222 additional replies
in one burst and missed post-idle p99. Adding a pool passed against
stock in padded A and failed padded B, including 752 extra lost replies
in one burst.

Host contention changed between profiles. The median of Linux CPU
pressure `some avg10` observations just before each process was
1.55% / 3.00% for mixed, 15.81% / 16.25% for short and 12.36% / 23.00%
for padded. These runs cannot separate packet size from changes in
shared-host conditions. No blocks were excluded.

## Smaller buffers and the allocator

A separate [eight-mode trial](../../../tools/perf/q042/idle_trial.py)
crossed four [builds](../../../tools/perf/q042/idle_build.py) with
glibc 2.41 defaults and process-local `MALLOC_TRIM_THRESHOLD_=2097152`.
Copy-pool keeps up to 128 vectors of 4,097 bytes. Compact keeps up to
128 of 1,233 bytes for payloads through 1,232 bytes and makes an ordinary
copy for larger requests. Busy also bypasses the compact pool when the
task set is empty. The control in every row is unmodified default stock.

| Mixed traffic | Saturation replies/s | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|
| Copy-pool | +30.11% / +45.09% | −3.16% / +3.94% | −7.58% / **+11.54%** | +65.26% / +63.45% | +0.51% / −1.88% | −1.43% / −6.04% | 0 / 0 |
| Compact | −0.75% / +0.72% | +1.12% / −2.96% | −3.23% / +0.38% | +1.44% / −0.67% | −0.46% / +0.77% | +0.44% / −4.05% | 4 / 6 |
| Busy | −0.10% / +0.05% | −0.38% / −2.96% | −5.31% / −11.86% | +0.43% / −0.01% | +4.04% / −2.35% | +4.60% / −0.58% | 3 / 6 |
| Stock, 2 MiB | +65.09% / +69.08% | +0.03% / +1.52% | −6.28% / −2.95% | +3.12% / +1.89% | −0.70% / −2.59% | +2.39% / −8.51% | 3 / 3 |
| Copy-pool, 2 MiB | +67.73% / +69.81% | −3.13% / +2.48% | −13.27% / **+4.78%** | +67.33% / +69.60% | +0.48% / −1.39% | +3.89% / −6.92% | 0 / 0 |
| Compact, 2 MiB | +68.58% / +70.80% | +0.78% / −4.13% | −3.15% / −10.91% | +3.70% / +0.79% | +1.00% / −0.50% | **+10.57%** / −2.84% | 1 / 3 |
| Busy, 2 MiB | +68.54% / +75.27% | −2.81% / −2.47% | −14.47% / −8.74% | +2.85% / +2.55% | −1.77% / −0.06% | −0.42% / −7.20% | 4 / 4 |

Only copy-pool with the 2 MiB threshold cleared both screens twice in
this experiment. Its B p99 was just **0.22 percentage points** inside
the limit. The [same combination previously missed at +9.69%](REUSE.md#allocator-sensitivity).
No code change explains that reversal. It retained 2,956 KiB more
anonymous memory than stock after idle in both series. Holding the trim
threshold at 2 MiB on **both** sides left +1.18% / −1.23% saturation
throughput, +62.64% / +67.73% overload replies and +7.56% / +2.38%
post-idle p99 for the pool. Keep the allocator setting experimental.

## Measurement and controls

The [local screen](README.md#paired-results) still requires at least
**5% more** correct saturation replies per second, **at most 5% higher**
low-load p99 and process CPU per reply, and no additional loss in any
matched phase. The [reporter](../../../tools/perf/q042/idle_report.py)
uses unrounded paired ratios. The original 512 sequential queries remain
the primary low-load phase. A **separate** 4,096-query sequential phase
after at least 500 ms idle checks both 5% limits again. A pass there
cannot erase an earlier miss. Each profile and series stands alone.

Each fresh process receives the original 25,408 queries in the same
[warm-up, low, saturation, overload and recovery sequence](README.md#workload-and-interpretation),
followed by the idle interval and longer check, for **29,504 queries**.
The [mixed driver](../../../tools/perf/q042/first_poll_trial.py) and
[fixed-size repeat](../../../tools/perf/q042/first_poll_sizes.py)
use the same four binaries with default glibc settings. Adjacent blocks
reverse order. The initial order changes in B. All use one ordinary IPv4
loopback listener, a 212,992-byte default receive queue, 16 slots per IP
and 128 total. Overload measures replies delivered during a single
unpaced burst. Its observation window precludes a sustained rate claim.

The generator and observer share CPU 2. The daemon uses CPU 3 on shared
Linux x86-64, AMD Ryzen 7 5800U. Each record includes the workload
digest, kernel and compiler versions, CPU pressure, binary hashes and
per-phase clocks, fault counts and socket losses. The driver reads
`/proc/PID/stat` and `/proc/PID/smaps_rollup` outside phase timers.
Anonymous resident memory includes the whole process. Each summary
reports minimum, third, median, tenth and maximum across twelve pairs.

Before timing, each mode passed the [ingress controls](../../../tools/perf/q042/reuse_trial.py)
with 1,199 of 1,201 replies, the two expected denials under held work
and a successful recovery lookup. Controls include 4,096-byte queries,
11-byte and 4,097-byte rejected inputs, pending shutdown and restart.
The observer constructs expected DNS bytes independently, verifies
client, ID, TTL, address and flags, checks for unexpected upstream
traffic, and reconciles replies with daemon and socket counters.

## Reply accounting and decision

| Series and observations | Processes | Offered | Verified replies | Listener drops |
|---|---:|---:|---:|---:|
| [Allocator A](idle-0.json) · [comparisons](idle-summary-0.json) | 96 | 2,832,384 | 2,179,238 | 653,146 |
| [Allocator B](idle-1.json) · [comparisons](idle-summary-1.json) | 96 | 2,832,384 | 2,176,770 | 655,614 |
| [Mixed A](first-0.json) · [comparisons](first-summary-0.json) | 48 | 1,416,192 | 1,108,327 | 307,865 |
| [Mixed B](first-1.json) · [comparisons](first-summary-1.json) | 48 | 1,416,192 | 1,108,017 | 308,175 |
| [Short A](short-0.json) · [comparisons](short-summary-0.json) | 48 | 1,416,192 | 1,125,064 | 291,128 |
| [Short B](short-1.json) · [comparisons](short-summary-1.json) | 48 | 1,416,192 | 1,132,799 | 283,393 |
| [Padded A](padded-0.json) · [comparisons](padded-summary-0.json) | 48 | 1,416,192 | 1,093,073 | 323,119 |
| [Padded B](padded-1.json) · [comparisons](padded-summary-1.json) | 48 | 1,416,192 | 1,089,089 | 327,103 |
| **Total** | **480** | **14,161,920** | **11,012,377** | **3,149,543** |

All measured losses occurred at the listener during overload. Every
other query matched. Timed admission denials, observer drops, major
faults and non-overload rounds of at least 100 ms were all zero.
The source archive, builds and complete timed series exited successfully.

Prioritize first poll alone for a [dedicated comparison](../../../tools/perf/Q042.md#prepare-a-dedicated-reference-comparison)
against stock, keeping pooled dispatch as a control. Use matched
allocator settings, interleave traffic profiles and measure sustained
goodput with independent observations. This work leaves [Q042](../../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration)
open with zero target credit. The [six target input groups](../../performance/q042-qualification-plan.json),
the matched Technitium comparison and independent review remain
outstanding for S15-IO-001 and the S15-IO-002 acceleration decision.

## Reproduction

The runtime is pinned to `a5468c696506856209f9092b46885179f183e512`
throughout. The unmodified and copy-pool binaries have the same digests
as the [prior builds](REUSE.md). The [archive tests](../../../tools/perf/test_q042_idle.py)
recompute every comparison offline. Run them from the repository root.

```sh
python3 -B -m unittest discover -s tools/perf -p 'test_q042_idle.py'
```

For new measurements, use a fresh private directory, the pinned Git
object, locked offline Rust 1.99.1 release dependencies and no custom
Rust flags or allocator overrides. The second builder also runs the
panic recovery test inside an isolated loopback namespace.

```sh
set -eu
export CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=1
mkdir -p .reference
work="$PWD/.reference/udp-latency"
python3 -B tools/perf/q042/idle_build.py "$work"
export TMPDIR="$work"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
run_loopback_trial() {
    unshare -Urn sh -ec 'ip link set lo up; exec taskset -c 2,3 python3 -B "$@"' sh "$@"
}
for series in 0 1; do
    run_loopback_trial tools/perf/q042/idle_trial.py "$work" "$work/series-$series" "$series"
    python3 -B tools/perf/q042/idle_report.py "$work/series-$series/capture.json"
done
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B "$@"' sh \
    tools/perf/q042/first_poll_build.py "$work"
for series in 0 1; do
    run_loopback_trial tools/perf/q042/first_poll_trial.py "$work" "$work/first-$series" "$series"
done
for series in 0 1; do
    if [ "$series" = 0 ]; then profiles='short padded'; else profiles='padded short'; fi
    for profile in $profiles; do
        run_loopback_trial tools/perf/q042/first_poll_sizes.py "$work" "$work/$profile-$series" "$series" "$profile"
    done
done
```
