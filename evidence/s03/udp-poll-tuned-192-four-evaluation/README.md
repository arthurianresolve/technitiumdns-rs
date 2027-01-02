# Four-singleton bounded-poll follow-up

**The p99 and throughput misses cleared; the packet-loss gate did not.**
S03-UDP-BATCH-012 uses a 192 µs poll window after four consecutive singleton
receives and a doubled listener queue. In both 72-sample schedules, its paired
median throughput exceeded 5%, low-load p99 improved, and CPU stayed below the
5% limit against both copy controls. Every schedule/control comparison still
had at least one pair with extra loss. Keep this adapter candidate deferred.

## Candidate and decision rule

The candidate uses the dedicated `recvmmsg` receiver, reusable payload
storage, bounded polling, and a 425,984-byte listener receive queue. Its
controls are `recvmsg` with fresh copies at the default 212,992-byte queue and
the same copy receiver at 425,984 bytes. The same-queue comparison therefore
checks the combined receive, reuse, and polling change; it does not isolate the
polling window by itself.

Each schedule contains 24 rotated matched pairs per control. The gates are
paired median saturation throughput at least 1.05, low-load p99 and process
CPU ratios at most 1.05, and zero extra loss in every pair and phase.

| Schedule | Copy control | Throughput ratio | Low-p99 ratio | CPU ratio | Extra-loss pairs | Worst extra loss | Result |
|---|---|---:|---:|---:|---:|---:|---|
| A | Default queue | 1.1038 | 0.7700 | 0.8819 | 1/24 | 506 | Fail |
| A | Doubled queue | 1.0926 | 0.8565 | 0.8889 | 2/24 | 739 | Fail |
| B | Default queue | 1.0913 | 0.9143 | 0.8750 | 3/24 | 387 | Fail |
| B | Doubled queue | 1.0746 | 0.8765 | 0.8750 | 2/24 | 399 | Fail |

The candidate had zero client drops. Its listener recorded 796 overload drops
in A and 728 in B. The loss gate compares each candidate pair with its matched
control; those positive deltas fail even though all four throughput, p99, and
CPU medians pass.

## Build and evidence

The budget test now primes three singleton observations, then consumes exactly
one eligible poll window. It also checks that reset does not restore credit
and that elapsed time refills credit. The release build passed all four unit
tests, and rebuilding recreated the captured binary hash.

- Trial source commit: `71cde74ea886a553100a7c6d35db253648577598`.
- Binary SHA-256: `af64041681bcb034139eee76cb14f76b7ad3d2ca11f79d3f95dd7db0e048fcc1`.
- Candidate poll source SHA-256: `7dc252346e7a460c26ef05b6f94f015fb9b1795fac5d8cd754bf35f2a97dba85`.
- Toolchain: Rust 1.99.1; kernel `6.12.122+deb13-cloud-amd64`; Python 3.13.5; CPUs 0–2; private loopback network namespace.
- The preflight CPU-pressure samples were 0.00% for all eight checks. The captures retain load averages and per-socket drops.
- [Schedule A](run-0.json), [schedule B](run-1.json), and the [recomputed summary](summary.json) are pinned by SHA-256 in `verify_udp_waitone.py`.

Reproduce on a clean Linux checkout with a fresh `.reference/udp-poll-tuned-192-four` output directory:

```sh
tools/transport/build_udp_poll_tuned.sh
for repeat in 0 1; do
    taskset --cpu-list 0,1,2 python3 tools/transport/udp_poll_tuned_trial.py "$repeat"
done
python3 tools/transport/verify_udp_waitone.py
```

The verifier checks all recorded inputs against the Git tree at each trial's
recorded commit, then validates the complete schedules, metrics, and mutation
controls. This preserves historical evidence without treating it as proof for
the current daemon source. These loopback adapter measurements grant no daemon,
structural-coverage, independent-review, or deployment credit. Q042 remains
open, and ordinary UDP remains the default.
