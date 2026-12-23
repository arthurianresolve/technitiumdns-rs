# VM108 mixed-TTL cache qualification plan

This plan freezes the next experiment before measurements. The target is
the current host, identified by the user as VM108. Results remain descriptive:
the repository has no agreed Q042 service limits or production workload.

Compare separately built locked Rust 1.99.1 default release daemons at
`825426c` and the current runtime matching `68700e9`. Preserve the exact build
and binary identities in the run report. Run baseline, candidate, candidate,
baseline serially in one fresh loopback-only namespace. Pin the harness and
children to CPU 7. Use the same workload and Python sources for every process.
Do not run other builds or tests during these measurements. The host remains
shared; sample load and available memory every five seconds. CPU frequency
and power controls are unavailable on this VM, so no fixed-frequency claim
is possible.

Each fresh daemon runs 256 cycles against a 16-entry native cache. Each cycle
publishes 512 distinct 60-second answers in batches of eight, then one hot
60-second answer and 15 one-second answers. After 1.05 seconds it admits 15
new 60-second answers and reads the hot name. The independent peer answers
any refetch. Verify every DNS response, question, ID and peer request. Names
remain unique across DNS-ID wrap. The expected behavior difference is one
hot refetch per baseline cycle and zero per candidate cycle. This is a
compatibility observation and an experimental correctness condition.

Record all 139,264 replies per process, per-cycle peer work, churn p99 and RSS,
total elapsed time, process CPU ticks and peak RSS. Preserve all four samples
and report their spread. Stop on any failed response, unexpected traffic,
timeout, binary change or workload change. Keep incomplete attempts as
diagnostics and exclude them from passing results.

There is no predeclared latency or memory acceptance margin. The experiment
measures the effect of bounded expired-entry preference on this TTL
distribution. It does not establish production representativeness, dedicated
host behavior, long-duration leak freedom, eviction-lock occupancy, general
performance improvement or Q042/S15 acceptance. Those requirements remain
explicit after the measurement.

The [collector](../../tools/perf/qualify_vm108_cache.py) writes its source hashes,
build identities, environment, order and workload to `plan.json` before the
first timed process and retains a report for every completed process.
