# Native route pairs at `87a08498`

The [collector](../../../tools/reference/capture_native_route_pairs.sh)
built the ordinary and fixture-root release daemons and one development
peer with Rust 1.99.1, locked and offline. It started the two independent
passes together, with a fresh loopback namespace for each scenario.
It checks executable digests and checkout identity and waits for both
passes before comparing any results. The [failure test](../../../tools/reference/test_native_route_pairs.py)
exercises that wait when one pass fails.

A sequential attempt at `c1ee97d7` encountered a recycled network namespace
identifier. The checker rejected the pair. The [successful repeat](../native-route-pairs-c1ee97d7/)
overlapped the denial runs. This cohort overlaps both complete passes.
The [checker](../../../tools/reference/verify_native_route_pairs.py) verified
six reports, two distinct denial namespaces and 160 distinct process IDs.
The [later replay](../native-route-pairs-873d46f8/README.md) retains the same comparisons.

For S05-ECS-001, the original returned source zero cold and /24 warm.
Rust echoed /24 on both reads. Both validation modes returned SERVFAIL
for unsolicited ECS without new peer work on the second read. For
S05-NEG-MINIMIZED-001 the two passes covered 36 scenarios in five phases
each. All 360 replies and peer counts passed. Q043 review remains open.

## Checker workload

Python 3.13.5 on Linux x86-64 ran the checkers at `3230f499` and
`87a08498` in baseline, candidate, candidate, baseline order. Each run
verified the same three groups of six reports at `7212323b`, `2cb17e64`
and `c1ee97d7` by digest, then called `compare(..., current=False)` on
each group. All four runs passed. Counts from Python's `cProfile` exclude
module loading and the live capture.

| Calls per run | Baseline runs | Candidate runs |
|---|---:|---:|
| `subprocess.run` | 2,064 and 2,064 | 141 and 141 |
| Cap-zero `load_inputs` | 60 and 60 | 3 and 3 |

The checker batches Git reads and validates the input pair once per
comparison. Subsequent comparisons read the inputs again. The counts
measure work in archive mode. They do not measure elapsed time.

Run `python3 -B tools/reference/verify_native_route_pairs.py` from the
repository root to check all pinned cohorts, including the current source
and the [shared Git reader](../../../tools/reference/committed_sources.py).
