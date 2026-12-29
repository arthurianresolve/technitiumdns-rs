# S05-MULTI-CAP implementation and qualification audit

## Decision scope

The pinned original admitted a 65-target route and sent a query to every peer
before it received a reply. Rust intentionally rejects a 65-target route
before readiness. Existing candidate evidence proves the 64/65 compatibility
difference and a bounded loopback workload; it does not qualify 64 as the
long-term production ceiling. The 64-target, four-client forced-hold sample
also showed active-work contention in that schedule. CPU was unmeasured, and
the historical host and binary do not qualify the current runtime.

A separate technical disposition audit found two implementation constraints
that rule out changing only the configured limit:

- Adaptive health represents delayed targets with one bit per target in a
  `u64`. Fanout previously shifted that mask by each target index without a
  checked conversion. An admitted index 64 would not have a representable bit.
- The daemon’s active-work limit remains capped at 64. Raising route admission
  alone would not reproduce the original 65 pre-reply sends and would change
  the ratio between task fanout and admitted work.

This finding supports retaining 64 provisionally while the implementation is
made internally consistent. It does not approve the compatibility deviation
or select the final production ceiling. A larger limit needs an explicit
scheduler and concurrency design, current-source 63/64/65 checks, competing
client fairness and recovery evidence, dedicated-host load measurements with
declared resource margins, and independent compatibility review.

## Implementation

`tdns-resolver::MAX_MULTI_TARGETS` now derives the route cap from the `u64`
mask width. The daemon loader and resolver API use the same constant. A
checked target-bit helper rejects out-of-range indices, the resolver rejects
oversized direct API input before fanout, and adaptive scheduling handles an
invalid mask width without shifting an unrepresentable amount. The loader
continues to reject 65 configured targets before readiness.

The regression checks the first and last representable mask bits and rejects
indices 64 and `usize::MAX`. A direct resolver test verifies a 65-candidate
request returns `InvalidLimits` without starting peer work. Existing daemon
tests retain the 64-peer held-boundary case, the 65-target pre-readiness
rejection, and the 65-independent-rules control.

## Requalification results

All results below used locked Rust 1.99.1 and the current worktree:

| Check | Result |
| `python3 -B tools/run_workspace_tests.py --workspace --no-fail-fast` | 98 groups: 1,207 passed, 0 failed, 16 ignored on the Rust source and test tree committed as `970d5956`. |
|---|---|
| `cargo +1.99.1 fmt --all -- --check` | Passed |
| `python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --lib` | 163 passed, 1 ignored |
| `python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test multi_target` | 16 passed |
| `python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test adaptive_forwarding` | 6 passed |
| `python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config` | 62 passed |
| `cargo +1.99.1 clippy --locked --offline -p tdns-resolver -p tdnsd --all-targets -- -D warnings` | Passed |
| `python3 -B tools/reference/test_compat_deviations.py` | 4 passed |

The Q046 pair was recaptured at `9b8eed2e` after these resolver changes. Its
current-source verifier passes at `c2d4fbab` with 13 original mappings, 42
ownership checkpoints, and 43 candidate plus 14 original controls rejected.
The registered replay at `5e86237f` predates the mask-safety change; affected
registered campaign inputs still require current-source replay. No
dedicated-host performance result or independent disposition approval is
claimed here.

## Current-source requalification at `c2d4fbab`

The Rust source is unchanged from the `929920d1` test tree through
`c2d4fbab`. Fresh locked offline Rust 1.99.1 runs at `929920d1` passed:

| Check | Result |
|---|---|
| `python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test multi_target` | 16 passed; includes direct rejection above the mask width. |
| `python3 -B tools/run_workspace_tests.py -- -p tdns-resolver --test adaptive_forwarding` | 6 passed. |
| `python3 -B tools/run_workspace_tests.py -- -p tdnsd --test forwarding_config` | 62 passed; includes 64-target fanout and 65-target pre-readiness rejection. |

The [selected registry replay](../material-improvements/replay-c2d4fbab.json)
then rejected all four previously passing source-bound campaign reports.
Producer/runtime hashes are stale, so these results do not advance registered
baselines or establish current-source original-server parity. Dedicated-host
load, long-term cap disposition and independent compatibility review remain
open.
