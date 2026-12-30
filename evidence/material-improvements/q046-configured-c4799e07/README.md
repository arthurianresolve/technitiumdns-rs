# Q046 configured routes after persistent-cache integration

Two fresh default-feature Rust captures at
`c4799e07071ab96c564133d5fcb8c7cd536bfc50` restore the configured-route
Q046 comparison after MI-039 changed the resolver, daemon and lockfile.
The [comparison](candidate-resource-comparison.json) matches all **13 original
field mappings**, checks **25 candidate-only ownership mappings**, rejects
**63 candidate controls**, and retains the original's **14 controls**.
The original observations, input fixture and comparison remain unchanged.

The daemon and observer were physically compiled on locked offline Rust 1.99.1
with default features, the unoptimized test profile, debug information disabled
and incremental compilation disabled. Dependencies were reused; no clean-build
claim is made. The [build record](build.json) binds their actual image digests,
compiler stream, runtime inputs and 81 capture source files. This includes the
new `crates/tdns-resolver/src/persistent_cache.rs`; changing that module now
invalidates Q046 source qualification. The project capture recipe also requires
`--offline`. No source projection or scoped exception was widened.

## Independent executions

Each observer ran in a fresh user/network namespace containing only loopback.
The first namespace remained alive until the second execution completed.
The controller intersected each test's child processes with the qualified
daemon executable inode, observing six actual daemon PIDs per capture and
twelve distinct daemon processes across the pair. Observer PIDs are 1503872
and 1509231. The [execution record](executions.json) preserves those identities,
namespace identities, raw-log hashes, command templates and exact private-command
hashes. Raw logs, commands and executable images remain private.

| Schedule | Samples per capture |
|---|---:|
| Configured native UDP | 7 |
| Configured native DoT | 8 |
| Explicit-peer UDP | 7 |
| Explicit-peer DoT | 8 |
| Caller deadline and rejoin | 5 |
| Iterative root-to-leaf rejoin | 7 |
| Total | 42 |

The pair supplies **84 lifecycle samples**. Both verify held work, independent
caller release, rejoin, peer publication, warm reuse and shutdown. The DoT
schedules verify same-stream reuse. The iterative schedule retains the original
10,000 ms client window and releases its held A reply after 3,200 ms; bootstrap
query counts remain candidate-only observations. Process RSS and descriptor
totals retain their documented treatment and provide no performance or owner
parity claim.

## Failures and retained scope

The first current check rejected `Cargo.lock`. The
[previous registered pair](../q046-before-persistence-2daf1e2a/README.md) remains
unchanged. Fresh captures replace that registration; expected values and
original observations were not regenerated from Rust output.

The broader test run also exposed three historical profile fixtures that had
followed current files beyond their reviewed context. Those fixtures now read
the original `dab34453` source and capture recipe. The production guard keeps
its old hashes and rejects unreviewed recipes, including the new offline recipe,
for those legacy equivalence exceptions. A regression explicitly checks that
failure. Today's pair qualifies through its fresh exact inputs. The first test
command also named a nonexistent module; that command error is retained
separately from source-profile failures.

The strict verifier passed at the recorded `c4799e07` candidate. Q046 and S01 remain open for remaining
transport and residency measurements, original counterparts where unavailable,
structural coverage and independent review. This unsigned/default-feature pair
does not replace the [DNSCrypt lifecycle pair](../dnscrypt-ownership-v2/README.md)
or establish full heap, signed-cache or QUIC ownership.

```sh
python3 -B tools/reference/verify_q046_current.py
python3 -B tools/reference/compare_q046_resource_reporting.py \
  evidence/material-improvements/q046-configured-c4799e07/candidate-resource-report-a.json \
  evidence/material-improvements/q046-configured-c4799e07/candidate-resource-report-b.json \
  --original evidence/material-improvements/original-resource-reporting/observations.json \
  --original-comparison evidence/material-improvements/original-resource-reporting/comparison.json \
  --output-dir /var/tmp/tdns-q046-configured-replay --controls
```


## Applicability after ordered multi-peer persistence

The later implementation `04141201` changed `persistent_cache.rs` while the
resolver entry-point edit changed only documentation. The strengthened source
guard rejected this pair at merge `d032896c`; a diagnostic with the old missing
input would have accepted it, and grants no qualification credit. These reports
remain frozen. The [fresh pair](../q046-configured-d032896c/README.md) supplies
new physical executions and restores current qualification on that runtime.
