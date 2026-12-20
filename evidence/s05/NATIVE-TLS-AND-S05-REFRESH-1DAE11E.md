# Native hybrid TLS and S05 source refresh

Candidate: `1dae11ec89aac33a529b089a7f8918dfb4a4b1a0`, crates tree
`64ba7f040b6a771f3acc0e2ac8ea949bc4188878`. Rust 1.99.1, edition 2024,
Linux x86_64. This is current candidate evidence, not independent review,
release qualification or slice acceptance. S05/S06 and Q027/Q040/Q043/Q044
remain open.

## Implementation and source checks

`37090f7` extends the optional TLS policy into native DoT/DoH default,
conditional and named routes and DoT ECS variants. See
[NATIVE-TLS-HYBRID-CANDIDATE.md](NATIVE-TLS-HYBRID-CANDIDATE.md) for the
reproduced startup rejection, intended behavior, regression and pending
`S05-NATIVE-TLS-HYBRID` deviation. The three new integration tests run 25
synthetic process trials and pass in both default and DNSCrypt builds.

`1dae11e` permits explicit cache observation in a clean disposable Git worktree
on local Linux as well as CI. It rejects the main checkout and any worktree
with modified or untracked crate sources. Both rejection controls were run;
the clean detached worktree admitted the observer. Only the disposable copy
was instrumented, then restored and removed. The main crate sources remained
clean throughout capture.

Cargo.lock SHA-256:
`5d1387d1752b339496add7d342f458390e0faa3bf2633956cdc6c3f1d730e539`.
The direct verifier dependency reuses the existing locked package versions.

## Refreshed comparisons

Every pair below ran twice with fresh loopback-only namespaces and daemon
processes. Existing frozen original inputs and expected results were retained.
All existing pair comparisons and mutation controls passed. Reports under
`evidence/s05/resolver-*-native-*` and the corresponding daemon candidate
filenames now bind these observations to `1dae11e`.

| Paired replay | Result |
| --- | --- |
| Malformed negative EDE and positive EDE admission | Both passed |
| Broad stale fallback and changed CNAME scope | Both passed |
| TTL-zero stale, disjoint ECS TTL-zero and stale referral | All passed |
| Explicit zero-boundary, private-source and IPv6 ECS caps | All passed |
| Benchmarking source privacy and distinct-answer control | Both passed |
| CNAME negative answer, incomplete TC and late UDP | All passed |
| Three-caller waiter cap, timeout fallback and atomic views | All passed |
| Oversized EDE | Passed |
| Signed ordinary/semantic negative proofs | Both process runs passed |
| Validating/nonvalidating iterative unsolicited ECS | Both runner sets passed |

The first 19 pairs use the workloads in `tools/reference/refresh_native_pairs.sh`.
The signed modes use the same script's signed comparators. Local execution used
unprivileged user/network namespaces instead of CI's sudo wrapper. The frozen
original captures and comparator expectations were not changed.

The source-bound [zero-denial pair](resolver-ecs-zero-denial-native-current-1dae11e/comparison.json)
also passed twice, with nine report controls. Separate
[cache-publication observations](resolver-ecs-zero-denial-native-current-1dae11e/cache.json)
matched all eight publication snapshots in each instrumented run, rejected six
controls per run, and matched the clean daemon's client/peer outcomes. This
covers the two unsigned native UDP TTL-zero denial schedules only. The prior
`c0f66df` reports and cache record remain verified as historical evidence.

The stock daemon SHA-256 is
`56cb6e550dc1ddeddd524bfff11fb6c135f1849a5ec799c20a04ba4550c7cda0`;
the disposable instrumented daemon SHA-256 is
`2803d5592ce236443490dc2c47a07a5dec7404e91120b03834770be4a7947ba9`.
Raw observations remain ignored under `.reference/native-tls-refresh-1dae11e/`
and `.reference/native-ecs-zero-denial-runs/tls-1dae11e/`. Only synthetic typed
summaries and source/binary digests are committed.

## Signed ECS and algorithm checks

The isolated `S05-ECS-001` signed ECS replay passed at this source, retaining
valid and bogus behavior and cumulative peer counts `[1,1,2,2,10,10]` for each
schedule. Its ignored run is
`.reference/q043-native-signed-runs/run-2353964-1797797491301936989/`.
An initial invocation incorrectly ran both ignored tests concurrently in one
namespace, causing their fixed peer endpoints to collide; rerunning signed ECS
alone passed. This does not add pinned-original or direct-cache observations.

`S05-PQ-DNSSEC-001` passed twice with identical summaries across all 16
workloads and checked/CD clients. Current run directories:

- `.reference/q044-dnssec-algorithm-runs/run-2344990-1797797439532762188/`
- `.reference/q044-dnssec-algorithm-runs/run-2353728-1797797463618023567/`

The fixture-root daemon SHA-256 is
`a74b2584160dce76a4097b75fdd723b10366617a322e021c9c2a9b10216c996e`;
the peer SHA-256 is
`75174958b2296c470a61bc60b830188f296e62e153b0d9d35c03e6e6cd28d0af`;
the test binary SHA-256 is
`5c6daa3dcee635582c7389a0d893c38077ea285019c519aed5db026fb30195fa`.
Valid algorithm 18 verifies, invalid signatures and mismatched supported DS
are bogus, and large answers complete through UDP truncation and TCP retry.
Algorithm 19 remains unsupported. Independent vectors, expiry, signed denial
and authenticated-DS policy review remain open.

## Verification

- Locked offline workspace tests, build, formatting and default Clippy passed.
- DNSCrypt workspace Clippy and the new TLS/CLI regressions passed.
- Standalone validation-probe locked build and Clippy passed.
- Offline API plan consistency passed; upstream/client drift was not checked.
- The unmodified `python3 -B tools/reference/verify_evidence.py` passed,
  including 226 comparator tests and all 63 register/adjudication rows.
- Twenty-one existing candidate report groups and the new zero-denial/cache
  record pins were updated after their comparisons passed. Frozen original
  expectation pins were retained.

These checks add no independent deviation approvals or measured MC/DC credit.
The broader encrypted/iterative ECS matrix, cache state on other schedules,
DNSSEC interoperability and remaining slice requirements still need work.
