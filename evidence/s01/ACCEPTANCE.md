# S01 scoped acceptance

## Decision

S01 is accepted for the original workspace, daemon lifecycle, Linux test
package, CI, lint, resource-budget, and offline fixture-reader scope reviewed
at commit `cb4080e6abee4b2fb17fec6b788365a38122d7c8`. The pre-acceptance
review completed on 2027-01-01 UTC, and the user granted acceptance later
that day. The user confirmed this chronology on 2027-01-02 UTC.

This acceptance does not close the later Q046 resource-report extension.
Q046 remains an open follow-up with its own evidence, original-comparison,
timeout, ownership, structural-coverage, and review obligations. The status
change records the user's scoped acceptance; it does not claim that every
current Q046 exit criterion has passed.

## Identity and inputs

- Slice: S01, original scope.
- Tested source: `cb4080e6abee4b2fb17fec6b788365a38122d7c8`.
- Target and features: Linux x86_64, default feature set.
- Toolchain: Rust 1.99.1.
- Cargo lockfile SHA-256: `809ba79569a2531d7ab7bfeaf024e7fa84c4e91482d97239169c47edae0ab845`.
- Prerequisite: [S00 acceptance](../s00/review-2026-12-15/ACCEPTANCE.md).
- Pre-acceptance review: [S01 review](REVIEW.md), completed 2027-01-01 UTC
  before acceptance was granted later that day. That review explicitly
  limits its scope to the original S01 baseline and says the Q046 extension
  reopens S01. The chronology does not convert the original review into a
  Q046 review.

## Recorded verdicts

| Area | Result and evidence |
| --- | --- |
| Workspace and MSRV | Cargo build, formatting, Clippy, and tests passed under Rust 1.99.1; workspace members inherit the edition and MSRV. See [pre-acceptance review](REVIEW.md). |
| Offline fixture reader | Matched 24/24 cached reference outputs and rejected stale bytes, invalid types, unapproved exception categories, and all four comparator controls. |
| Q008 observer handling | The three synthetic cases correctly distinguish a complete measured zero from an interrupted window and a missing observer. They provide no application or MC/DC credit. |
| Lifecycle and Linux package | The reviewed lifecycle limits and Linux package checks passed at the recorded commit; the package digest and reproduction commands are in the review. |
| Hosted checks | The linked hosted Verify run passed for the recorded commit and scope. |
| Private administration and API plan | The default-private-IPv4-loopback regression is present in `crates/tdnsd/src/main.rs::tests::s01_admin_cli_default_is_private_ipv4_loopback` (commit `18816809`). `python3 tools/check_api_plan.py` passed on the current `dd88e4da` tree during this work. |
| Q046 extension | Open. Current evidence does not establish full ownership coverage or original parity for unsupported telemetry. The DNSCrypt original counters are unavailable, not measured zero. |
| Critical decision coverage | No accepted MC/DC credit. The historical probe did not provide a complete compiled condition map. Later Q046 candidate pairs remain separate and unaccepted. |

## Reproduction

The recorded original-scope commands and outputs are in [the pre-acceptance
review](REVIEW.md). They used the explicit Rust 1.99.1 toolchain and did not
invoke the reference runtime during ordinary Rust build or test execution.
The hosted run is linked from that review. The later offline API check used
`python3 tools/check_api_plan.py`; no `--server` upstream comparison was run.

## Review and handoff

- Reviewer: Codex; review completed 2027-01-01 UTC before acceptance, recorded in
  [REVIEW.md](REVIEW.md).
- Acceptance authority: user, 2027-01-01 UTC, after the review concluded;
  chronology confirmed on 2027-01-02 UTC.
- Decision: accepted for the original S01 scope, with Q046 retained as an
  open extension and no structural-coverage claim.
- Retest trigger: any change to the original S01 workspace/MSRV, fixture,
  observer, package, or lifecycle contract; Q046 changes require their own
  source-bound requalification and review.
- Supersedes: the open S01 status in the architecture plan for the original
  scope only. It does not supersede or close Q046 evidence records.
- Next handoff: keep Q046's candidate comparisons, missing original
  counterparts, shutdown conditions, and review disposition visible in the
  [Q046 record](../material-improvements/Q046-NATIVE-SOCKETS.md).
