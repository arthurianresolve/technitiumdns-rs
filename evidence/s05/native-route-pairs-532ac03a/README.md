# Native route pairs at `532ac03a`

The [hosted capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52455635060/job/162272060834)
passed both isolated executions of the existing
[collector](../../../tools/reference/capture_native_route_pairs.sh) on
`532ac03a69cd552277bfc6e9e292673819627f7e`. It built separate locked offline
Rust 1.99.1 release daemons with default and fixture-root features, plus the
validation-enabled development peer. The crate tree was
`22bb76e43cb50aad91055cb577b364c1fc931eab` and the lockfile digest was
`779bcb0d1930b4ca1b4b22a321019c7febaada6fb35b3d797e8ec7f47c47d64a`.
The compiler was `58cf8f9c35b355199727627d07ae34a4e2846d67`, targeting
`x86_64-unknown-linux-gnu`, LLVM 23.1.1. The Python environment was 3.14.4
with dnspython 2.9.2 and cryptography 51.0.1.

All six normalized reports were copied unchanged from artifact `18117627749`,
whose archive digest is
`ab654bcaf30252b77f3ae77a4b0fd4d15c120c09b49002d20d904d8236ded327`.
Their ordered repository-relative group digest is
`e3dcb6866819eca436292b442e9c726a26e3762eeccce8833f9c2cb9f37f0f2e`.
Raw logs and executable copies remain outside Git.

- S05-ECS-001 cap zero: [A](cap-zero-a.json) and [B](cap-zero-b.json)
  reproduced the cold /24 client echo and covered warm reuse. The pinned
  original's cold source-zero response remains a pending difference. All
  seven recorded mutation controls were rejected.
- S05-ECS-001 unsolicited iterative ECS: [A](iterative-ecs-a.json) and
  [B](iterative-ecs-b.json) returned SERVFAIL in both validation modes,
  with no extra warm peer work. All six recorded mutation controls were
  rejected; signed and unchecked controls retained their required behavior.
- S05-NEG-MINIMIZED-001: [A](iterative-nxdomain-a.json) and
  [B](iterative-nxdomain-b.json) each passed 36 five-phase scenarios,
  totaling 360 replies. The checker recomputed its independence and
  mutation controls from these observations.

The [current verifier](../../../tools/reference/verify_native_route_pairs.py)
rechecked the fresh reports locally against the current source, distinct
build identities and process ownership, while retaining all seven earlier
cohorts as archive checks. Original expectations and comparison rules were
unchanged. This is scoped candidate qualification, not independent review,
deployment performance evidence or slice acceptance.

The [first hosted attempt](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52455081846/job/162270197545)
at `4967b496` built the executables but failed to write the user namespace
UID map. It collected no observations. The replacement workflow enables
user namespaces on its disposable runner and checks network namespace
isolation before compilation; the successful capture used that setup.
An initial local fixture-test setup also exhausted shared-memory storage.
Only this session's failed temporary worktree was removed; shrinking this
session's checkout allowed all seven existing checker tests to pass before
the refresh. No comparison credit was taken from the failed attempts.
