# Legacy zero-cap readiness mismatch

An isolated local repeat at `5e86237ffeba2c33166947639f299e35cc3e69a1`
reproduced the hosted `ecs_zero_boundaries` comparator failure. The daemon
SHA-256 was
`1b48a7b1b8f07991877197bf8a2ed7de175e16c699048a83d0ea477bc84f450c`.
The fixture configured nonvalidating UDP forwarding, ECS enabled,
`max_ecs_v4=0` and `max_ecs_v6=56`, with synthetic loopback peers.

| Field | Legacy assertion | Current observation |
|---|---|---|
| Administration readiness | false | true |
| DNS readiness | false | true |
| Exit code | 1 | -9, after the capture harness killed the running daemon at five seconds |
| Stderr | `tdnsd: native ECS requires positive source caps` plus newline | Empty |

The `-9` observation is the harness's explicit `process.kill()` after
`communicate(timeout=5)`, not a spontaneous daemon crash. The legacy
comparator still requires startup rejection. The separately qualified
[current zero-cap route pair](../s05/native-route-pairs-444142c3/README.md)
exercises accepted zero caps and response behavior against frozen original
observations. The [native cache-state cohort](NATIVE-CACHE-444142C3.md)
separately exercises explicit 0NET behavior.

The full failing observation remains development-only at
`.reference/native-ecs-zero-boundary-runs/run._msw33h0/comparison.json`.
The input and original digests were checked by the existing collector:

- Explicit input: `d7a0ca47ae8b53d857e9e3768d9f84780e4f1042c51210f7879d62bddf60bc75`.
- Explicit original: `f871a8bb79bc21663fcf6a5752fe4cb3f8b61418d97a2aeea7cd3ea8617666ed`.
- Zero-cap input: `a6dfd2d9a5a83a1968d2e0a9784cd4b368df3003b556c9730693ee3d92498e16`.
- Zero-cap original: `e4f60d8cba6609ca7e0350571f68ddef422e5fc37a4f1f6f9ab42e9a0ac2ac10`.

This establishes an obsolete rejection assumption in the legacy composite
schedule. Reconcile or retire that schedule explicitly against the current
zero-cap cases, preserve its historical checks, and repeat its replacement
before marking the follow-up qualified. No expected output, assertion,
deviation approval or acceptance status was changed by this diagnosis.
