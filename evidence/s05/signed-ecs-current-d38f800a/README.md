# Current-source signed ECS matrix at `d38f800a`

This scoped replay refreshes the six signed ECS schedules over DoT and DoH.
It uses distinct stock and cache-observer daemon builds with
`tdns-resolver/fixture-roots`, Rust 1.99.1, locked offline dependencies, and
fresh loopback-only namespaces for each process. The signed zone and keys are
generated in temporary storage; no captured packets or private data are
retained.

The [DoT overlap report](ecs-dot-overlap.json) and the corresponding exact,
zero-cap, and DoH reports bind each run to the `d38f800a` source snapshot and
its build role. The [build record](builds.json) includes binary and
compiler-output digests, clean-build logs, and project artifact identities. The
[standalone verifier](../../../tools/reference/verify_s05_signed_ecs_current.py)
checks all six schedules, the source and observer overlay, distinct build and
process identities, every reply and cache observation, and the aggregate
counts.

| Scope | Result |
|---|---:|
| DoT and DoH, overlap, exact, and zero-cap schedules | 6 schedules |
| Fresh stock and observer daemons | 64 |
| Client replies | 512 |
| Observer cache snapshots | 256 |

The [capture implementation](../../../tools/reference/replay_signed_ecs_overlap.py)
uses a sparse worktree containing only the collector, Rust sources, and vendored
build inputs. It generates this matrix's fixture material itself and does not
check out the archived S05 evidence tree. The historical integrated verifier
continues to require the original collector digest. It recognizes the new
collector only after confirming that the AST is unchanged except for this
exact sparse-checkout tuple reduction.

This evidence qualifies only the signed ECS matrix. The separate
[current-source signed authority pair](../integrated-current-e9f2c737/README.md)
also passes its 94 local-authority controls. The combined cache and denial
gate passes; 28 other S05 follow-ups, independent review and S05 acceptance
remain open. No MC/DC credit follows.
