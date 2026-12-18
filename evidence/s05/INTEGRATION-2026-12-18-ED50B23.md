# S05/S06 candidate integration rerun at `ed50b23`

18 December 2026. Clean local `dev` and `origin/dev` were
`ed50b235bfb35962531f122326f57f6740ea7160` after repeated fetches of
`dev` and `plan`; `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust 1.99.1 and edition
2024 were used without changing the host default toolchain. The locked
workspace and standalone trial digests were respectively
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The ordinary daemon, fixture-root daemon and validation peer binary SHA-256
digests were respectively
`35140974ab809f6ae773b4444ff4e58d3ffee7e976163d1a22dbdc5695b223bf`,
`535ce001be33268223a21989d97e23c2ca76a0b23135253290c753c76266aab5`
and `7043c8536fb381ad9fd12481952d2d5c1dc79de5f9daf027bbba3b610cacf1eb`.
All network replays used fresh unprivileged user/network namespaces with
loopback peers. Raw logs remain ignored in `.reference/`.

This candidate adds an [exact-owner NXDOMAIN contradiction check](NEGATIVE-PROOF-REVIEW.md#exact-owner-nxdomain-contradiction)
to the project-owned response boundary. A synthetic secure-marked two-NSEC
test failed before the fix and passed afterward. It isolates the boundary,
does not validate the placeholder signatures, and does not replace Hickory's
complete DNSSEC validation. Frozen original observations were not derived
from candidate output.

| Check on `ed50b23` source | Observed result |
| --- | --- |
| Native resolver and authority | Two internal passes matched fallback, 80 cold/warm pairs, forwarding/views, four local-answer/miss pairs and eight admission outcomes. Log SHA-256 `6bf9a9e1239ed2b1bd0d24e6827b788a6835fb56340e4d2e2d9603b064670d9c`. |
| Zone publication and decoder | 23 publication snapshots and 126 UDP replies passed; two decoder passes each matched eight layouts and 22 Rust work traces, rejecting three incomplete traces. Log SHA-256 digests `7ee162497d9aafb07c0ab756d116b163cabe996fe157ce80164351793c4096c3` and `c165fd25da6e92bec655d3f1f0642b881b0256fbb504998ad77064704e490e41`. |
| Independent signed child | Two fresh processes each passed Ed25519 and ECDSA P-384 signed-child controls, wrong delegation key, disabled validation and altered signature. Logs were identical, SHA-256 `0fadd0787170f4084cb8536fc88df8a1beb738af375c976c9f2d543443b70f2c`. |
| ECS and cache admission | Focused groups passed 21 daemon ECS tests, two cache, eight engine, ten resolver, one daemon live eviction and three resolver cache-admission tests: 45 passed, zero failed. |
| DNSSEC daemon matrix | Two fresh processes each passed the paired DNSSEC and signed-stale cases. Logs were identical, SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`. |
| Signed-negative daemon matrix | Two fresh processes each matched four pinned NODATA/NXDOMAIN scenarios and rejected two correctly signed but semantically false NSEC controls with SERVFAIL and AD clear. Logs were identical, SHA-256 `a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`. |
| Rust and evidence checks | Locked offline workspace suites passed 468 default and 473 DNSCrypt-enabled tests, zero failures and 11 ignored in each. Strict workspace Clippy, formatting and the offline evidence verifier passed; the verifier ran 212 comparator tests. The pinned-upstream API checker found 287 pairs against 14 upstream files. |

GitHub CI at `ed50b23` passed: [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50219236441),
[Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50219236453)
and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50219236456).
These are automated gates, not independent review or release approval.

The [previous integrated rerun](INTEGRATION-2026-12-18-1945AEB.md) and its
[reproduction instructions](INTEGRATION-2026-12-18-6428DAB.md#reproduction)
give the command order and namespace wrappers. This rerun used those commands
on `ed50b23`, with separate ignored logs. Rebuild the ordinary daemon before
native, zone and child controls, then build with
`tdns-resolver/fixture-roots` for the two paired validation loops.

This local observation is not an independent acceptance review. Q027's
stale-answer differences, Q040's signed-denial difference and EDE diagnostic,
Q043's unmatched ECS matrix, all 41 independent compatibility-deviation
decisions and dedicated-host performance evidence remain open. S05/S06
integrated acceptance and S07 advancement remain withheld.
