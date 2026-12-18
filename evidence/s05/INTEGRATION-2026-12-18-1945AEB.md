# S05/S06 candidate integration rerun at `1945aeb`

18 December 2026. Clean local `dev` and `origin/dev` were
`1945aeb2c34e78c724c621730c972a3f4964770f` after repeated fetches of
`dev` and `plan`; `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Linux x86-64 used Rust
1.99.1, edition 2024. The workspace and standalone trial lockfile SHA-256
digests remained `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The ordinary daemon, fixture-root daemon and validation peer binary digests
were respectively `8344f0d747bcbd415a60f16c5f96b7c66716266172ed8178fb2e926e7a5dd90b`,
`09e9fc82de0f22762ad523b07d1cda2da0fee5688d63375dbde42214f813bab3`
and `2c99c1cc5f66fe1063c287995b10e56d09fef76fe20715f4911c71cfefd362a5`.
All network replays used fresh unprivileged user/network namespaces with
loopback peers. Raw logs remain ignored in `.reference/`.

This candidate adds a [project-owned response-boundary guard](NEGATIVE-PROOF-REVIEW.md#post-validation-response-boundary)
for secure-marked NSEC contradictions. The pre-fix test accepted a false
NODATA; the first draft rejected an insecure-marked negative. Both failed
observations and corrected controls are recorded in that review. The guard
does not replace Hickory's signature, wildcard or NSEC3 validation, and the
pinned original observations remain frozen and independent.

| Check on `1945aeb` source | Observed result |
| --- | --- |
| Native resolver and authority | Two internal passes matched fallback, 80 cold/warm pairs, forwarding/views, local authority and eight admission outcomes. Log SHA-256 `3b69a16ddd3071c846f70fbbbfb410a969ac649c1587a38f4254d5359e93dddc`. |
| Zone publication and decoder | 23 publication snapshots and 126 UDP replies passed; two decoder passes each matched eight layouts and 22 Rust work traces, rejecting three incomplete traces. |
| Independent signed child | Two fresh processes each passed Ed25519 and ECDSA P-384 signed-child controls, wrong delegation key, disabled validation and altered signature. Logs were identical, SHA-256 `0fadd0787170f4084cb8536fc88df8a1beb738af375c976c9f2d543443b70f2c`. |
| ECS and cache admission | Focused groups passed 21 daemon ECS tests, two cache, eight engine, ten resolver, one daemon live eviction and three resolver cache-admission tests: 45 passed, zero failed. |
| DNSSEC daemon matrix | Two fresh processes each passed the paired DNSSEC and signed-stale cases. Logs were identical, SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`. |
| Signed-negative daemon matrix | Two fresh processes each matched four pinned NODATA/NXDOMAIN scenarios and rejected two correctly signed but semantically false NSEC controls with SERVFAIL and AD clear. Logs were identical, SHA-256 `a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`. |
| Rust and evidence checks | Locked offline workspace suites passed 468 default and 473 DNSCrypt-enabled tests, zero failures and 11 ignored in each. Strict workspace Clippy, formatting, the offline evidence verifier and the pinned-upstream API checker passed; the API checker found 287 pairs against 14 upstream files. |

GitHub CI at `1945aeb` passed: [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50216289906),
[Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50216289875)
and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50216289934).
These are automated gates, not independent review or release approval.

The workspace checks and fixture-root replays were first run on the identical
source immediately before commit and repeated for the signed daemon matrices
after commit. The native, zone, child and ECS replays ran after commit. The
[previous integrated rerun](INTEGRATION-2026-12-18-6428DAB.md#reproduction)
gives the exact command order and namespace wrappers; this rerun used those
commands with `1945aeb` and retained separate ignored logs. Rebuild the
ordinary daemon before native/zone/child controls, then build with
`tdns-resolver/fixture-roots` for the two paired validation loops.

This local observation is not an independent acceptance review. Q027's
stale-answer differences, Q040's signed-denial difference and EDE diagnostic,
Q043's unmatched ECS matrix, all 41 independent compatibility-deviation
decisions and dedicated-host performance evidence remain open. S05/S06
integrated acceptance and S07 advancement remain withheld.
