# S05/S06 candidate integration rerun at `2ece5a8`

18 December 2026. Clean local `dev` and `origin/dev` were
`2ece5a80eb6ef6ece9ca159222de3b22ed65ff99` after repeated fetches of
`dev` and `plan`; `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust 1.99.1 and edition
2024 were used without changing the host default toolchain. The locked
workspace and standalone trial digests were respectively
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The ordinary daemon, fixture-root daemon and validation peer binary SHA-256
digests were respectively
`43d9d9e49b46f2a5976dbcbce7e8405eb7dfaf273b761409a215d25eecdf0796`,
`4873405a78e1407b5f02688431a6a03ff9cb2ce04aea52d59fa0adf1e7eace28`
and `0026573d1cd17ceab8233a1dd472c0ede8863dd62a617fc977ec49107093e9ba`.
All network replays used fresh unprivileged user/network namespaces with
loopback peers. Raw logs remain ignored in `.reference/`.

This candidate changes the [project-owned ECS cache lookup address](ECS-CACHE-REVIEW.md#client-address-covered-by-public-ecs)
when a public ECS prefix covers the actual client. Before the fix, the
controlled test returned a cached lower-half `/25` A to an upper-half `/24`
client without contacting the peer. The corrected test passed and retained
the existing explicit-ECS policy for clients outside the supplied prefix.
This is candidate-only RFC 7871 evidence; the pinned original result for the
covering-client input remains unmeasured. Frozen original observations were
not derived from candidate output.

| Check on `2ece5a8` source | Observed result |
| --- | --- |
| Native resolver and authority | Two internal passes matched fallback, 80 cold/warm pairs, forwarding/views, four local-answer/miss pairs and eight admission outcomes. Log SHA-256 `c9522e6cd160d24ceb7479296993722182bf2c726cf79bde35227e279b8c7727`. |
| Zone publication and decoder | 23 publication snapshots and 126 UDP replies passed; two decoder passes each matched eight layouts and 22 Rust work traces, rejecting three incomplete traces. Log SHA-256 digests `be62a6f6d19839ac6bfb20bb628b6246b10771e893c7ca1b63baad071bb05fb8` and `c165fd25da6e92bec655d3f1f0642b881b0256fbb504998ad77064704e490e41`. |
| Independent signed child | Two fresh processes each passed Ed25519 and ECDSA P-384 signed-child controls, wrong delegation key, disabled validation and altered signature. Logs were identical, SHA-256 `0fadd0787170f4084cb8536fc88df8a1beb738af375c976c9f2d543443b70f2c`. |
| ECS and cache admission | Focused groups passed 21 daemon ECS tests, two cache, eight engine, 11 resolver, one daemon live eviction and three resolver cache-admission tests: 46 passed, zero failed. |
| DNSSEC daemon matrix | Two fresh processes each passed the paired DNSSEC and signed-stale cases. Logs were identical, SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`. |
| Signed-negative daemon matrix | Two fresh processes each matched four pinned NODATA/NXDOMAIN scenarios and rejected two correctly signed but semantically false NSEC controls with SERVFAIL and AD clear. Logs were identical, SHA-256 `a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`. |
| Rust and evidence checks | Locked offline workspace suites passed 469 default and 474 DNSCrypt-enabled tests, zero failures and 11 ignored in each. Strict workspace Clippy, formatting and the offline evidence verifier passed; the verifier ran 212 comparator tests. The pinned-upstream API checker found 287 pairs against 14 upstream files. |

All three GitHub workflows on `2ece5a8` completed successfully: [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50223410990),
[Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50223411038)
and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50223411169).
The Verify workflow included locked MSRV build, tests and Clippy, isolated
resolver and authority comparisons, package smoke, source removal and
DNSCrypt peer replay.

The [previous integrated rerun](INTEGRATION-2026-12-18-ED50B23.md) and its
[reproduction instructions](INTEGRATION-2026-12-18-6428DAB.md#reproduction)
give the command order and namespace wrappers. This rerun used those commands
on `2ece5a8`, with separate ignored logs. Rebuild the ordinary daemon before
native, zone and child controls, then build with
`tdns-resolver/fixture-roots` for the two paired validation loops.

This local observation is not an independent acceptance review. Q027's
stale-answer differences, Q040's signed-denial difference and EDE diagnostic,
Q043's unmatched original covering-client and wider ECS matrix, all 42
independent compatibility-deviation decisions and dedicated-host performance
evidence remain open. S05/S06 integrated acceptance and S07 advancement
remain withheld.
