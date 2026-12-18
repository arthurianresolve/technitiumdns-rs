# S05/S06 candidate integration rerun at `6428dab`

18 December 2026. Clean local `dev` and `origin/dev` were
`6428dabe40d4863fe52142fac1880b2ee34619e5` after fetching `dev` and
`plan`; `origin/plan` remained `d03cbadf3945341dbd0dcaab774b377c88fa23fb`.
Remote state was rechecked before each test group. Linux x86-64 used
`rustc 1.99.1 (58cf8f9c3 2026-10-13)`, without changing the host default.
The workspace and standalone trial lockfile SHA-256 digests were
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The ordinary daemon, fixture-root daemon and validation peer binary digests
were respectively `2f0a4f0eb78e1eaf7b05116a82bb089570b45328f5084d209a10d57a03375835`,
`1a1a535d39e9bb9bc4bb0816751929e2763dbd3297b3c04c1571e1349907e241`
and `a1cd89d223c566a8d90625f2d36619e56db2b61ce0f95a0c02a7860284e9349d`.
The two builds used the same locked source and differed only by the fixture-roots
feature. All network replays used fresh unprivileged user/network namespaces
with loopback peers. Raw logs remain ignored under `.reference/`.

| Check on this candidate | Observed result |
| --- | --- |
| Native resolver and authority | Two internal passes matched fallback, 80 cold/warm pairs, forwarding and view routes, four local-answer/miss pairs and eight admission outcomes. Log SHA-256 `899bedacdb7da9b3576ec60c3ce80c9597a40f71a8b42abd598c5499610e53d4`. |
| Zone publication and decoder | Zone replay matched 23 publication snapshots and 126 UDP replies. Two decoder passes each matched eight layouts and 22 work traces; three incomplete traces were rejected. |
| Independent signed child | Two fresh processes each passed Ed25519 and ECDSA P-384 signed-child controls, wrong delegation key, disabled validation and altered signature. Logs were identical, SHA-256 `0fadd0787170f4084cb8536fc88df8a1beb738af375c976c9f2d543443b70f2c`. |
| ECS and cache admission | Focused groups passed 21 daemon ECS tests, two cache, eight engine, ten resolver, one daemon live eviction and three resolver cache-admission tests: 45 passed, zero failed. |
| DNSSEC daemon matrix | Two fresh processes each passed the 33 paired cases and signed stale controls. Logs were identical, SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`. |
| Signed-negative daemon matrix | Two fresh processes each matched four pinned NODATA/NXDOMAIN scenarios and rejected two correctly signed but semantically false NSEC controls with SERVFAIL and AD clear. Logs were identical, SHA-256 `a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`. |
| Rust and evidence checks | Locked offline workspace suites passed 466 default and 471 DNSCrypt-enabled tests, zero failures and 11 ignored in each. Strict Clippy and formatting passed. The evidence verifier passed, the API checker found 287 pairs against 14 upstream files, and DNSCrypt source-freshness passed. |

The [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50210177876)
and [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50210177885)
workflows also passed on this exact commit. `Verify` includes the locked MSRV
build and workspace tests, local service and authority replays, package smoke
test, source-removal recovery, and optional DNSCrypt checks. The local rerun
adds a current-commit record for the paired signed-negative controls; it does
not replace an independent original-server capture or review.

## Reproduction

Fetch `dev` and `plan` before each test group. Use Rust 1.99.1 and the locked
workspace and trial manifests. The [previous integrated rerun](INTEGRATION-2026-12-17-DBB545C.md#reproduction)
records the full command lines and optional development-only independent-child
environment. In order, build the ordinary daemon, run `replay_native.sh`,
`replay_zones.sh`, `replay_decode.sh` and two `independent_child.py` namespace
processes, then run these focused tests:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_cache_admission_001_daemon_evicts_oldest_live_peer_answer -- --exact
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache s05_cache_admission_002
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
```

Run the two namespace loops in that reproduction section for
`replay_daemon_dnssec.py` and `replay_daemon_negative_proof.py`, each with the
outer network namespace argument, then check the candidate and evidence:

```sh
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py --server .reference/DnsServer
python3 -B tools/decision-coverage/dnscrypt.py --freshness
```

This rerun does not settle Q027's stale-answer differences, Q040's signed
semantic-denial deviation, or Q043's unmatched ECS matrix. All 41 registered
compatibility deviations still require independent review. Dedicated-host
performance evidence and the current S05/S06 acceptance decisions are also
outstanding; S07 remains planned.
