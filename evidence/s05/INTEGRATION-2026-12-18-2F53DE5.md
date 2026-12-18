# S05/S06 candidate integration rerun at `2f53de5`

18 December 2026. Local `dev` and `origin/dev` were
`2f53de5510c4dd482506d57f2c7d540f560b6e1e`; `origin/plan` was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. `git fetch origin dev plan`
preceded each test group. The locked Rust 1.99.1 workspace and standalone
trial manifests had SHA-256 digests
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The ordinary daemon, fixture-roots daemon and validation peer binary digests
were `43d9d9e49b46f2a5976dbcbce7e8405eb7dfaf273b761409a215d25eecdf0796`,
`df7caf2cddbcb5e605d372bc074c5c824ab56d1c1aae87a345ebefea331f7e23`
and `0026573d1cd17ceab8233a1dd472c0ede8863dd62a617fc977ec49107093e9ba`.
The host default toolchain was unchanged. Network trials used fresh unprivileged
user/network namespaces and loopback peers.

| Check on `2f53de5` source | Observation |
| --- | --- |
| Native resolver and authority | The isolated replay passed its two internal passes: fallback, 80 cold/warm pairs, forwarding/views, four local-answer/miss pairs and eight admission outcomes. |
| Zone publication and decoder | Two zone passes each matched 23 publication snapshots and 126 UDP replies. Two decoder passes each matched eight layouts and 22 Rust work traces, rejecting three incomplete traces. |
| Independent signed child | Two fresh processes each passed Ed25519 and ECDSA P-384 signed-child, wrong delegation key, disabled validation and altered signature controls. |
| ECS and cache admission | Focused commands passed 22 daemon ECS, two cache, eight engine, 12 resolver, one daemon live eviction and three resolver cache-admission tests: 48 passed, zero failed. The [native ECS boundary](NATIVE-ECS-BOUNDARY.md) remains candidate-only. |
| DNSSEC daemon | Two fresh processes each passed the paired DNSSEC and signed-stale cases. Observed upstream request counts still differ from the original in several cases. |
| Signed-negative daemon | Two fresh processes each matched four pinned NODATA/NXDOMAIN scenarios and rejected two semantically false signed NSEC controls with SERVFAIL and AD clear. |
| Workspace gates | Both locked offline workspace suites exited zero. Strict workspace Clippy, formatting, offline evidence verification (214 comparator tests), API plan consistency (287 pairs) and DNSCrypt source-freshness passed. |
| GitHub CI | [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50237814001) and [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50237813905) passed on this exact commit. Verify includes locked MSRV build, tests and Clippy, isolated service and authority replays, package smoke, source-removal recovery and DNSCrypt peer replay. |

## Reproduction

Fetch `dev` and `plan` before each group. The [earlier rerun](INTEGRATION-2026-12-18-6428DAB.md#reproduction)
and its [full namespace commands](INTEGRATION-2026-12-17-DBB545C.md#reproduction)
give the exact wrappers. In order, build the ordinary daemon, run
`replay_native.sh`, `replay_zones.sh`, `replay_decode.sh` and two
`independent_child.py` namespace processes. Run the focused commands below,
then build the fixture-roots daemon and validation peer and run two fresh
namespace processes each for `replay_daemon_dnssec.py` and
`replay_daemon_negative_proof.py`.

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_cache_admission_001_daemon_evicts_oldest_live_peer_answer -- --exact
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache s05_cache_admission_002
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt --quiet
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py --server .reference/DnsServer
python3 -B tools/decision-coverage/dnscrypt.py --freshness
```

This is a current-candidate observation, not an independent acceptance
review. Q027's stale-answer differences, Q040's signed-denial difference and
EDE diagnostic, Q043's unmatched original ECS matrix and native opt-in gap,
all 42 independent compatibility-deviation decisions and dedicated-host
performance evidence remain open. S05/S06 integrated acceptance and S07
advancement remain withheld.
