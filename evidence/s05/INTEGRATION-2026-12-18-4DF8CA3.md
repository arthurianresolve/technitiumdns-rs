# S05/S06 candidate integration at workspace source `4df8ca3`

18 December 2026. **Passed candidate rerun; S05/S06 acceptance and deviation
approval remain open.** The workspace source and `Cargo.lock` at
`4df8ca350272a6e600acd11c1dc7198c7b8b54bc` were used for the Rust 1.99.1
build and tests. `git diff --quiet 4df8ca3 73bbd0e -- crates Cargo.toml
Cargo.lock` passed after the later evidence commits. The production resolver
fix for raw upstream negative-cache admission is `0f1770f`; the workspace
source anchor also includes the two native UDP response-admission regressions.
`origin/dev` was rechecked before testing and was `da4e244153a6642b4bc0bff2c5cacf2cbc8441f0`.
The host default toolchain was unchanged.

The [machine-readable manifest](integration-2026-12-18-4df8ca3-manifest.json)
records every exact command, source commit, binary and `Cargo.lock` SHA-256,
test totals, and log SHA-256. Its own SHA-256 is
`e6b2802b00ed5d92378b4e05b7e53a804975af1840bcd8bf60a310d4dded9cbe`.
The command logs and pinned executables are retained locally under ignored
`.reference/integration-reruns/run.0f1770f/`; no raw packet capture or
private configuration was committed.

| Check | Observed result |
| --- | --- |
| `cargo +1.99.1 fmt --all -- --check` and `cargo +1.99.1 build --workspace --locked --offline` | Both exited 0. |
| `cargo +1.99.1 test --workspace --locked --offline --quiet` | 523 passed, 0 failed, 11 ignored across 78 test-result groups. |
| `cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt --quiet` | 528 passed, 0 failed, 11 ignored across 78 groups. |
| Strict workspace Clippy, default and DNSCrypt (`--all-targets --locked --offline -- -D warnings`) | Both exited 0. |
| `bash tools/reference/replay_decode.sh` | Two passes; each matched 8 decoder observations, verified 22 Rust work traces and rejected 3 incomplete traces. |
| Pinned default daemon, `bash tools/reference/replay_native.sh` in one loopback-only namespace | Two internal passes; each matched native fallback, 80 cold/warm pairs, admission, view/forwarding and encrypted-route controls. Executable SHA-256 `6743c60ab6d98448b92f3f6ef8785aa91a00428ed69f62432ef1205efe12cb90` before and after. |
| `bash tools/reference/replay_zones.sh` in a loopback-only namespace | Two passes; each matched 23 publication snapshots and 126 UDP replies over 7 delegation cases. |
| Signed child replay in two separate loopback-only namespaces | Ed25519 and ECDSA P-384 each passed signed answer, wrong delegation key, disabled validation and altered signature. |
| Fixture-root daemon signed-negative replay in two separate namespaces | Each passed four valid/corrupt reply projections: 9, 11, 9 and 12 cold peer requests; both contradictory NSEC controls returned SERVFAIL without AD after 9 cold peer requests. |
| Fixture-root daemon iterative unsolicited-ECS replay in two separate namespaces | In each validation profile, cold/warm/post-expiry client replies were SERVFAIL without A, AD or ECS; peer requests were 4/0/1. |
| `python3 -B tools/reference/verify_evidence.py` | Passed after the current source-bound ECS and Q027 group digests were registered in `73bbd0e`. It verified 48 traceable deviation dispositions and did not grant approval. |
| `python3 -B tools/check_api_plan.py --server .reference/DnsServer` | 14 upstream files, 146 registrations, 139 primary URLs and 287 API pairs consistent. Optional client comparison skipped. |
| `RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --freshness` | DNSCrypt decision-relevant source inputs current. |

The first offline verifier invocation stopped with `ValueError: S05 current
native TTL-zero stale Rust daemon replay changed` at the old ordered group
digest `71c936010a5d4e8dd17c31dbe241009fc75e75ea46abbf60846021c241f35c4a`.
The refreshed pair's reviewed digest is
`a15b665ef914782dd4d6b44d73956fc11a6f638de286f7bf91e2677f4fee3a1b`;
`73bbd0e` updated that and the other current source/report bindings before
the full checker passed. The intermediate failure remains recorded here as
a freshness-gate observation, not a passing comparison.

This rerun covers the available integrated native routes, authority and
signed-denial controls, plus the separate current-source ECS, TC, CNAME,
view, TTL-zero and referral pairs linked by the
[adjudication queue](COMPATIBILITY-ADJUDICATION.md). The native route replay
does not itself traverse every opt-in ECS, stale, validation and encrypted
transport combination. Q027 and Q043 remain open, direct Rust daemon cache
metadata is unobserved, 48 deviation rows await independent adjudication,
and dedicated-host performance acceptance is outstanding. No production DNS
server, DHCP service or cluster was contacted.
