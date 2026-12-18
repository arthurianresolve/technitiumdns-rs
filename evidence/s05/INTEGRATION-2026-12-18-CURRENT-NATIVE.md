# S05/S06 current native-source integration rerun

18 December 2026. This is a **passed candidate rerun, not S05/S06 acceptance**. The first MSRV command started at local `6da37ae4f051fcac14cc61341dee5850c05ab795`, with `origin/dev` at `619c40cdd78a16f7b82cc0cb7df6e39ae3cdd3b2`. Evidence and comparator commits advanced local `HEAD` to `f66ec1132c007a1134bc1057d5caca013f3cbc2a` while the rerun finished; `dc6ead5aa90ccc0551fdb512b0b79e82ad87b004` subsequently added a candidate ECS probe script. `git diff --quiet 6da37ae dc6ead5 -- crates Cargo.toml Cargo.lock` passed, so production Rust source and the lockfile were identical across these revisions. `git fetch origin --quiet` preceded every check. The host default Rust toolchain was not changed.

All command output is retained only in ignored `.reference/integration-reruns/run.ewCYvn/`. Its `manifest.json` maps checks to log files and log SHA-256 digests. The default `target/debug/tdnsd` built for the native/zone/child replays had SHA-256 `133944023f4500ced81934d48d2f31c286625dc6a68b52fa43541fa0fd3a2dce`; `Cargo.lock` had SHA-256 `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`. Signed-negative and iterative replays used the fixture-root daemon and validation peer present after the separate [Q040 committed-source capture](resolver-negative-daemon-candidate.json); this rerun did not rebuild or separately hash those binaries before its replays.

## Commands and observed results

Each command below exited **0**. Network replays ran against synthetic peers inside fresh user/network namespaces with loopback brought up. Repeated namespace commands had a separate ignored log for each pass.

| Exact command | Observation |
| --- | --- |
| `cargo +1.99.1 fmt --all -- --check` | Passed. |
| `cargo +1.99.1 build --workspace --locked --offline` | Passed. |
| `cargo +1.99.1 test --workspace --locked --offline --quiet` | 513 passed, 13 ignored, zero failed across 77 test-result groups. |
| `cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt --quiet` | 518 passed, 13 ignored, zero failed across 77 groups. |
| `cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings` | Passed. |
| `cargo +1.99.1 clippy --workspace --all-targets --locked --offline --features tdnsd/dnscrypt -- -D warnings` | Passed. |
| `python3 -B tools/reference/verify_evidence.py` | Passed; 47 registered deviations had traceable paths and individual dispositions. The final rerun after the report/digest commits also passed at `dc6ead5`. This does not grant deviation approval. |
| `python3 -B tools/check_api_plan.py` | 287 pairs consistent; optional client and original-server source comparisons skipped. |
| `RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --freshness` | Passed. |
| `RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check` | Reproduced both DNSCrypt decision reports from a temporary release build. |
| `cargo +1.99.1 build --locked --offline -p tdnsd` | Passed before the default-daemon namespace replays. |
| `bash tools/reference/replay_decode.sh` | Two passes each matched 8 decoder observations and verified 22 Rust work traces; 3 incomplete traces were rejected per pass. |

For signed-negative and unsolicited iterative ECS, `outer_ns=$(readlink /proc/self/ns/net)` preceded each invocation:

```sh
timeout 90 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_daemon_negative_proof.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer_ns"
timeout 40 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_iterative_unsolicited_ecs.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer_ns"
```

Each command passed twice in independent namespaces. The signed-negative replay matched the four valid/corrupt reply projections with 9, 11, 9 and 12 cold peer requests; both contradictory NSEC controls returned SERVFAIL without AD after 9 cold peer requests each. The iterative replay returned SERVFAIL without AD or ECS in both validation modes, with four cold, zero warm and one post-expiry peer request per mode. These do not resolve Q040 peer-work review or Q043 deviation approval.

The following exact commands each passed, with `replay_native.sh` and `replay_zones.sh` performing two internal passes and `independent_child.py` invoked twice in separate namespaces:

```sh
timeout 180 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_native.sh'
timeout 120 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_zones.sh'
timeout 90 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
```

Each native pass matched the fallback and 80 cold/warm pairs, 24 unbound and 26 bound view matches, eight admission outcomes, forwarding order, referrals and the encrypted route. Each zone pass matched 23 publication snapshots and 126 UDP replies across seven delegation cases. Each signed-child process passed signed answer, wrong delegation key, disabled validation and altered signature for both Ed25519 and ECDSA P-384. The Python environment emitted DSA import deprecation warnings; those controls did not use DSA.

## Acceptance boundary

The existing `replay_native.sh` exercises native forwarding, views, admission, authority and encrypted routing, **but does not exercise the new opt-in UDP/TCP ECS path**. The historical native ECS probe used an ECS-disabled route. The separate Q043 native daemon comparison, IPv6/view/validation/transport matrix, Q027 and Q040 review, 47 independent deviation decisions and S05/S06 acceptance records remain open. No production DNS server, DHCP or cluster was contacted.
