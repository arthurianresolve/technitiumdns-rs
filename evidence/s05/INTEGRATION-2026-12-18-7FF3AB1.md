# S05/S06 candidate integration rerun at `7ff3ab1`

18 December 2026. Clean local `dev` and `origin/dev` were
`7ff3ab15fc57abe51be4974da039359bd171ef16`; `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. `git fetch origin dev plan`
preceded each local test group. The locked `Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`;
the ordinary Rust 1.99.1 `target/debug/tdnsd` SHA-256 was
`bd53e2c16d7c322d483b3a8d684527539738b59ffe64073c2e24a7a77397bee7`.
The host default toolchain was unchanged. Each network replay used controlled
loopback peers; `unshare` created disposable user and network namespaces for
the native, zone and signed-child checks.

| Check on `7ff3ab1` | Local observation |
| --- | --- |
| Mixed-peer error correction | A UDP peer sent unsolicited ECS after a TCP peer closed with an I/O failure. The [integration test](../../crates/tdns-resolver/tests/multi_target.rs) first failed exit 101 with `Err(InvalidResponse)` under temporary last-error aggregation on `59936b8` plus uncommitted test. The corrected aggregation returned the I/O error and let the next query reach UDP and accept a plain A. The exact failing source state was uncommitted, so this is a reproduction gap rather than an immutable failing candidate. An earlier test-only name shadowing compile error was corrected before the product regression was exercised. |
| Resolver and daemon | The full `tdns-resolver` crate suite, all 50 forwarding-config daemon tests and the locked offline Rust 1.99.1 workspace suite exited zero. Existing specialist tests remained ignored. |
| Native resolver and authority | `replay_native.sh` passed two internal passes: fallback and 80 cold/warm pairs, view isolation, unbound and bound referrals, eight admission outcomes, four local-answer/miss cases and encrypted native forwarding. |
| Zone publication | `replay_zones.sh` passed two internal passes, each with 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| Decoder | `replay_decode.sh` passed two internal passes, each with eight matched reference layouts, 22 Rust work traces and three rejected incomplete traces. |
| Signed child | Two independent `independent_child.py` processes passed Ed25519 and ECDSA P-384 signed answer, wrong delegation key, disabled validation and altered signature cases. The optional Python environment emitted DSA import deprecation warnings; the test cases did not use DSA. |
| Static and offline checks | Strict all-target workspace Clippy, formatting, `git diff --check`, offline evidence verification and API plan consistency exited zero. The API checker reported 287 pairs, one fallback, 62 matching client paths, two variants and eight scenarios; client and upstream source comparisons were skipped. |
| GitHub CI | [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50264904430), [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50264904862) and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50264904536) completed successfully on this exact source commit. Verify included locked MSRV build and tests, isolated DNS, ECS, authority, forwarding and referral replays, package smoke, source removal/restoration, and optional DNSCrypt transport and peer checks. Resolver trial included the signed daemon matrix. |

## Reproduction

Run from the repository root at this commit. The optional signed-child Python
environment is development-only under ignored `.reference/` and is not a Rust
build or production dependency.

```sh
git fetch origin dev plan
cargo +1.99.1 build --locked --offline -p tdnsd
cargo +1.99.1 test --locked --offline -p tdns-resolver
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config
cargo +1.99.1 test --workspace --locked --offline --quiet
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_native.sh'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
```

The [pinned-original UDP, TCP, DoT, mixed-peer and all-invalid captures](NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled)
remain independent reference evidence. The original invalid-plus-I/O
multi-target schedule, DoH, DoQ and iterative routes remain
unmeasured. Q027, Q040, Q043, the native transport matrix, MC/DC for the
invalid-response cache decisions, independent compatibility-deviation review
and dedicated-host performance acceptance remain open. This rerun does not
accept integrated S05/S06 or advance S07.
