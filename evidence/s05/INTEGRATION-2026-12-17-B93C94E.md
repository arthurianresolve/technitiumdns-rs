# S05/S06 current-candidate integration rerun, 17 December 2026

This is a functional rerun of clean `dev` commit
`b93c94ea486eb95daba03118c4e6770c92cb7f50`, equal to `origin/dev` after
`git fetch origin dev plan`. `origin/plan` remained
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust was
`rustc 1.99.1 (58cf8f9c3 2026-10-13)` on Linux x86-64. The root and
resolver-spike lockfile SHA-256 digests were respectively
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `9fac3bc0dc6f6a8123d1e8066a2427254b75d46f9db7aefb7edb6a97d8a83dbc`.
The locally rebuilt default `target/debug/tdnsd` SHA-256 was
`8ffedccb836b746f6d086af5e460082932ea1876fcd7c4f1a8a1b007f0ba1360`.
No original-server capture was regenerated in this rerun. The earlier
[signed AAAA](resolver-signed-stale-aaaa-reference.json) and
[15-second retry](resolver-signed-stale-retry-reference.json) records remain
independent of the Rust daemon.

The remote [Verify run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50057194688)
and [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50057194242)
both completed successfully on this exact commit. Verify ran Rust 1.99.1
locked format, build, Clippy and workspace tests; API plan and offline
evidence checks; decoder, native route, referral, admission and zone replays
twice; service/package and outbound-source checks; and optional DNSCrypt
checks. Resolver trial ran its default, encrypted and validation profiles,
signed daemon matrix twice with the new AAAA fixture, and signed-negative
daemon matrix twice. The workflows ran the network replays in disposable
isolated environments. A passing workflow step proves its scripted assertions,
not an unobserved internal state or independent approval.

After the same remote check, these additional locked, offline commands exited
zero locally:

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
timeout 90 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
# The preceding command was run twice, each time in a fresh user/network namespace.
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
```

Each signed-child process passed `signed`, `wrong_delegation_key`,
`validation_disabled_with_ds` and `altered_signature`. The optional Python
environment printed a DSA deprecation warning during import; these synthetic
tests used Ed25519. The Q043 matrix passed 19 daemon, two cache, eight engine
and ten resolver tests: **39 passed, zero failed**. The first daemon test group
includes the exact frozen-client private-view replay and chronological
source-zero/global case. Raw signed-child output remains ignored under
`.reference/integration-signed-child-b93c94e-{a,b}.log`.

This updates the older [ingress-recovery rerun](INTEGRATION-2026-12-17-188C501.md)
for the current candidate. It **does not accept S05/S06 or advance S07**.
Q043 still lacks full matched route observations and separate-daemon internal
cache occupancy; the in-process production-path tests count relevant entries
but do not inspect the separate daemon. Q040 and Q027 retain measured
validation peer-work differences. Q027 also needs review of signed expiry
and the 1–300 versus 10–900 second retry-setting bounds. The
[38 deviation dispositions](COMPATIBILITY-ADJUDICATION.md) lack independent
approval. Dedicated-host performance, full MC/DC and later slice gates remain
open.
