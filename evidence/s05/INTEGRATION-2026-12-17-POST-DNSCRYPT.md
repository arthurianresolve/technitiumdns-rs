# S05/S06 replay after DNSCrypt integration, 17 December 2026

This is a local integration observation, not an acceptance review. The tested
candidate was `22e45b9b055b5f4d671fc9482c1d4de335db3b48` on `dev`, including
remote `origin/dev` at `08524f47d3bc6b1d071c355189581c8e3369df7d`.
`origin/plan` was `d03cbadf3945341dbd0dcaab774b377c88fa23fb`. The
working tree was clean. Rust was 1.99.1 on `x86_64-unknown-linux-gnu`.
The locked `Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
The default-feature `target/debug/tdnsd` SHA-256 was
`505e41db8e6561692cf53e6ada6ddbfc94a7ef92e4e40e07862b38583d1ca55b`.
The native and zone replay scripts had SHA-256
`422885ef6073422b6b8f82e68097697d0e684b1efbd5ffccd4bf05b42a85f2d0`
and `67c4a9a44f0d1cdb83dbca93d26111574c5767aadb82b71316f8d7edf674df5b`.

From the repository root, the following commands exited successfully. Each
script ran two independent passes inside a private user and network namespace
with only loopback enabled; the peer processes and daemon used synthetic data.

```sh
cargo +1.99.1 build --workspace --locked --offline
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' sh bash tools/reference/replay_native.sh
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' sh bash tools/reference/replay_zones.sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py
```

The native replay matched its fallback and 80 cold/warm route pairs on each
pass. Each referral pass checked 24 matches, six documented stricter refusals
and two direct referrals. Eight native admission outcomes matched, including
local UDP/TCP, silence and retry. S05-VIEW-001/002 returned equal and distinct
answers in both route orders while cold requests reached the intended separate
peers and warm requests sent none. S05-FORWARD-001 repeated control, forwarding
and primary-zone precedence. Q033's native encrypted route checked peer source,
CD/DO, warm reply, certificate-name mismatch and lack of UDP fallback.

Each zone replay pass matched 23 publication snapshots and 126 UDP replies
across seven delegation cases. The focused Q043 daemon run passed all 14 ECS
tests, including IPv4/IPv6 scope selection, source caps, exact-source fallback,
zero-source behavior, private views and natural expiry. The offline evidence
verifier passed 132 tests and reported 24 TTL matches with four comparator
controls rejected. It validates stored evidence, not fresh reference process
independence or approval. The API checker reported 287 pairs, one fallback,
62 matching client paths, two variants and eight scenarios; upstream and
optional client source comparisons were not supplied.

The [earlier integration record](INTEGRATION-2026-12-17.md) retains its own
source and lock identities. This run adds no new original-server observation.
Q043 remains open for independent deviation review and full S05 resolution.
Q031 runtime source removal and settings changes, per-feed internal check
timestamps, measured memory and release MC/DC remain unverified in this run.
S05 and S06 remain open until their integrated acceptance records are reviewed.
