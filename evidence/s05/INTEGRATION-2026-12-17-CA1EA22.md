# S05/S06 integrated candidate rerun at `ca1ea22`

17 December 2026. This is a candidate-only rerun, not a new original-server
capture or an acceptance decision. The clean local and remote `dev` head was
`ca1ea22912ab806af33f5d3f420c38b5d695793a`; fetched `origin/plan` was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust 1.99.1 ran on
`x86_64-unknown-linux-gnu`. The locked `Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`.
After the default-feature build, `target/debug/tdnsd` SHA-256 was
`7ff0de003a7a731f1bc54a30efa2b0caceb08bbe9e0a5892706de09976fcdbd5`.
Fixture-root builds were separate from that default binary identity.

The native, zone, signed child, DNSSEC and signed-negative replay commands
used disposable user and network namespaces with loopback only. The Q043
Cargo tests used synthetic loopback sockets outside those namespaces. Raw
native, zone, decoder, child and signed-negative logs remain
ignored under `.reference/integration-*-ca1ea22*.log`. The expanded DNSSEC
output was observed in the command session but was not saved to a raw log.
An initial `sudo -n unshare` attempt failed because the host required a sudo
password; the unprivileged user-namespace replay then passed.
The commands below exited zero from the repository root after fetching
`origin/dev` and `origin/plan` before each test group.
The optional `.reference/s06-child-venv` held the development-only
[independent DNSSEC Python dependencies](INTEGRATION-2026-12-17-CHILD-ECS.md);
it is absent from Rust builds and production.

```sh
set -euo pipefail
cargo +1.99.1 build --locked --offline -p tdnsd
sha256sum Cargo.lock target/debug/tdnsd
for pass in 1 2; do
  timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec bash tools/reference/replay_native.sh'
done
timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
for pass in 1 2; do
  timeout 90 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
done
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
outer=$(readlink /proc/self/ns/net)
for pass in 1 2; do
  timeout 60 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec python3 -Bu tools/reference/replay_daemon_negative_proof.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer"
done
```

The [signed stale record](RESOLVER-SIGNED-STALE.md#separate-stale-retry-interval-17-december-2026)
gives the exact isolated command for two full `replay_daemon_dnssec.py` runs
with independent one-second cold failure caching. Two further independent
namespaces each ran `replay_daemon_negative_proof.py` with the same daemon and
synthetic peer binaries. The [earlier integrated rerun](INTEGRATION-2026-12-17-5717A02.md)
describes the full case projection and known peer-work differences.

| Check | Current observation |
| --- | --- |
| Native routes, two namespace invocations | Each script invocation completed its own two passes: fallback and 80 cold/warm pairs, 24 unbound referral matches, 26 bound referral matches, six documented stricter refusals per path, eight admission outcomes, four recursion controls, view orders and encrypted native forwarding. |
| Zone publication, two passes | Each matched 23 publication snapshots and 126 UDP replies across seven delegation cases. Invalid reloads kept the serving generation. |
| Decoder, two passes | Each matched eight pinned observations, verified 22 Rust work traces and rejected three incomplete traces. |
| Signed child, two processes | Ed25519 and ECDSA P-384 each passed signed answer, wrong delegation key, validation disabled with a published DS and altered signature. The optional Python dependencies emitted DSA import warnings; these trials used Ed25519 and P-384. |
| Q043 focused matrix | 19 daemon, two cache, eight engine and 10 resolver tests passed: **39 total**, zero failed. Frozen original and intended-Rust ECS values remained distinct. |
| Expanded DNSSEC matrix, two processes | Both matched the original's client replies across iterative, UDP, DoT, DoH, native encrypted routing and signed stale controls. With `failure_secs=1`, the 10- and 15-second signed stale retry inputs still matched. Ten Rust peer requests versus nine original requests per signed stale trial remain measured. |
| Signed-negative daemon, two processes | Each matched all 16 frozen client replies. Cold peer counts were 9, 11, 9 and 12 versus eight in each corresponding original trial; warm/CD/after-CD reads made zero new peer requests. |

The exact implementation commit also passed GitHub
[Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50080312527),
[Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50080312465)
and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50080312489).

The two signed DNSSEC processes printed close-notify EOF diagnostics from the
synthetic TLS peer after completed exchanges; neither client comparison
failed. The local replay does not reveal the daemon's internal ECS cache
occupancy. Q027 still needs independent review of signed expiry, peer work
and the intentional retry upper bound. Q043 still needs the remaining matched
state observations and independent review of the standards-oriented ECS
differences. The [compatibility register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
and [adjudication queue](COMPATIBILITY-ADJUDICATION.md) remain pending.
S05/S06 integrated acceptance stays open; S07 remains planned.
