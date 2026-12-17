# S05/S06 integrated candidate rerun at `dbb545c`

17 December 2026. Clean local `dev` and `origin/dev` were
`dbb545c80f36833ae213b03033f0b4b11e965355`; fetched `origin/plan` was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. This rerun supersedes the
`9966a22` candidate as the most recent tested S05/S06 integration revision.
It does not replace the independently captured original-server records or
approve any compatibility difference.

The host was Linux x86-64 with `rustc 1.99.1 (58cf8f9c3 2026-10-13)`.
Workspace and standalone trial lockfile SHA-256 values were respectively
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`
and `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`.
The default daemon SHA-256 was
`c73e5f513813f2212ad46c5091b3f15ae1be7223d6e3622190f1f6033c0cadb6`;
the fixture-root daemon was
`1d7ca096fc7091305d3bd2510076131303292eb2fb90f775d201f418f071665c`.
The validation peer SHA-256 was
`5527aa429d1ee51bf5018a318db5cab914f0f0e0d3da880ac89d9b68531710df`.
All network replays used fresh unprivileged user and network namespaces with
loopback only. Raw logs remain ignored under `.reference/integration-*-dbb545c*.log`.
The optional, ignored `.reference/s06-child-venv` supplied development-only
`dnspython[dnssec]` 2.9.2 and `cryptography` 51.0.1 to the independent child
trial; neither package is required by the daemon or Rust CI.

| Check on this candidate | Observed result |
| --- | --- |
| `replay_native.sh`, one namespace | Both internal passes matched native forwarding, view orders, referrals, local authority, admission and encrypted-route controls. |
| `replay_zones.sh`, one namespace | Both internal passes matched 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| `replay_decode.sh` | Both passes matched eight decoder observations and 22 Rust work traces; three incomplete traces were rejected. |
| `independent_child.py`, two namespaces | Each process passed Ed25519 and ECDSA P-384 signed answer, wrong delegation key, validation disabled with published DS and altered signature: eight case outcomes per process. |
| Q043 ECS component and daemon replay | 19 daemon, two cache, eight engine and ten resolver tests passed: **39 total**. Frozen original and intended Rust values remained separate. |
| `replay_daemon_dnssec.py`, two namespaces | Each process passed 33 paired daemon comparisons plus signed A, signed AAAA, nondefault retry, signature-expiry and mixed-algorithm controls. The signed refresh assertion observed one address request and one DNSKEY request after eight priming requests. |
| `replay_daemon_negative_proof.py`, two namespaces | Each process matched four replies for NODATA, bad denial, NXDOMAIN and bad NXDOMAIN: 16 replies per process. Cold peer counts were 9, 11, 9 and 12; later reads made no new requests. |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver` | 88 passed, zero failed. |
| Offline plans and evidence | `check_api_plan.py` found 287 consistent pairs; `verify_evidence.py` passed 206 checks. Neither command grants S05/S06 approval. |

The [Resolver trial CI run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50100532565)
and [Verify CI run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50100532638)
both completed successfully on this commit. Verify included the locked 1.99.1
workspace build, Clippy, tests, offline evidence, authority and resolver
replays, Linux package smoke test, source-removal recovery and optional
DNSCrypt interoperability checks.

## Reproduction

Fetch `dev` and `plan` before each test group. Build the ordinary daemon for
the native controls, then build the fixture-root daemon and validation peer
for DNSSEC. The commands below are the executed entry points; use a fresh
namespace for every repeated process. If the optional child environment is
absent, create it under `.reference/` and install the two versions recorded
above before invoking `independent_child.py`.

```sh
python3 -m venv .reference/s06-child-venv
.reference/s06-child-venv/bin/python -m pip install 'dnspython[dnssec]==2.9.2' 'cryptography==51.0.1'
```

The setup commands are reproduction instructions; the rerun used the existing
ignored environment with those installed versions.

```sh
git fetch origin dev plan
cargo +1.99.1 build --locked --offline -p tdnsd
timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; exec bash tools/reference/replay_native.sh'
timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; exec bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
for pass in 1 2; do
  timeout 90 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
    exec .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd
  '
done
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
```

Run the DNSSEC and signed-negative trials with the outer network namespace
argument. The loops below start independent namespace processes; `set -e`
stops on the first failure.

```sh
set -e
outer_ns=$(readlink /proc/self/ns/net)
for pass in 1 2; do
  timeout 120 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
    exec python3 -Bu tools/reference/replay_daemon_dnssec.py \
      target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"
  ' sh "$outer_ns"
done
for pass in 1 2; do
  timeout 90 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
    exec python3 -Bu tools/reference/replay_daemon_negative_proof.py \
      target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"
  ' sh "$outer_ns"
done
cargo +1.99.1 test --locked --offline -p tdns-resolver
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
```

Q027 remains open for independent adjudication of the expired-signature
answer, measured peer-work and stale retry bounds. Q043 remains open for the
unmatched ECS matrix and independent review of its deliberate differences.
All 39 registered compatibility differences remain pending independent
approval. This rerun cannot close integrated S05/S06 acceptance, so S07
remains planned.
