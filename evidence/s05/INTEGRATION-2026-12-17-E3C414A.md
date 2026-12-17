# S05/S06 integrated candidate rerun at `e3c414a`

17 December 2026. Candidate `e3c414ab6a8f180882e906ee6ba95698ddcd1596` was clean on `dev`, equal to `origin/dev`, with `origin/plan` at `d03cbadf3945341dbd0dcaab774b377c88fa23fb` before each test group. This rerun supersedes the [earlier `b3ddcdb` candidate measurement](INTEGRATION-2026-12-17-B3DDCDB.md) as the current integrated observation. It does not replace the pinned original captures, approve deviations or accept S05/S06.

The host was Linux x86-64 with `rustc 1.99.1 (58cf8f9c3 2026-10-13)`. Workspace `Cargo.lock` SHA-256 was `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`; the standalone resolver trial lock was `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`. The default daemon SHA-256 was `c73e5f513813f2212ad46c5091b3f15ae1be7223d6e3622190f1f6033c0cadb6`; the fixture-root daemon was `1d7ca096fc7091305d3bd2510076131303292eb2fb90f775d201f418f071665c`; the validation peer was `e2995045809acf7957b0575382c73141bbf76ba958f99be2559c834853cbf09d`. These three executable digests match the earlier rerun. Later changes added capture evidence, comparators and regression tests without changing those executables.

All network replays used new user/network namespaces with loopback-only peers. Raw logs, disposable keys and the pinned Python environment remain ignored under `.reference/`. The independent child used dnspython 2.9.2 and cryptography 51.0.1; importing their unused DSA adapter printed deprecation warnings, but every Ed25519 and ECDSA P-384 signed, wrong-DS, disabled-validation and altered-signature child control passed twice.

| Check | Current observation |
| --- | --- |
| Native resolver and authority | Two passes matched fallback, 80 cold/warm pairs, view/forwarding selection, encrypted routes and eight native admission outcomes. |
| Zone publication | Two passes each matched 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| Decoder | Two passes each matched eight original layouts and 22 Rust work traces; three incomplete traces rejected. |
| Independent signed child | Two isolated processes each passed four controls for both Ed25519 and ECDSA P-384. |
| Q043 daemon matrix | 21 focused forwarding-config tests passed, including concurrent IPv4 and IPv6 broad-first dual-entry ECS selection. The pinned original selects `/16` or `/48`; Rust selects the live eligible `/24` or `/56`. Cache, engine and resolver focused checks passed 2, 8 and 10 tests respectively. |
| DNSSEC daemon matrix | Two independent namespaces each passed 33 paired cases, 40 signed-stale reply observations and four extended controls. Their logs had identical SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`; neither had an error or `UnexpectedEof` diagnostic. |
| Signed-negative daemon matrix | Two namespaces each matched four replies for NODATA, bad denial, NXDOMAIN and bad NXDOMAIN. Cold peer counts were 9, 11, 9 and 12; later reads sent no new requests. The two logs had identical SHA-256 `c4e0020eb3600c63f586485de8ce7426233bda424b1af93fa0f7d53655511337`. |
| Local verification | Locked offline workspace suite: 460 passed, zero failed, 11 ignored. Full `tdns-resolver` package, strict focused Clippy, formatting and offline evidence verifier (206 comparator tests) passed. API checker matched 287 pairs against 14 pinned upstream files, 146 registrations and 139 primary URLs. The optional client comparison was not supplied. |

## Reproduction

Fetch `dev` and verify the candidate SHA before each group. The [previous rerun](INTEGRATION-2026-12-17-DBB545C.md#reproduction) gives the full namespace commands. This candidate used the same scripts, with two passes each where the script or loop specifies them:

```sh
git fetch origin dev plan
cargo +1.99.1 build --locked --offline -p tdnsd
timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; exec bash tools/reference/replay_native.sh'
timeout 240 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; exec bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
for pass in 1 2; do
  timeout 90 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; exec .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
done
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
```

After those builds, run the two DNSSEC and signed-negative namespace loops from the previous rerun, followed by:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --locked --offline -p tdnsd --test forwarding_config -- -D warnings
python3 -B tools/check_api_plan.py --server .reference/DnsServer
python3 -B tools/reference/verify_evidence.py
```

Q027 remains open for independent adjudication of expired-signature stale service, peer work and retry bounds. Q043 remains open for the unmatched view/source matrix and independent review of its deliberate differences. All registered compatibility deviations still require individual approval. The current rerun does not close integrated S05/S06 acceptance; S07 remains planned.
