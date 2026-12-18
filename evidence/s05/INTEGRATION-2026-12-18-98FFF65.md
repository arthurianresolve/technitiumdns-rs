# S05/S06 integration rerun for `98fff65`

18 December 2026. `git fetch origin dev plan` showed local `dev` and
`origin/dev` at `7167ac230cc99810972b1c1c03f47c08fb578b6c` before
implementation and each test group. The implementation and evidence changes
were committed as `98fff65f108f8817c19f8083032827f67cba90f4` after
the source-equivalent worktree checks. `origin/plan` remained unchanged.
`Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`.
The ordinary Rust 1.99.1 `target/debug/tdnsd` SHA-256 was
`182594de6f127cfbe60f68eb8fdfa7ed39e217404d1692f9c3109b0dfac6991d`.
The host default toolchain was unchanged. Each network replay used controlled
loopback peers in a disposable user and network namespace.

| Check on the `98fff65` source | Observation |
| --- | --- |
| Signed negative denial | Two fresh fixture-root daemon processes each matched all four pinned original signed-negative projections and rejected both contradictory NSEC controls with checked SERVFAIL, AD clear and EDE 12. Each semantic control made nine cold peer requests, with zero on warm and CD reads. CD retained the signed raw records, AD clear and EDE 6. The prior candidate's first checked `wrong_nodata_bitmap` reply failed the revised EDE 12 assertion with EDE 6; that test-only failing state was uncommitted. See the [review](NEGATIVE-PROOF-REVIEW.md#ede-12-correction-on-checked-semantic-denials). |
| Rust and offline checks | Locked offline Rust 1.99.1 default and DNSCrypt-enabled workspace tests each exited zero; all 52 forwarding-config tests passed in both. Strict workspace Clippy, formatting and `git diff --check` passed. The evidence verifier passed 214 comparator tests; the API plan checker found 287 pairs and skipped the optional client and original-server source comparisons. DNSCrypt scoped freshness passed and an independent `--release --check` replay reproduced both decision reports. |
| Native resolver and authority | `replay_native.sh` passed two internal passes: fallback and 80 cold/warm pairs, views, unbound and bound referrals, eight admission outcomes, local-answer/miss cases and encrypted native forwarding. |
| Zone publication | `replay_zones.sh` passed two internal passes, each with 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| Decoder | `replay_decode.sh` passed two internal passes, each with eight matched reference layouts, 22 Rust work traces and three rejected incomplete traces. |
| Signed child | Two independent `independent_child.py` processes passed Ed25519 and ECDSA P-384 signed answer, wrong delegation key, disabled validation and altered signature cases. The optional Python environment printed DSA import deprecation warnings; the cases did not use DSA. |
| GitHub CI | [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50282670552), [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50282670580) and [DNSCrypt decision evidence](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50282670604) all passed on pushed `8968a1d`, which contains the tested `98fff65` source and this record. |

## Reproduction

Run from the repository root at the tested source commit. The validation peer
and signed-child Python environment are development-only under ignored
`.reference/`; they are not Rust build or production dependencies.

```sh
git fetch origin dev plan
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_daemon_negative_proof.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer"
# Repeat the preceding replay in a second independent namespace.
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --workspace --locked --offline --quiet
cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt --quiet
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --freshness
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check
cargo +1.99.1 build --locked --offline -p tdnsd
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_native.sh'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
# Repeat the preceding signed-child replay in a second independent namespace.
```

Q027, Q040 and Q043 remain open. The first checked signed semantic denial
answer differs intentionally from the pinned original, and its extra cold
peer request and compatibility disposition require independent review.
The complete S05 transport matrix, unmatched Q043 iterative observations,
the invalid-response cache's MC/DC evidence and dedicated-host performance
acceptance are outstanding. This rerun does not accept S05/S06 or advance S07.
