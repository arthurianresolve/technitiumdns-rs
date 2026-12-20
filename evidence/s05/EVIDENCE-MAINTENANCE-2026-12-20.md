# Evidence maintenance, 20 December 2026

Status: **scoped candidate checks passed; S05/S06 and all 62 deviations remain open.**
This is evidence maintenance and harness verification, not independent behavioral
adjudication, slice acceptance, release MC/DC or deployment approval.

## Candidate and scope

The starting commit is `049ffb366abc952267ac9957241bc6087b4a0036`, which integrates
source-bound S05 replays captured at `c0f66df`. This follow-up changes the
standalone encrypted probe, evidence verification and review records. Native
daemon sources and frozen original expectations are unchanged. Rust is
`1.99.1 (58cf8f9c3 2026-10-13)`, edition 2024, Linux x86_64, with the host default
unchanged. The workspace lockfile SHA-256 is
`0fd122a877ec800b41f1e1f3f94768c6bf01e26cc14e0a1e01334ff14b9a92db`.
The tested `encrypted_trials.rs` SHA-256 is
`c6cde244a0ced57e6dab5ae9b6b321724a0426b1c670e1f320813c9e7e51e0cc`;
the validation-feature probe binary SHA-256 is
`75ab4cc4769d6be20bccafd903a0db8e5fcb6bc4eb52902423d7dfd23e55cb64`.

The linked Q044 task began changing the shared manifest during a decision
replay. That interrupted attempt is retained as a failure. Verification was
completed in an isolated worktree on `fix/evidence-maintenance`. Later Q044,
manifest, dependency or relevant source changes require fresh checks after
integration; these results do not cover those changes.

## Corrections

- The preceding `049ffb3` refresh selects the current `c0f66df` zero-denial pair
  and refreshes the 21 additional current candidate checks. The complete offline
  verifier passes their source and digest checks. No pinned-original expectation
  was generated from candidate output.
- `S05-SHARING-002` encrypted reuse failed because two independent runs selected
  different ephemeral ports (`39519` and `44865`). [CI at `021256c`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50663765004/job/156332169392)
  records the same problem with `44063` and `46125`, before later trials could
  execute. CLI reports now use the frozen fixture endpoint `127.0.0.12:8853`.
  Unit-test builds retain ephemeral ports for concurrent fixtures. Source,
  transport, peer, ALPN and connection checks remain intact; no comparison field
  is ignored. The baseline executable digest was not retained locally; the
  baseline build and failure reports remain outside Git.
- DNSCrypt decision records were refreshed by a full release-profile capture and
  a separate successful `--release --check` execution. Both retain all 57 protocol
  and 18 admin site maps, event digests, compiler, profile and rule. Only input,
  workspace and instrumented/plain executable digests changed. Freshness and
  source-boundary controls pass. This adds no MC/DC credit.
- `S05-NATIVE-DOT-ECS` is now inside the 62-row adjudication table. A new
  comparator regression rejects detached rows, prose-only mentions, missing
  headers, duplicates and empty dispositions. Candidate
  revision references match the refreshed linked reports; original DoT ECS
  capture and independent review remain open.
- The private-source cache summary now distinguishes historical `27c2296`
  publication observations from the later clean-daemon replay. Its instrumented
  binary digest agrees with the retained typed record. The verifier pins that
  historical record and checks its internal stock-binary binding. These three
  unsigned UDP observations do not establish cache state on the newer daemon,
  Benchmarking scenarios, encrypted routes or signed paths. Q027/Q040/Q043/Q044
  remain open.

## Verification

| Check | Result |
|---|---|
| `python3 -B tools/reference/verify_evidence.py` | Passed, including 226 comparator tests, 62 register/adjudication rows and S06 evidence checks |
| `python3 -B tools/check_api_plan.py` | Passed offline consistency; upstream and optional client drift were not checked |
| `python3 -B tools/decision-coverage/dnscrypt_freshness_test.py` | Five source-boundary controls passed |
| `python3 -B tools/decision-coverage/dnscrypt.py --freshness` | Both sections current |
| `RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check` | Independent release-profile replay reproduced both sections |
| `cargo +1.99.1 build --manifest-path tools/resolver-spike/Cargo.toml --locked --offline --features validation` | Passed |
| `cargo +1.99.1 test --manifest-path tools/resolver-spike/Cargo.toml --locked --offline --features validation` | 11 passed, zero failed |
| `cargo +1.99.1 clippy --manifest-path tools/resolver-spike/Cargo.toml --locked --offline --features validation --all-targets -- -D warnings` | Passed |
| `cargo +1.99.1 fmt --all -- --check` and changed-file Rustfmt | Passed |
| Full standalone-probe Rustfmt | Pre-existing formatting differences in unchanged, digest-bound `validation_trials/reference_peer.rs`; reproduced from the base Git blob and left outside this change |

Each following mode ran twice in independent user/network namespaces with
loopback only. Both outputs matched each other and the existing frozen component
report byte for byte. These are standalone-probe checks, not a fresh full
S05/S06 daemon integration run.

| Mode | Independent runs | SHA-256 of each matching JSON report |
|---|---:|---|
| `encrypted-reuse` | 2 | `15e13804314dcaf93cfafa882f933c6cfd463fddbdb6fc65e6ec1a42182f6ec2` |
| `iterative-validation` | 2 | `b39b42e92bb87a6cd6f60617bfdf0404f805df4f77d3626bbbb411c5aecd29fb` |
| `forwarded-validation` | 2 | `1521a74a5bdbba6bdf3d0db3b854f2862753d8a3a571e0d17b133e04a0f7c3b1` |
| `production-validation` | 2 | `8d89279531796373fe62af2d284fe08b60705b319440ed7b4c032f7de35066fe` |
| `validation` | 2 | `39f4018fb8fc0d739d5c89fb3093d2572d99d5e8694744773fc8da6ec276cc68` |
| `signed-stale` | 2 | `116376520ffc7404982bc4e0d22762382c2391400776f110168ecd344198b5a9` |

Reproduce the live component checks after the locked validation-feature build:

```sh
set -euo pipefail
mkdir -p .reference/maintenance
outer=$(readlink /proc/self/ns/net)
for mode in encrypted-reuse iterative-validation forwarded-validation production-validation validation signed-stale; do
  for pass in a b; do
    record=$(mktemp -d .reference/maintenance/trial.XXXXXX)
    timeout 30 unshare --user --map-root-user --net -- sh -ec '
      ip link set lo up
      printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
      exec "$1" "$2" "$3" "$4"
    ' sh "$PWD/tools/resolver-spike/target/debug/tdns-resolver-spike" "$outer" "--$mode" "$record" \
      > ".reference/maintenance/$mode-$pass.json"
  done
  diff -u ".reference/maintenance/$mode-a.json" ".reference/maintenance/$mode-b.json"
  diff -u "evidence/s05/resolver-spike-$mode.json" ".reference/maintenance/$mode-a.json"
done
```

## Retained execution records

The following files are ignored under `.reference/maintenance/` in the isolated
worktree. Raw process/network observations and local configuration stay outside
Git. The original shared-directory captures also remain under
`.reference/evidence-maintenance-021256c/`. Public records contain synthetic
summaries only. The first independent decision replay was interrupted by a
shared-manifest change; only the later isolated replay supplies passing credit.

| Local record | SHA-256 |
|---|---|
| `verifier.log` | `a4dbe2cddb8d8a6ef6b6d481fae6ba7baf0208ffd63ff65b76d57624b3d86c83` |
| `dnscrypt-capture.json` | `9631b3882be47e9c299547bc6bf00fb0a5223f182c1ad619d85bb0f1378d743e` |
| `dnscrypt-capture.log` | `9ff8c6f107f47498e424c3f8ec9fd4eec660e3b7a5808dcfb2788804ae454b55` |
| `dnscrypt-check.log` | `9958121fc07993ae87660ed19b5400deb9307c8b3b38918ffee3a61970263018` |
| `dnscrypt-check-interrupted.log` | `4548ccc31dccb1c08c27578b40e2fe6896a675fc25a24d1a7cb84a2f25b2d8d0` |
| `spike-build.log` | `9221c725324db447a440a3c0ccbd8820f2552fb67797ccb3697599fa7e7324e4` |
| `spike-test.log` | `319374321e129804094d629bd50d481b80463aa060eebd2f7d4fea277e33329f` |
| `spike-clippy.log` | `781eb1caf5bfa7e8e980b6c0ea0df690c386ee24f2a1a15f8078ec7e4d00e453` |
| `spike-replay.log` | `9e06735e7b7d5600effb5ecd107e5a68d5e8ac7707a01be097dd6b75e19f15be` |
| `encrypted-before.diff` | `867eb82efcc7c49b4dda67119b5c33d0d75ef35c03a07a0fb7ed0d36da3a0c6f` |
| `spike-fmt-baseline.log` | `7e76c6c61fbde9aa19671d0eb597969c434ddc5dbe9e6530a15000ca58282ae2` |

The DNSCrypt capture can be repeated with
`RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release`
and must be followed by a separate `--release --check` execution. Do not repair
freshness by replacing digest strings alone. CI on the corrected branch remains
to be observed. Independent review, the remaining route/source/view matrices,
and full integrated acceptance remain required before closing the open gates.
