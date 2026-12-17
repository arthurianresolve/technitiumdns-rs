# S05/S06 integrated candidate rerun at `64ca3e2`

17 December 2026. Candidate `64ca3e2fa545dec21325773f7545c7de05298ea1` was clean on `dev`, equal to `origin/dev`, with `origin/plan` at `d03cbadf3945341dbd0dcaab774b377c88fa23fb` before each test group. This rerun supersedes the [earlier `e3c414a` candidate measurement](INTEGRATION-2026-12-17-E3C414A.md) for the current executable. It does not replace pinned original captures, approve deviations or accept S05/S06.

The host was Linux x86-64 with `rustc 1.99.1 (58cf8f9c3 2026-10-13)`. Workspace `Cargo.lock` SHA-256 was `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`; the standalone resolver trial lock was `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`. The default daemon SHA-256 was `aa346f4cf8c2680af33aa30351691eda89f9d3711f566894cbf13aa89e60e4c8`, the fixture-root daemon was `7725d318e5544e743f2ad745ee7147643b2d6ba282c2778d001aa08caf80ff57`, and the validation peer remained `e2995045809acf7957b0575382c73141bbf76ba958f99be2559c834853cbf09d`.

Every network replay used a fresh user/network namespace with loopback-only peers. Raw logs and the pinned Python environment remain ignored under `.reference/`. The independent child used dnspython 2.9.2 and cryptography 51.0.1; importing their unused DSA adapter printed deprecation warnings. Both child runs passed Ed25519 and ECDSA P-384 signed, wrong-DS, disabled-validation and altered-signature controls and had identical logs (SHA-256 `0fadd0787170f4084cb8536fc88df8a1beb738af375c976c9f2d543443b70f2c`).

| Check | Observation |
| --- | --- |
| Native resolver and authority | Two passes matched fallback, 80 cold/warm pairs, view/forwarding selection, encrypted routes and eight native admission outcomes. |
| Zone publication | Two passes each matched 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| Decoder | Two passes each matched eight original layouts and 22 Rust work traces; three incomplete traces rejected. |
| Q043 and cache admission | 21 focused ECS daemon tests and the matched `S05-CACHE-ADMISSION-001` daemon test passed. The original one-entry cache retained both live names before maintenance; Rust evicted the oldest and fetched it again. Focused cache, engine and resolver ECS suites passed 2, 8 and 10 tests. |
| DNSSEC daemon matrix | Two independent namespaces each passed 33 paired cases, 40 signed-stale reply observations and four extended controls. Their logs were byte-identical with SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`; neither had an error or `UnexpectedEof` diagnostic. |
| Signed-negative daemon matrix | Two namespaces each matched four replies for NODATA, bad denial, NXDOMAIN and bad NXDOMAIN. Cold peer counts were 9, 11, 9 and 12; later reads sent no new requests. Logs were byte-identical with SHA-256 `c4e0020eb3600c63f586485de8ce7426233bda424b1af93fa0f7d53655511337`. |
| Local verification | Locked offline workspace suites on the same production source passed 461 default and 466 DNSCrypt-enabled tests, zero failures and 11 ignored in each. Current-commit `tdns-resolver` package, strict focused Clippy, formatting and offline evidence verifier (206 comparator tests) passed. API checker matched 287 pairs against 14 pinned upstream files, 146 registrations and 139 primary URLs. The optional client comparison was not supplied. |

The [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50179102609) and [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50179102517) workflows passed at `64ca3e2`. The [DNSCrypt decision workflow](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50179102620) failed before compilation because its scoped admin input digest included the changed daemon `main.rs` and `dns.rs`. A fresh Rust 1.99.1 release-profile capture in disposable copies reproduced all 57 protocol and 18 management site maps and both event digests. Only the workspace digest, management scoped input digest and two management executable digests changed. An independent `--release --check` replay reproduced both sections. The refreshed [decision record](../dnscrypt/decisions.json) is provenance maintenance; it adds no MC/DC credit. CI must pass on the corrected commit before claiming this workflow is green.

## Reproduction

Fetch `dev` and verify the candidate SHA before each group. Run the namespace commands from the [previous integrated rerun](INTEGRATION-2026-12-17-E3C414A.md#reproduction), adding the matched admission test after the ECS daemon matrix:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_cache_admission_001_daemon_evicts_oldest_live_peer_answer -- --exact
cargo +1.99.1 test --locked --offline -p tdns-resolver
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --locked --offline -p tdnsd --test forwarding_config -- -D warnings
python3 -B tools/check_api_plan.py --server .reference/DnsServer
python3 -B tools/reference/verify_evidence.py
```

The source-equivalent pre-commit workspace runs used `cargo +1.99.1 test --workspace --locked --offline` with and without `--features tdnsd/dnscrypt`. To reproduce the decision record correction, run `python3 -B tools/decision-coverage/dnscrypt_freshness_test.py`, a full `RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release` capture, then an independent `--release --check` replay after updating the record.

Q027 remains open for independent adjudication of expired-signature stale service, peer work and retry bounds. Q043 remains open for the unmatched view/source matrix and independent review of its deliberate differences. `S05-CACHE-LIVE-EVICTION` also needs independent review, a maintenance-phase and byte-limit comparison, and dedicated-host performance evidence. All registered deviations remain pending. The rerun does not close integrated S05/S06 acceptance; S07 remains planned.
