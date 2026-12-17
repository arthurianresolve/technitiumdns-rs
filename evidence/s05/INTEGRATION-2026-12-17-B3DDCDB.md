# S05/S06 integrated candidate rerun at `b3ddcdb`

17 December 2026. Local `dev` at `b3ddcdbf459fa2fca3168e1f1e32a0b0a3fa2324` follows the [earlier `dbb545c` rerun](INTEGRATION-2026-12-17-DBB545C.md). Fetched `origin/plan` remained `d03cbadf3945341dbd0dcaab774b377c88fa23fb`. This rerun checks the current production binaries and the new [Q043 concurrent broad-first ECS record](ECS-CACHE-REVIEW.md). It does not replace independent original captures or grant S05/S06 acceptance.

Rust was `rustc 1.99.1 (58cf8f9c3 2026-10-13)` on Linux x86-64. The workspace lockfile SHA-256 was `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`; the standalone resolver trial lockfile was `8e7ffad949c886679defe717b87f24e0e645e61fff8945a1f09c73a405a977b2`. The default daemon SHA-256 was `c73e5f513813f2212ad46c5091b3f15ae1be7223d6e3622190f1f6033c0cadb6`; the fixture-root daemon was `1d7ca096fc7091305d3bd2510076131303292eb2fb90f775d201f418f071665c`. Both are byte-identical to the earlier `dbb545c` binaries. The validation peer after the fixture correction was `e2995045809acf7957b0575382c73141bbf76ba958f99be2559c834853cbf09d`.

The native, authority, decoder and independent-child passes ran on the preceding `7cf6579` checkout. Commit `b3ddcdb` changed only the development-only encrypted peer's end-of-stream handling, leaving both production daemon binaries unchanged. The full DNSSEC matrix was then repeated twice at clean `b3ddcdb` in separate user/network namespaces. The signed-negative passes used the same corrected peer source before it was committed. All network fixtures used isolated loopback peers; raw logs and disposable certificates remain outside Git.

| Check | Observation |
| --- | --- |
| Native resolver/authority replay | Two internal passes matched forwarding, private views, local answers, direct referrals, eight admission outcomes, 80 cold/warm pairs and encrypted-route controls. |
| Zone publication replay | Two passes matched 23 publication snapshots and 126 UDP replies across seven delegation cases. |
| Decoder replay | Two passes matched eight original layouts and 22 Rust work traces; three incomplete traces rejected. |
| Independent signed child | Two namespaces each passed Ed25519 and ECDSA P-384 signed, wrong-DS, disabled-validation and altered-signature controls. The optional ignored environment used dnspython 2.9.2 and cryptography 51.0.1. |
| Q043 daemon matrix | All 43 forwarding-config tests passed, including concurrent broad-first dual-entry selection. The pinned original selected `/16`; Rust selected the eligible `/24` and sent no third peer request. |
| DNSSEC daemon matrix | Two clean `b3ddcdb` namespace runs each passed 33 paired cases, 40 signed-stale reply observations and four extended controls. Their ignored logs have identical SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`; neither has an error or `UnexpectedEof` line. |
| Signed-negative daemon matrix | Two namespaces each matched four replies for NODATA, bad denial, NXDOMAIN and bad NXDOMAIN. Cold peer counts were 9, 11, 9 and 12; later reads sent no new requests. |
| Local checks | `tdns-resolver` tests, development-peer boundary/truncation test, strict standalone Clippy, formatting, offline evidence verifier and API plan checker passed. API checker found 287 pairs; optional client and original-server source comparisons were not supplied. |

The first full DNSSEC rerun passed its packet comparisons but the old development DoT peer printed `UnexpectedEof` after each completed TLS session: its frame reader treated a peer TCP close without `close_notify` as a truncated DNS frame. The [fixture correction](../../tools/resolver-spike/src/encrypted_peer.rs) accepts that error only while reading the first byte of a new DNS frame. A partial length or payload still fails. Its focused boundary/truncation test passed; ten DoT mode cases then passed without the diagnostic. The two complete post-correction DNSSEC runs above preserved that result. This was a fixture shutdown error, not evidence of a changed DNS answer or production daemon defect.

## Reproduction

Fetch `dev` before each test group. The [previous rerun](INTEGRATION-2026-12-17-DBB545C.md#reproduction) gives the complete namespace and build commands. This increment additionally ran:

```sh
cargo +1.99.1 test --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation tls_close_at_frame_boundary_does_not_hide_truncation
cargo +1.99.1 clippy --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation --all-targets -- -D warnings
cargo +1.99.1 test --locked -p tdnsd --test forwarding_config
cargo +1.99.1 test --locked --offline -p tdns-resolver
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
```

The reference/daemon comparator, local tests and current binary identity do not approve the 39 compatibility differences. Q027 still needs independent review of expired-signature stale service, peer work and retry bounds. Q043 still needs individual deviation review and the remaining matched view/source matrix. Integrated S05/S06 acceptance is open; S07 remains planned.
