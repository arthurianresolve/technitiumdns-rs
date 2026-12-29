# TLS first-flight policy dependency

`S03-PQ-TLS-006` remains open. The [crates.io index](https://index.crates.io/ru/st/rustls)
on 29 December 2026 still listed [0.23.49](https://github.com/rustls/rustls/releases/tag/v/0.23.49)
as the latest stable release, matching the workspace lockfile. The newer
`0.24.0-dev.4` is a prerelease. The installed crate records
upstream commit `b2228364e2f5165f81be82d9d1e8f871a22cf190`.

Its [server group selection](https://github.com/rustls/rustls/blob/b2228364e2f5165f81be82d9d1e8f871a22cf190/rustls/src/server/hs.rs#L646-L669)
ranks mutually supported groups by `NamedGroup::rank()`. P-384 outranks X25519
regardless of provider list order. Its TLS 1.3 server requests the selected
group when the client has not supplied that share. Reordering the provider
therefore cannot remove the observed retry while keeping P-384 available.
`ignore_client_order` controls cipher suites, not this group selection.
The new client-side `kx_selector` in 0.23.49 does not control server selection.

Upstream main at
[`e3b09eeb8ad93913901d20fca08884685a5b364f`](https://github.com/rustls/rustls/tree/e3b09eeb8ad93913901d20fca08884685a5b364f)
has a [server `KeyExchangeSelector`](https://github.com/rustls/rustls/blob/e3b09eeb8ad93913901d20fca08884685a5b364f/rustls/src/server/config.rs)
and `OfferedKxGroup::has_key_share`. Its [handshake path](https://github.com/rustls/rustls/blob/e3b09eeb8ad93913901d20fca08884685a5b364f/rustls/src/server/hs.rs)
calls the configured selector after filtering usable offered groups. This is
relevant upstream support, but it is absent from the latest stable release.
Availability was checked through the GitHub release list and exact source
files; no upstream issue, message or pull request was created.

The adoption condition is a supported upstream release exposing a server
policy that can use the offered classical share while retaining P-384 fallback.
Qualify its MSRV, dependency changes and security fixes before migration.
Keep default hybrid preference and required-hybrid refusal intact; explicitly
review selection when hybrid is advertised without an initial share. Repeat
both listeners, TLS 1.2/1.3 P-384-only, mixed classical, X25519-only, hybrid-only,
required-hybrid classical rejection, certificate checks and early-dispatch
controls against the pinned original. Resumption and QUIC need separate checks
if their configuration paths change.

The existing regression
`tls::tests::s03_pq_tls_006_default_classical_handshake_flights` observes the
retry and verifies P-384-only compatibility for both `dot` and `h2` ALPN. Cases
002/003 separately check default hybrid/classical interoperability and required
hybrid refusal. These are configuration-level TLS exchanges; they do not
replace the [pinned socket comparison](../../technitiumdns-rs/Technitium-Rust-TLS-PQ.md#p-384-listener-compatibility).
Retain those historical observations. No TLS policy or cryptographic
implementation changed in this assessment, and no new MC/DC credit is claimed.
