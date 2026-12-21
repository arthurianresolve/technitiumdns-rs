# Native resolver hybrid TLS policy candidate

Case: `S03-PQ-TLS-005`, carried into S05 forwarding and S06 named routes.
Candidate checks pass; independent compatibility review, release MC/DC and
platform qualification remain open. This record does not accept a slice.

## Original observation

The previous Rust daemon rejected `--tls-require-hybrid --resolver-config` at
argument parsing, including configurations that needed encrypted listeners
alongside native resolution. Reproduced with the retained release binary from
source `94b9116b2b5c2124bf64220b2a00100fdcb84a3c`, SHA-256
`cabca4991db41ad4ae4d3e6fe879291e2b428b963af5bd76854ea9e754682e6f`:

```text
tdnsd: --tls-require-hybrid is unavailable with native resolver configuration
```

Exit status was 2, before opening the synthetic configuration path. That
binary's source binding is retained in the ignored Q044 run
`run-2275019-1797795281018440894/run.json`. No pinned C# hybrid-policy
measurement is available; this is an explicit original-reference evidence gap.

## Intended behavior and implementation

The daemon now passes `TlsKeyExchangePolicy` into
`tdns_resolver::Setup::read_with_tls_policy`. Each default, conditional and
named encrypted backend supplies Hickory's `ResolverBuilder::with_tls_config`
with the selected policy. Required mode offers only X25519MLKEM768 with TLS
1.3, retaining the platform certificate verifier and configured server name.
DoT's existing SNI adapter and DoH's HTTP/2 transport use that configuration.

ECS variants clone the parent route's TLS configuration. They cannot rebuild
with the provider default or silently change policy. Native setup owns its
cache and flights, so another setup's TLS policy cannot share that state.
UDP, TCP, iterative and child-authority transports retain their configured
behavior. The flag also remains effective for listeners and legacy encrypted
forwarders. Native DoQ remains unavailable. Native HTTPS ECS is covered by the [HTTP/2 replay](RESOLVER-DOT-ECS-CANDIDATE.md#capped-ecs-over-http2).

The direct `rustls-platform-verifier` dependency reuses the already locked
package: workspace 0.7.0, standalone probe 0.7.1. No package version changed.
The workspace version declares Rust 1.85 and MIT OR Apache-2.0 licensing;
its default certificate verification is the same backend selected by Hickory.

## Candidate checks

`crates/tdnsd/tests/resolver_tls_policy.rs` runs 30 synthetic process trials
in three tests, with cold and warm queries. It records the actual negotiated
key-exchange group and TLS version at the peer; successful resolution alone
is not the group oracle.

- DoT and DoH default, conditional and named routes accept a hybrid-only
  authenticated TLS 1.3 peer and reject a classical-only peer.
- DoT and DoH ECS variants repeat both outcomes and verify the capped upstream prefix. The HTTP/2 ECS route also exercises default classical TLS, wrong-name and untrusted peers.
- Both transports reject TLS 1.2-only peers in required mode, and accept
  classical TLS 1.3 and TLS 1.2 peers with the provider-default policy.
- Both transports reject a trusted certificate with the wrong name and an
  untrusted certificate with the right name, before any application DNS data.
- The peer observes the configured outbound source. Warm successful queries
  reuse the cached answer without another application request.
- A plain UDP route still answers cold and warm with the hybrid flag enabled.
- `S03-PQ-TLS-004` confirms CLI policy propagation into listener and native
  resolver settings.

Run on Rust 1.99.1 with locked offline dependencies:

```sh
cargo +1.99.1 test -p tdnsd --test resolver_tls_policy --locked --offline
cargo +1.99.1 test -p tdnsd --bin tdnsd --locked --offline s03_pq_tls_004
```

All three integration tests pass. The initial peer teardown treated an abrupt
daemon socket close as an application failure; accepting EOF at teardown fixed
that observer issue. The final DoT and DoH matrices pass on the retained
workspace verifier version.

## Decision inventory and limits

| Decision ID | Site and expression | Current evidence |
| --- | --- | --- |
| S03-PQ-NATIVE-SELECT | `tdnsd::run`: `config.require_hybrid` | Default fallback and required rejection trials; runtime MC/DC mapping unmeasured. |
| S03-PQ-NATIVE-CONFIG | `backend::tls::client_config`: `policy == ProviderDefault` | Both policy outcomes exercised; runtime MC/DC mapping unmeasured. |
| S03-PQ-NATIVE-TRANSPORT | `Backend::build`: `matches!(target.mode, Mode::Tls \| Mode::Https)` | DoT, DoH and UDP cases; exhaustive compiled pattern mapping remains open. |
| S03-PQ-NATIVE-INSTALL | `Backend::build_with_ecs`: `if let Some(tls)` | Default, conditional, named and DoT/DoH ECS outcomes; pattern mapping remains open. |

These functional checks supply no measured structural coverage credit.
Independent comparison/review, non-Linux platform-verifier runs, negotiated
TLS telemetry, certificate rotation and release deployment qualification remain
open. Classical certificates still supply classical authentication.

## Verification state

The working candidate based on `53f6d9e` passed the full locked offline
workspace test suite, workspace Clippy with warnings denied in default and
DNSCrypt builds, standalone validation-probe Clippy, formatting and offline API
plan consistency. The register and adjudication table contain 63 matching
complete entries, all still subject to their own review status. Cargo.lock
SHA-256 is `5d1387d1752b339496add7d342f458390e0faa3bf2633956cdc6c3f1d730e539`.
The global evidence verifier correctly rejected uncommitted crate sources;
its source-bound S05 replays require a committed candidate before refresh.

Current committed verification and refreshed S05 replays are recorded in
[NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md](NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md).
