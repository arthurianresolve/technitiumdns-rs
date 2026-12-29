# Hickory resolver policy integration

Base: crates.io `hickory-resolver` **0.26.4**, upstream commit
`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa` (`crates/resolver`). The published
crate SHA-256 is `e847eb9a1b4e6bd038c2ff9400aff8ba02b450baa7f691bc56359c9af0418145`.
The upstream MIT and Apache-2.0 licences, source metadata, edition and MSRV
are retained. The daemon and standalone resolver probe use the workspace's
locked dependency graphs on Rust 1.99.1; the package's original Cargo.lock is
upstream metadata, not the daemon build lockfile.

The local changes expose `ValidationPolicy` through `ResolverBuilder` and
the recursor's `DnssecConfig`, passing it to the existing `DnssecDnsHandle`.
Ordinary any-valid validation remains the default. The project-owned
validator implementation is in the separately vendored `hickory-net`.
No resolver engine or cryptographic primitive is replaced.

Vendoring also exposed an upstream unused-variable warning for builds with
TLS but no HTTP/3. `NameServer::new` now gates its `h3` local with `__h3`,
matching the corresponding field and use.

The [policy candidate record](../../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md)
tracks focused and daemon checks, source provenance and remaining review.
Retire these adapters when an upstream release provides equivalent,
interoperable policy hooks; re-run the recorded default and strict cases.

S05 adds optional `AuthenticatedCache` plumbing to the resolver builder and
recursor configuration. The cache's exact trust-anchor object and policy must
match the validating handle; defaults leave it disabled. Native routes create
separate immutable contexts and share only among their ECS variants.

## Cache ownership reporting

The [Q046 observer](../../evidence/material-improvements/Q046-NATIVE-SOCKETS.md)
samples response-cache capacity and approximate occupancy from both
`Resolver` and `Recursor`. Validating clients also expose the RRset and MTL
cache snapshots. Sampling does not flush pending cache maintenance.


## Reused connections and HTTP/2 body failure

The connection repair branch uses `NetError::can_retry_on_reused_connection`.
A body failure still marks the connection failed, but does not silently replay
a lookup whose HTTP response already began. A later independent lookup can
establish a new connection. Existing stale-session and fresh-failure controls
remain, alongside a regression that fails with the prior repair guard.

Standalone tests bind the adjacent `hickory-net` and `hickory-proto` forks and
the pinned development-only test helper. The TCP pool reuse fixture now uses
typed synthetic A/AAAA answers and observes one connection across both sends;
it no longer requires a public DNS server. The helper is absent from the daemon
normal dependency graph. Its supplier source, local adaptation, rights and
update/retirement route are recorded in `../hickory-net/test-support/README.md`.
