# S03 critical release source review in progress

The [source-range map](release-scope-candidates-a7dd593.json) expands the
default-feature, optimized nightly `tdnsd` mapping from file totals to 188
scope memberships at 185 distinct Rust line and column locations. The
[generator](../../tools/decision-coverage/s03_release_scope_map.py) verifies
the measured binary and runtime crate tree, selects explicit source ranges,
and records each mapped line, column, nearest function and source text. The
three repeated locations are `ingress.rs:179:35` in `S03-UDP` and
`S03-UDP-DEST`, and both conditions on `tls.rs:77` in `S03-EARLY` and
`S03-TLS-POLICY`. They must be counted once in a reconciled denominator.
The [source-only obligation review](SOURCE-ONLY-OBLIGATIONS.md) records
unmapped UDP destination and native TLS setup decisions explicitly. The map
now carries the native TLS route-mode predicate and `Result` propagation as
two source-only obligations with zero emitted branch records.

| Scope | Mapped source-range candidates | Source responsibility reviewed | Remaining classification and isolation |
| --- | ---: | --- | --- |
| `S03-RECURSE` | 15 | `Dispatcher::dispatch` and `route` permission and referral gates; daemon default-loopback and client-policy selection | Only the two `route` refusal conditions have eligible test-build pairs. Referral, resolver-availability, policy-closure and daemon selection sites remain unpaired. Reconcile `LookupResult` arms and `?` exits. |
| `S03-UDP` | 25 | `Datagram` UDP encoding, truncation and public-output checks; dispatcher UDP path; UDP ingress admission and reply send | Two glue-retry conditions have eligible test-build pairs. Reconcile `encode_exact` and response-error matches, EDNS removal, `?` exits, transport match arms and ingress cancellation. |
| `S03-UDP-DEST` | 13 | All ten Linux `udp_destination.rs` branch locations plus ingress invalid-data handling and IPv4-mapped peer canonicalization | `Destination::new` and `send` have eligible test-build pairs. A separate single-receive release-profile harness supplies isolated `receive` and truncation pairs, without daemon credit. The other mapped outcomes remain open. Reconcile packet-info family matches, peer and control-message patterns, `?` exits and send-family selection. [Detailed UDP inventory](UDP-DEST-SITE-INVENTORY.md) |
| `S03-EGRESS` | 59 | Source validation, address-family binding, deadline, DoT/DoH pool checkout and reuse, resolver encrypted route selection, daemon source configuration | One deadline pair and ten [source-validation condition pairs](EGRESS-SOURCE-PAIR-REVIEW.md) have release-profile harness evidence. Source rotation, reusable connection identity, rejected explicit bind, address family, pool freshness, cancellation and replacement need attributed pairs. Reconcile `Option`/`Result` exits and `tokio::select!`. [Deadline review](RELEASE-PAIR-REVIEW.md) |
| `S03-EARLY` | 54 | DoT/DoH2/DoH3/DoQ handshake, stream admission, limits, framing and cancellation paths | One [DoT handshake guard pair](LISTENER-TLS-PAIR-REVIEW.md) is owned here, and two shared listener TLS version pairs cover both operands at `tls.rs:77` in a harness; `S03-TLS-POLICY` owns those two. Other early-data dispatch decisions remain unpaired. `max_early_data_size = 0` and `send_half_rtt_data = false` are fixed policy assignments. Reconcile `tokio::select!`, QUIC stream results and cancellation paths with the no-early-dispatch functional cases. |
| `S03-TLS-POLICY` | 22 | Transport provider and digest, listener TLS versions, DoT/DoH trust, DoQ trust, native resolver client configuration, forwarding selection and daemon CLI/settings | Five release-profile harness pairs cover the provider, client TLS version, digest and both listener version operands. Other mapped policy and route-type sites remain unpaired. `Backend::build`'s `matches!(target.mode, Mode::Tls \| Mode::Https).then(...)` at `backend.rs:488` has no emitted branch record and remains a source-only obligation. |

These are **candidate coordinates**, not 185 reviewed condition occurrences.
LLVM's file map merges some instantiations and omits some source decisions;
the nearest-function label is a source-location aid, not a proof of compiled
symbol identity. The selected ranges also need bidirectional reconciliation
with shared helpers and configurations outside default Linux features. The
stable Rust 1.99.1 release export emitted no branch records, and the nightly
`--help` profile executed no DNS service path. The twenty-five unique eligible pairs come
from separate test or release-profile harness builds, not the measured
`tdnsd` binary. The [critical status](critical-coverage-status.json) keeps
the release denominator and percentage **unmeasured** until every mapped
and source-only site is classified, isolated where feasible and independently
reviewed. A reviewed infeasibility gap earns no condition-pair credit.
