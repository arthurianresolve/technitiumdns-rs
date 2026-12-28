# S06 destination scoped views candidate check

**Candidate:** `b683af56` (`Add destination-scoped authority views`), based on `924f0740`.

This candidate adds optional destination prefixes to authority views. Selection is deterministic: the longest matching destination prefix wins first, followed by the longest matching client prefix. A view with no destination list applies to any destination. Equal selector pairs are rejected before publication. If the ingress destination is unavailable, destination-scoped views do not match, including explicit `/0` selectors. A selected view remains a complete namespace and cannot fall back to default authoritative data.

## Runtime regressions

On Linux x86-64 with Rust 1.99.1, the following locked checks passed:

- `cargo +1.99.1 test --locked -p tdns-authority --test views` — 4 passed.
- `cargo +1.99.1 test --locked -p tdns-transport --test encrypted doq_wildcard_listener_reports_each_connection_destination -- --exact` — 1 passed.
- `cargo +1.99.1 test --locked -p tdnsd --test authority s06_local_001_authority_views_select_by_wildcard_udp_destination -- --exact` — 1 passed.
- `cargo +1.99.1 fmt --all -- --check` and `git diff --check` passed.

The authority tests cover IPv4 and IPv6 destination prefixes, client and destination precedence, reversed declaration order, mapped addresses, ambiguous selectors, unknown destination behavior, and destination changes in previews. The daemon test sends to two addresses on one wildcard UDP listener and checks the chosen answer and response source. The transport test verifies per-connection destination preservation on wildcard QUIC ingress.

The first QUIC regression attempt exposed the listener's prior wildcard-bind rejection. After enabling wildcard binding with per-connection destination reporting, a second attempt caught a test fixture using a nonzero DNS message ID, which DoQ rejects by protocol. The corrected final run above passed.

## Limits and disposition

These are Rust candidate regressions only. No pinned-original comparison was run, so they establish neither upstream compatibility nor superiority. Independent review, the integrated resolver and authority reruns, remaining Q048 checks, and S06 acceptance remain open. The matrix therefore makes no green superiority claim.
