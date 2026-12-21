# Q044 Resolver CI replay at `fd7d9e3`

The GitHub Actions [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50925427549)
completed successfully on `fd7d9e3194835cc928105717084e5a4c2b541a49` with
Rust 1.99.1. All build, test and Clippy profiles passed. The isolated resolver
replays, signed daemon matrix, signed-negative matrix and iterative ECS checks
also passed.

The isolated step `Replay PQ algorithms and hybrid-DoT/ECS advertised-PQ policy
twice` passed both integrated daemon suites twice. The exported
[42-workload algorithm record](pq-dnssec-algorithms-fd7d9e3.json) and
[55-scenario policy record](pq-dnssec-policy-fd7d9e3.json) bind both runs to
this commit, distinct test processes and isolated loopback namespaces. Each
pair produced identical typed summaries. The policy suite includes forwarding,
conditional forwarding, iteration, DoT, hybrid TLS and capped ECS.

The CI artifact was downloaded and both records passed the current-source
offline validators. The algorithm report digest is
`592531791523fc4e5d3f5968d50c898f505a907f8ddfb107a6fed332911856a0`; the
policy report digest is
`87bc7aa0a0497b7e8d452585a5c7e945e4c8379bea7cd6374a67a8d15ab2e249`.

These records refresh the integrated algorithm and policy outcomes after
`999407e`. Q044 remains open for external interoperability, algorithm-18
rollover, broader policy transitions, MC/DC and independent review.
