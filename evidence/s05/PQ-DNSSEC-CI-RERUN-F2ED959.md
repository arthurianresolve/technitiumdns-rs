# Q044 Resolver CI replay at `f2ed959`

The [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50933554017)
completed successfully on `f2ed9595af75661e1fc5ba13a1f5e5571cb94247` with
Rust 1.99.1. The CI step ran the algorithm-14–19 and advertised-PQ policy
daemon suites twice in isolated loopback-only process runs.

The [42-workload algorithm record](pq-dnssec-algorithms-f2ed959.json) and
[55-scenario policy record](pq-dnssec-policy-f2ed959.json) bind both runs to
the pushed source. Each pair produced identical typed summaries. The policy
scenarios cover forwarding, conditional forwarding, iteration, DoT, hybrid
TLS, capped ECS, ordinary and strict views, and cold/warm cache behavior.

The downloaded CI artifact was source-validated locally. Record SHA-256 values:

- Algorithms: `3b0a786ed75ec11968c700c2d086e485437451310ac13163f57288f2486cffa1`
- Advertised-PQ policy: `7b22c5880bf05dc661f62bf03b463028b45e88d53b84342d9c7932a9c7cfe759`

This rerun refreshes the formal integrated suites after the resolver cache
change. Q044 remains open for external interoperability, algorithm-18
rollover, broader policy transitions, MC/DC and independent review.
