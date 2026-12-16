# S05 negative cache candidate

The production resolver now admits unsigned A-question NXDOMAIN and NODATA
replies only when one covering SOA appears in Authority, with no answer,
additional record, signature or AD assertion. The cache lifetime is the
smaller of the SOA RR TTL and SOA MINIMUM. This follows
[RFC 2308 sections 3 and 5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5).
The same bounded cache and private view, route, peer, transport and TLS-trust
partitions apply. SERVFAIL and replies without an SOA are not admitted.

A warm reply gets the new transaction ID and a decreasing SOA TTL. EDE
options are retained for EDNS clients and omitted for plain clients. The
first client's ECS option is removed before the warm reply is shaped;
the new client's public prefix and validated cache scope are applied instead.
Only ECS and structurally valid EDE options are admitted on this path.

The synthetic resolver test primes an NXDOMAIN with SOA TTL 4 and MINIMUM 1,
observes a warm NXDOMAIN with TTL 1 and EDE 0 with zero new peer packets,
then receives a new positive A after expiry and one new peer query. A plain
client's warm reply has no OPT. A separate NODATA test primes one public
ECS prefix and reads from another; the warm reply has the second prefix and
scope 0 with zero peer packets. Missing SOA, unrelated SOA, a referral NS,
and a one-byte EDE each cause a new peer request on repeat and do not enter
the cache. The daemon forwarding-route test checks the actual UDP client
path: cold and warm NXDOMAIN retain the SOA, and warm EDE 0 is present with
zero additional peer requests in a 100 ms observation window.

The original [stale capture](RESOLVER-STALE.md) and the
[standalone outcome trial](RESOLVER-SPIKE.md#forwarded-outcome-and-diagnostic-preservation)
show SOA-backed negative caching in the pinned server. These production
candidate checks are synthetic and do not establish matched original-versus-
Rust timing, signed negative answers, DNSSEC proof, stale negative serving,
or exact EDE text. Q027 and S05 remain open. The conservative refusal to
cache malformed EDE or an unrelated SOA is a potential compatibility
difference recorded in the [register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv);
the pinned server has not been probed with those malformed inputs.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config
```

At the local `dev` revision under preparation, the locked offline workspace
tests passed, including both negative-cache resolver tests and all seven
forwarding-config process tests. Strict workspace Clippy passed with warnings
denied. The offline evidence verifier ran 65 tests and passed. The API plan
checker reported 287 method/path pairs and one fallback, with optional
client and upstream source comparisons skipped. These checks do not close Q027.
