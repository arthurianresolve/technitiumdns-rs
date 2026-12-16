# S04 configuration impact

The Rust dispatcher replay for `S04-IMPACT-001` and `S04-IMPACT-002` runs
the same seven rows against each synthetic snapshot. Five execute through the
dispatcher. Two stay unknown because a client or listener is missing. The
executed rows include overlapping IPv4 groups, a local record, and a
group-specific Adblock feed. The feed snapshots pass through the Rust parser
and durable cache. The test publishes a single added exception only for the
affected group.

Two loopback UDP peers provide a route observation independent of the client
reply. Both peers return the same answer bytes for the route query. For a
resolved query the test observes the receiving socket and query name. For
locally answered and blocked queries it checks a bounded 50 ms window after
the reply. A blocked list reply also has NXDOMAIN and a source report naming
the group, list and exact domain. An allowed reply has the peer's address
and no blocked EDE.

| Comparison | Changed rows | Unchanged | Unknown | Route changes | Answer changes | Newly allowed | Newly blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline replay | 0 | 5 | 2 | 0 | 0 | 0 | 0 |
| Change one forwarder route | 1 | 4 | 2 | 1 | 0 | 0 | 0 |
| Change one local answer | 1 | 4 | 2 | 0 | 1 | 0 | 0 |
| Add one list exception | 1 | 4 | 2 | 1 | 1 | 1 | 0 |
| Compare the list edit in reverse | 1 | 4 | 2 | 1 | 1 | 0 | 1 |

The list edit lets the affected query reach the peer. The narrower group's
query stays blocked. The comparator retains the route, answer and filtering
changes together and counts the affected row once. The control restores the
original peer in the route-only variant while keeping the observed answer
bytes. The comparison detects the suppressed route change.

This is the controlled dispatcher comparison. The
[original route fixture](ADVANCED-FORWARDING.md) independently covers the
pinned app's route decisions. The integrated S06 replay will repeat the local
answer and route checks with native authority and resolver backends.

```sh
cargo +1.99.1 test -p tdns-engine --test forwarding q024 --locked --offline
```
