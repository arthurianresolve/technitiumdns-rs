# S04 configuration impact

Codex reviewed Q024 revision 2 on 2026-12-16 UTC for the controlled
dispatcher scope. The tested implementation is
`9273f2641e5e594e25d13eb4e5745030f7db5eb6` on Linux x86_64 with Rust 1.99.1
and default features. The Cargo lockfile SHA-256 is
`99ffa34898b2638b92de61341372cbf0867d9e458be783710e0ea2c87c58570f`.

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
pinned app's route decisions. Q024 is resolved for these inputs. The S06
integration owner must repeat the local answer and route checks with native
authority and resolver backends. Any optional S09 preview needs separate
validation before it can draw on this corpus. Reopen this review when the
input corpus, dispatcher ordering or route observation changes.

```sh
cargo +1.99.1 test -p tdns-engine --test forwarding q024 --locked --offline
```
