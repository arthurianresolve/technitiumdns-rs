# S05-FORWARD-002 direct TCP peer boundary

The project-owned resolver now supports a direct DNS-over-TCP peer through
`PeerForwarder::with_protocol(PeerProtocol::Tcp)`. This is distinct from the
UDP truncation fallback: the query starts on TCP with a two-byte length
prefix, uses the configured outbound source, and remains under the same
worker deadline, cache namespace and unsigned A admission rules. A response
with the wrong ID, question or a TC flag is rejected before client shaping
or cache insertion.

The controlled loopback test
`s05_forward_002_direct_tcp_frames_query_and_caches_new_id_reply` observed
the framed query and matching ID at a disposable TCP peer. The peer returned
one A record with TTL 60. The first client received that answer, and a
new-ID warm client received it from cache without a second TCP connection
through a 50 ms observer window. The existing UDP TC fallback tests still
cover malformed length, wrong ID and a still-truncated TCP response using
the same bounded exchange function.

`PeerForwarder::for_peer` shares the global cache, worker and waiter limits
with a selected route peer. Both the peer address and transport are part of
the cache and in-flight work keys. A controlled two-peer test reused the
same namespace and name, obtained different cold answers from each peer,
then observed the correct warm answer from each without new peer packets.
Route and policy namespaces remain additional isolation boundaries.

The daemon's synthetic forwarding-config test selects a TCP route over a
default UDP peer, observes the framed exchange and warm answer at that TCP
peer, sees no request at the default UDP peer, then verifies that an unmatched
name reaches the default UDP peer. This is Rust candidate evidence. The pinned
original direct TCP route has not yet been matched to this daemon scenario.
Q033 and S05 remain open.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test direct_tcp
cargo +1.99.1 test --locked --offline -p tdns-resolver --test tcp_fallback
```
