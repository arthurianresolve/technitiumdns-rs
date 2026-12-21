# Explicit-peer DoH/2 connection reuse

**Case `S05-FORWARD-003`; candidate evidence only.** The opt-in
`--forwarder-doh-reuse` path maintains an exclusive idle HTTP/2 session for an
explicit HTTPS forwarder. Its key retains the policy view and generations,
source selection, exact peer, URI, TLS name and trust digest. A matched route's
domain component is removed from the pool scope so sequential misses for
different names in the same view can reuse the connection. Other views remain
isolated. The idle pool is capped at 16 sessions, each idle for at most 10
seconds and at most 60 seconds old at checkout.

The daemon regression runs the same three sequential names with the option off
and on. It observes one connection per query with reuse disabled, one connection
across two names within a view with reuse enabled, a separate connection for a
second view, and no peer request for a warm answer. Client IDs and complete A
answers remain correct.

The [locked Rust 1.99.1 Verify run at `1b60960`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50863498108/job/156991262566)
passed the daemon regression for same-view reuse and other-view isolation.
Both trials sent four peer queries, and two subsequent warm queries added no
peer work. The regression also checks for four distinct connections with
reuse disabled and two with it enabled.

A [focused cancellation regression](../../crates/tdns-transport/src/doh_pool.rs)
checks out an idle HTTP/2 session, waits until the peer observes the request,
and cancels while the response is held. It verifies that the peer connection
closes without another request and that the pool has no idle lease to reuse.
This test drives the pool over an in-memory stream. At source commit `cd2bcac`,
the focused cancellation test, the full `tdns-transport` test suite, and the
daemon same-view reuse test passed under Rust 1.99.1. Daemon cancellation and
reconnect tests, a pinned-original connection count, dedicated-host load
measurements, and independent review remain open. Keep reuse opt-in.
