# Explicit-peer DoH/2 connection reuse

**Case `S05-FORWARD-003`; candidate evidence only.** The opt-in
`--forwarder-doh-reuse` path maintains an exclusive idle HTTP/2 session for an
explicit HTTPS forwarder. Its key retains the policy view and generations,
source selection, exact peer, URI, TLS name and trust digest. A matched route's
domain component is removed from the pool scope so sequential misses for
different names in the same view can reuse the connection. Other views remain
isolated. The idle pool is capped at 16 sessions, each idle for at most 10
seconds and at most 60 seconds old.

The daemon regression runs the same three sequential names with the option off
and on. It observes one connection per query with reuse disabled, one connection
across two names within a view with reuse enabled, a separate connection for a
second view, and no peer request for a warm answer. Client IDs and complete A
answers remain correct.

`cargo +1.99.1 test --workspace --locked --offline` passed on the local `dev`
worktree based on `f0151f9`; the workspace was dirty during this run. This is
not a source-bound acceptance record. No paired pinned-original DoH connection
count, dedicated-host load measurement, or disconnect and cancellation race
replay is available. Keep the improvement pending and opt-in until those
comparisons and independent review are complete.
