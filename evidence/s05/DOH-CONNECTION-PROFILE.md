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

## Live cancellation and peer idle close

At `a8413e1b216d5e7ceaaeaad50c0ed4e04705b25d`, the
[physical lifecycle regressions](../../crates/tdns-transport/tests/doh_pool_lifecycle.rs)
exercise the public pool against a controlled TLS/HTTP/2 peer on loopback.
Each endpoint permits one connection and one idle session. Each accepted
connection authenticates the synthetic `localhost` certificate, negotiates
`h2`, and retains the expected loopback client source.

- The cancellation schedule first completes a query and reuses that session.
  The peer receives the complete second POST and holds its response. Dropping
  the caller closes the peer session and returns all managed capacity before
  a recovery lookup opens the second TLS connection. The peer observes exactly
  three distinct questions; it cannot mistake a replay for the recovery query.
- The idle-close schedule completes a query, then the peer sends graceful
  GOAWAY while idle. After that connection terminates, the next query opens a
  second TLS connection. The peer observes exactly two distinct questions.

Both schedules verify the complete successful DNS answer, reject any extra
stream on a closing connection, and observe a 30 ms window with no additional
TCP connection after final pool shutdown. The managed reservation snapshot
must be quiescent after cancellation and final shutdown. The peer accepts a
normal HTTP/2 terminal result or a transport error at shutdown; it never
accepts an additional application request as closure.

Twenty independent executions of the committed two-test binary passed, giving
40 physical lifecycle trials. These assertions cover the transport pool, not
the daemon's separate rule for preserving an admitted resolver worker when a
client disconnects. Pinned-original connection counts, daemon cancellation
and reload races, dedicated-host measurements, integrated source-bound replay
and independent review remain open under `S05-DOH-REUSE`. The
[execution record](doh-pool-lifecycle-a8413e1b.json) retains the source and build
identity and the applicable checks. This adds no performance, MC/DC or slice
acceptance claim.

After reconciliation with `dev`, `e34b5985` again passed all 1,209 workspace
tests, workspace build, all-target Clippy and formatting. The incoming Q046
pair at `2254d3c6` passes its scoped current-source verifier on this merged
tree; all 19 comparator and five verifier regressions pass. The execution
record keeps both tested revisions and their Q046 results separate. The
earlier `a8413e1b` paired reports remain in commit `78fcf87e`.

Reproduce the focused schedules with the locked MSRV runner:

```sh
python3 -B tools/run_workspace_tests.py -- -p tdns-transport --test doh_pool_lifecycle
```
