# Current-source forwarding reload regressions

At candidate `08d85b1866cbae9d9a79030115fa780aed112700`, the locked Rust 1.99.1
real-daemon test binary passed all six `S05-MULTI-CAP` forwarding reload
regressions. Build and test-binary identities are in
[`build-environment.json`](build-environment.json).

Two new tests exercise encrypted route replacement:

- The DoH/2 test starts a synthetic certificate-authenticated peer, routes the
  exact query to it, publishes generation 2 with the same query routed to UDP,
  then verifies that the UDP peer answers and the retired DoH/2 peer count does
  not increase.
- The DoQ test runs the same schedule with a synthetic authenticated QUIC peer
  and verifies that the replacement query reaches only the UDP peer.

The four existing tests retain overlapping UDP rules under traffic, in-flight
snapshot retention, certificate-authenticated DoT-to-UDP replacement, and
first-peer creation from an initially disabled resolver. The current test
command is:

```sh
cargo +1.99.1 test --locked -p tdnsd --test forwarding_reload -- --nocapture
```

These are candidate lifecycle observations. The new DoH/2 and DoQ cases do not
compare encrypted reload behavior with the pinned original. Explicit
`dnssecValidation=true`, native authority integration, target-host load,
compiled condition pairs and independent review remain open under Q033/S05.
