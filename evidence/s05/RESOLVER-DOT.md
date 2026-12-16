# S05-FORWARD-002 authenticated DoT route candidate

The native resolver now sends a framed DNS request over an authenticated
DNS-over-TLS connection. The daemon accepts a named route in the pinned
fixture's `tls://name:port (IP:port)` form when `--forwarding-ca PEM_PATH`
supplies explicit trust anchors. It also accepts a concrete IP target, using
that IP as the certificate name. The CA file is read and validated before the
daemon announces readiness; there is no plain DNS fallback after a TLS
failure. `dnssecValidation: true` remains unsupported and fails startup.
The trust file is a public certificate input, not a private key. The active
trust set stays fixed until restart.

The resolver keys cache entries and in-flight work by the peer address,
transport, canonical TLS name and SHA-256 digest of the configured CA PEM, in
addition to the private route namespace. This separates answers obtained
under different certificate policies even when every other route field
matches. The strict trust requirement and trust-set partition are recorded
as a potential compatibility deviation in the
[register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).

The disposable daemon test uses a memory-generated certificate for
`peer.lab.example.com` and a loopback DoT peer. The cold query receives its
A answer through the TLS route; a new-ID warm query gets the same answer
without another peer DNS request in a 100 ms observation window. A route
using a wrong certificate name returns SERVFAIL and sends no DNS payload.
The daemon now attaches a fixed EDE 23 diagnostic to EDNS client replies for
typed TLS certificate failures. The DoT daemon regression checks this on a
wrong-name route and checks no OPT for a client without EDNS; the pinned DoT
EDE response has not been captured. See `S05-TLS-CERT-EDE` in the
compatibility deviation register.
A second daemon with a different trusted certificate also returns SERVFAIL
and sends no DNS payload. The resolver test retains one shared cache across
two TLS route objects with the same peer, name and namespace but different
trust roots: the first route's warm answer succeeds, while the other route
must attempt TLS and fail rather than reuse that answer.

These are synthetic Rust candidate checks. They do not measure the pinned
server's DoT certificate policy, source binding, connection reuse, retry,
DNSSEC behavior, EDE, or exact response. The S05-FORWARD-002 matched
reference comparison and Q033 review remain open; the route supports one
target and cannot accept a host without a concrete bootstrap IP.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test dot_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config
```

At local `dev` revision under preparation, the locked offline workspace
test command passed, including one resolver DoT test and six daemon
forwarding-config tests. Strict workspace Clippy passed with warnings denied;
the offline evidence verifier ran 65 tests and passed. The API plan checker
reported 287 method/path pairs and one fallback, with optional upstream and
client source comparisons skipped. These checks do not close Q033.
