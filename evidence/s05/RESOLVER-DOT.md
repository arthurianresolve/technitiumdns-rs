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

## Pinned outbound DoT observation

The [isolated reference runner](../../tools/reference/ResolverViews/ResolverDotForwarding.cs)
uses the original Advanced Forwarding app and DnsServer at the pinned source
revisions. Its [two inputs](resolver-dot-forwarding-inputs.json) select a
loopback `tls://` peer with a disposable certificate trusted only in the
reference process. The valid-name peer answered one framed A query; the
second client query was a warm hit. The wrong-name peer accepted a TLS
connection but received zero DNS payloads. Both client queries returned
SERVFAIL with EDE 0 carrying the original certificate-name error text and
EDE 13 naming the question. These are measured zero DNS requests, supported
by the valid peer control and the TLS connection observer.

The [normalized report](resolver-dot-forwarding-reference.json) compares two
captures per input in four independent .NET processes per run. Run directories
`run.CzOJXB` and `run.qeDiTb` produced identical normalized SHA-256
`4167c72620ff0ebb516c6af2b01c002f150fdec302fa5ca0c17b029fd4992a6e`.
The comparator checks the loaded assembly digests, selected routes, framed
DNS peer wire, client wire and EDE order and rejects eight negative controls.
The peer's variable transaction ID is masked only in the normalized peer
wire after verifying that request and response IDs match; raw observations
remain in ignored `.reference/` directories. The input and report have
ordered group digest
`d7d50e1e0557e8abb47832e55dcb362d0a8fd3917a1144e3b34bee57701e5399`.
An initial run `run.qJFGsi` failed when the new observer canceled a pending
TLS read during shutdown. Its failed raw observation is retained outside Git;
the runner now handles that cancellation explicitly.

## Pinned default-trust source check

At TechnitiumLibrary commit `e977ca5c56e0eda080b17fcd6eb4291c108be7db`,
[`TlsClientConnection.GetNetworkStreamAsync`](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/TlsClientConnection.cs#L46-L56)
constructs `SslStream` without a validation callback and authenticates with
`TargetHost = _server.Host`. The pinned source file has SHA-256
`e3a07da99d2a13ae8ec03b55341526a490d9a84351e034eedf952876e2238fa1`.
Thus this original path delegates certificate-chain trust to the .NET process
defaults while checking the configured name. The synthetic capture above set
`SSL_CERT_FILE` only inside the reference process. The contents of a deployment's
default trust store and a publicly trusted peer were not measured.

The disposable daemon test uses a memory-generated certificate for
`peer.lab.example.com` and a loopback DoT peer. The cold query receives its
A answer through the TLS route; a new-ID warm query gets the same answer
without another peer DNS request in a 100 ms observation window. A route
using a wrong certificate name returns SERVFAIL and sends no DNS payload.
The daemon now attaches a fixed EDE 23 diagnostic to EDNS client replies for
typed TLS certificate failures. The DoT daemon regression checks this on a
wrong-name route and checks no OPT for a client without EDNS. The pinned
wrong-name result instead carried EDE 0 and 13. See `S05-TLS-CERT-EDE` in the
compatibility deviation register.
A second daemon with a different trusted certificate also returns SERVFAIL
and sends no DNS payload. The resolver test retains one shared cache across
two TLS route objects with the same peer, name and namespace but different
trust roots: the first route's warm answer succeeds, while the other route
must attempt TLS and fail rather than reuse that answer.

The [matched-input daemon replay](../../crates/tdnsd/tests/forwarding_config.rs)
uses the pinned query name, IDs and EDNS size. Its valid cold and warm client
wire bytes match the pinned report exactly, with one upstream DNS query and
zero warm peer queries. The wrong-name route matches SERVFAIL, flags and zero
peer DNS requests; the fixed EDE 23 differs intentionally from the pinned
EDE 0 and 13. The other Rust checks below are synthetic. Default trust-chain
acceptance on a deployment host, source binding, connection reuse, retry,
DNSSEC behavior and
additional transport variation remain unmeasured. Q033 review remains open;
the route supports one target and requires a concrete bootstrap IP.

Reproduce the isolated reference capture and offline verification:

```sh
bash tools/reference/capture_resolver_views.sh --dot-forwarding
python3 -B tools/reference/verify_evidence.py
```

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test dot_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_dot_replays_pinned_reference
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_named_tls_route_authenticates_and_keeps_warm_answer_private
```

These checks do not close Q033.
