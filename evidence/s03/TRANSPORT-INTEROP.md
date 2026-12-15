# Encrypted DNS and trusted PROXY interoperability

Codex reviewed the paired sockets at
`08144c8abac06f562353af8cad18f1c0c72a5cda` on Linux x86_64 using Rust 1.99.1.
Two fresh original server processes and one Rust daemon ran in separate
loopback-only network namespaces. The reference loaded the reviewed S00
DnsServerCore and TechnitiumLibrary.Net binaries. The runtime was .NET 10.0.16
with MsQuic 2.6.3, which was extracted from the Microsoft Debian 13 package into
the ignored development directory. The package digest was
`ec8fbb2509a751d2608f2262e3be78b52139767b35c3cf6a6ce0d08d55de6f60`.
The original test assembly checked both pinned DLL digests before listener
startup and excluded Microsoft.Bcl.Cryptography from its runtime graph.
[Microsoft QUIC platform dependencies](https://learn.microsoft.com/en-us/dotnet/fundamentals/networking/quic/quic-overview),
[Microsoft Debian package source](https://packages.microsoft.com/debian/13/prod/pool/main/libm/libmsquic/)

| Transport | Paired observation |
| --- | --- |
| DoT | The same client sent two framed queries over one authenticated TLS session per daemon. The client offered no ALPN. Both DNS replies matched byte for byte. |
| DoH2 and DoH3 | Each accepted wire-format GET and POST, negotiated the requested HTTP version, returned the DNS message media type and matched the original DNS bytes. The original REFUSED replies omitted Cache-Control. Rust included `no-store` on all four exchanges to make the non-cacheable policy explicit. |
| DoQ | The client negotiated `doq`, sent zero-ID queries on two separate streams of one connection and observed one exact response followed by EOF on each. |
| Trusted PROXY | Both daemons accepted IPv4 TCP v1, TCP v2, UDP v2 and UDP v2 LOCAL. A deny for 127.0.0.2 took precedence over an allow for 127.0.0.0/24 on both listeners. An allowed UDP sender at 127.0.0.3 received a reply. Five positive replies matched byte for byte. The TCP negative closed before returning bytes and the UDP negative was silent within the 300 ms observation window. |
| Legacy PROXY v1 over UDP | The original accepted the TCP-shaped v1 text header on a datagram. Rust requires v2 on its explicit UDP PROXY listener, following the protocol's binary datagram format. The Rust probe recorded no reply within 300 ms. |

The HTTP cache header and the v1-over-UDP response are explicit compatibility
differences with checkable regression assertions. The transport policy accepts
ordered IPv4 and IPv6 CIDR rules on the kernel peer. Unit tests cover the
first-match order, unmatched denial, mapped IPv4 normalization and the 255-rule
limit. The peer comparison exercised IPv4 policy and DNS REFUSED responses.
Positive authority and resolver paths remain due in the later slices.
[PROXY protocol specification](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)

Run `tools/reference/capture_transport.sh` after the S00 reference build.
It verifies the MsQuic package digest and stages the library for the development
client and original server. Rust builds and daemon execution use no test
library override. The [machine-readable comparison](transport-interop.json)
contains reviewed reply hashes, protocol fields and bounded silence outcomes.
Raw captures remain outside Git. Separate Rust tests at
`4181ecdf07c4bb2299b268e38752db80ee9a5931` also show that an HTTP/3 lookup
past complete body receipt is released by its configured request deadline after
the response stream resets, and the same connection can answer a later query.
Immediate cancellation of that HTTP/3 stream remains unverified.
