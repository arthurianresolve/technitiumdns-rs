> Later original-server comparisons and their limits are recorded in the [transport interoperability review](TRANSPORT-INTEROP.md).

# Trusted PROXY ingress

Linux x86_64 socket and process tests on Rust 1.99.1 passed at
`95bc401d07d96b7adde827032e955bac78c0c02a` with the locked default workspace
features.

| Case | Socket observation |
| --- | --- |
| S03-PROXY-001 | One trusted TCP proxy sent v1 and v2 headers carrying synthetic IPv4 and IPv6 clients. Each connection accepted two DNS requests, and the handler observed the advertised client, the actual proxy and the actual listener. V1 UNKNOWN and v2 LOCAL preserved the kernel client address. |
| S03-PROXY-002 | TCP rejected an untrusted kernel source, bare DNS, an invalid v1 address family, invalid v1 port and terminator, an overlength v1 line, the wrong v2 transport, malformed TLV data, an oversized v2 header and an incomplete header before any of those requests reached the handler. |
| S03-PROXY-003 | An allowed UDP proxy sent one v2 header per datagram using IPv4, IPv6 and LOCAL. The handler observed three valid requests and the immediate proxy received plain DNS replies from the bound socket. The untrusted sender, bare DNS, v1, mismatched v2 transport, truncated IPv6 address, malformed TLV, oversized payload and truncated header produced no handler entries. |
| S03-PROXY-004 | The daemon accepted both dedicated listener flags, emitted readiness for both, and returned the same REFUSED DNS bytes over UDP and framed TCP. Missing trust or missing listener configuration failed before readiness. |

The endpoints are opt-in. The initial allowlist holds exact kernel peer IPs.
For both transports the kernel peer determines admission and the forwarded
client reaches policy only after trust and wire validation. UDP sends the reply
to the kernel peer. The header parser caps v1 at 107 bytes and v2 at 256 bytes
including the fixed prefix. It validates TLV framing and disregards TLV
contents. v2 LOCAL skips the supplied body and keeps the kernel identity.
The UDP endpoint accepts the binary format. The pinned original routes datagram
and TCP traffic through the same parser, which can read the v1 signature. This
source-level difference remains unpaired.
[PROXY protocol specification](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt),
[pinned UDP ingress](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L1830-L1842),
[pinned TCP ingress](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2197-L2214)

```sh
cargo +1.99.1 test -p tdns-transport --test proxy --locked --offline
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
```

All 46 workspace tests passed. These tests are separate from the C# reference.
CIDR policy parity, paired original execution and critical decision evidence
remain open. The encrypted socket observations are in [ENCRYPTED.md](ENCRYPTED.md).
