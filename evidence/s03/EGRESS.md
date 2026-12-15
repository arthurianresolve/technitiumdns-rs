> The Rust-only submission is superseded for Q031 closure by the [paired egress review](EGRESS-PAIRED.md).

# Q031 outbound source selection

The transport adapter was verified at
`c2fcec8d8a341094f50589dd8fe380eff159c9dd` on Linux x86_64 with Rust 1.99.1
using the locked default workspace features. The isolated run is measured Rust
transport evidence. Q031 remains open for comparison with the pinned C#
implementation and later S05 and S09 integration.

| Case | Peer-observed result |
| --- | --- |
| S03-EGRESS-001 | In both families, the first UDP, TCP and DoT requests arrived from A. After choosing B, subsequent requests on the original TCP and authenticated DoT connections still arrived on their original source address and connection ID. New UDP, TCP and DoT sockets arrived from B. Each TCP and DoT connection identity was recorded at accept and correlated with the DNS request. |
| S03-EGRESS-002 | After removing B, each explicit socket bind failed with `AddrNotAvailable`. The requests with source preference unset arrived from A. Restoring B put each new transport back on B. A fresh Rust test process reopened the same inbound address and again reached the peer from B. The fixed inbound listener and peer exchanged real messages before and after the changes within each running process. |
| Negative control | The comparison rejected a copied trace that replaced B with A on fresh IPv4 TCP while the configured expectation remained B. |

The peer recorded 34 DNS questions and 20 accepted connections across two
kernel network namespaces connected by a veth pair. The record covers 17
questions for each address family. Test addresses are exclusively documentation
prefixes. The Python peer saw the source, source port, protocol, connection ID,
monotonic event time and DNS question identifier independently of the Rust
source configuration. The [machine-readable comparison](egress-comparison.json)
contains reviewed aggregate observations. Raw records and the failed first
attempt are retained under the ignored `.reference/egress-runs`. The first
attempt failed authenticated TLS because the generated self-signed certificate
carried a CA constraint. The rerun gave the lab certificate an explicit
end-entity constraint and server authentication usage. The keys were temporary.
The successful `peer.jsonl` SHA-256 is
`82ef14271a6f0f719984744edbb4e2ad4f39d95fb8d52bd9404739a862cdd2ea`.

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test egress
tools/transport/check_egress.sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
```

The standard suite passed 47 tests, and runs without creating lab namespaces.
The lab script runs the ignored network test in two fresh client processes
against an independently started peer using unprivileged user and network
namespaces. It requires `ip`, `unshare`, `nsenter`, OpenSSL, Python 3 and
cached Cargo dependencies. It does not install packages or modify host routes
or TLS trust.

The current adapter takes one already-selected source address per family and
opens connected sockets under a deadline. An explicit bind failure is surfaced
to the caller. Loopback uses kernel routing, as in the pinned source. The
original implementation also resolves configured networks to live interface
addresses, can select from several matches and can pool UDP sockets. Those
policies and persistence are outside the measured adapter scope. The lab
reapplies B when restarting the test process. It does not exercise the planned
settings API or an actual persistent resolver pool.
[Pinned source setting and UDP pool update](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs#L443-L530),
[pinned TCP source and connection reuse](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/TcpClientConnection.cs#L136-L185)
