# S03-UDP-DEST-001 · Wildcard UDP destination identity

The pinned C# server and the Linux Rust daemon preserved the query destination as the reply source for wildcard IPv4, concrete IPv4 and IPv6 loopback. On link-local IPv6 only Rust preserved the scoped address and listening port. The independent audit approved this scoped compatibility improvement; [its disposition](Q045-DEVIATION-DISPOSITION-REVIEW.md) is recorded separately. Q045 remains open for measured structural coverage and S03 acceptance. The later two-interface pinned-original comparison is in [the paired report](multi-interface-udp/paired-interface-report.json), including the IPv6 source-address variation. [Original observations](q045/wildcard-udp-reference.json) · [Rust observations](q045/wildcard-udp-rust.json) · [Deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)

| Query destination | C# reply source | Rust reply source |
| --- | --- | --- |
| `127.0.0.2:54053`, `127.0.0.3:54053` on a wildcard IPv4 socket | Each queried endpoint | Each queried endpoint |
| `127.0.0.2:54053` on a concrete socket | Queried endpoint | Queried endpoint |
| `[::1]:54053` on a wildcard IPv6 socket | Queried endpoint | Queried endpoint |
| `[fe80::53%1]:54053` on the same IPv6 socket | `[::1]:60439` and `[::1]:39489` | `[fe80::53%1]:54053` both times |

Each server used three bind configurations in each of two fresh loopback-only namespaces. Each configuration ran in its own process. An unconnected UDP client sent two distinct A questions to the same listening port. The controlled peer held the first query, answered the second, and released the first only after the client received the second reply. Each server returned 12 scheduled answers across both repetitions with byte-identical DNS messages across implementations. IDs arrived in order 101, 100. Each cold query reached the peer once. The observer saw no extra replies or peer traffic during its 150 ms drain window. These are counts at the client and peer sockets. Server-internal statistics were not sampled.

The C# observer read the local endpoint from the incoming request metadata and returned Allow. For the link-local query it saw `[fe80::53]:54053`. The server log recorded an invalid-argument error while binding that unscoped address. The client received a valid DNS answer from an ephemeral loopback endpoint. Rust selected the policy group keyed by the exact destination, scope and port. Sending the first name to the second destination after priming produced NXDOMAIN, confirming that the listener identity affected policy even on a warm name. [Pinned receive and source socket code](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L1847-L1970) · [Rust UDP implementation](../../crates/tdns-transport/src/udp_destination.rs)

Both servers shut down successfully and released UDP and TCP for rebinding. With the wildcard UDP port already occupied, the original's `StartAsync(true)` reported AddressAlreadyInUse and the Rust daemon reported the same OS error. The reference wrapper maps this exception to exit 2. The Rust CLI exited 1. The earlier Linux ingress tests also cover IPv4-mapped clients on dual-stack sockets. The runtime comparison here covered single-family IPv4 and IPv6 clients. [Ingress regressions](../../crates/tdns-transport/tests/ingress.rs)

## Reproduction

The capture used the S00-pinned DnsServer at `9c16176`, TechnitiumLibrary at `e977ca5`, .NET SDK 10.0.405 and runtime 10.0.16. The probe checked the core and five library DLLs against the S00 build manifest. The Rust binary was built at `256c287` with Rust 1.99.1 and locked offline release dependencies. The records retain process IDs, binary identities and per-reply wire digests. The comparator checks the original against its frozen observations and allows the recorded link-local endpoint difference. [Capture script](../../tools/reference/capture_wildcard_udp.sh) · [Comparator](../../tools/reference/compare_wildcard_udp.py)

```sh
bash tools/reference/capture_wildcard_udp.sh
python3 -B -m unittest discover -s tools/reference -p 'test_wildcard_udp.py'
```

Set `TDNS_REFERENCE_ROOT` to an existing project-owned reference directory when using a separate worktree. The live capture requires Linux user and network namespaces and iproute2. It writes raw observations under the ignored `.reference/` directory. The offline checks use the committed synthetic summaries. Independent review of the deviation and the S03 decision coverage inventory remains open.

The [current-source follow-up](FOLLOWUP-2026-12-22.md) repeated the paired
capture on `09c84d3` and records the unchanged link-local difference, source
binding and pending review.
