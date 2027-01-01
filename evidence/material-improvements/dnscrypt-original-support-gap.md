# Pinned-original DNSCrypt support gap

Case: `S01-RESOURCE-DNSCRYPT-LIFECYCLE`.

The Q046 original captures use DnsServer commit
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary commit
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`. A case-insensitive search of all
tracked files at each pinned revision found no `dnscrypt` or `dns crypt`
references. The pinned library's `DnsTransportProtocol` enum in
`TechnitiumLibrary.Net/Dns/DnsClient.cs` lists UDP, TCP, TLS, HTTPS,
HTTPS-JSON, QUIC, UDP proxy, and TCP proxy; it has no DNSCrypt transport.

Reproduce the source search from a bootstrapped reference workspace:

```sh
git -C .reference/DnsServer grep -in -I -e dnscrypt -e 'dns crypt' \
  9c16176002f17d88a255180d2668169411dc39e7 --
git -C .reference/TechnitiumLibrary grep -in -I -e dnscrypt -e 'dns crypt' \
  e977ca5c56e0eda080b17fcd6eb4291c108be7db --
```

Both commands exit 1 with empty output, which means the pinned trees contain
no matching text. This supports the source-level feature gap; it is not a
runtime measurement of zero DNSCrypt resource use. The original implementation
therefore has no DNSCrypt counter or equivalent DNSCrypt listener-owner
observation to compare. Rust DNSCrypt lifecycle and payload observations remain
candidate-only. They make no original-parity or full-memory claim.

The paired Rust observations remain in
[`dnscrypt-ownership-current/manifest.json`](dnscrypt-ownership-current/manifest.json).
Independent review and S01 acceptance remain open. No original capture, counter,
or DNSCrypt support has been inferred from absence of a match.
