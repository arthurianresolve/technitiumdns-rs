# TLS post-quantum key exchange

## Implemented policy

The AWS-LC rustls provider offers `X25519MLKEM768` first by default and keeps
classical groups available for compatibility. `tdnsd --tls-require-hybrid`
restricts TLS listeners and legacy configured DoT, DoH and DoQ forwarders to
`X25519MLKEM768` and TLS 1.3. A peer that cannot negotiate the hybrid group
fails its handshake. The flag is rejected with native resolver configuration,
whose outbound Hickory setup does not yet expose this policy.

Library callers can select `TlsKeyExchangePolicy::RequireHybrid` when creating
`TlsIdentity`, `TlsTrust` or `DoqTrust`. Existing constructors retain provider
defaults. The trust digest includes the selected policy so cached resolver
work cannot cross between default and hybrid-required trust configurations.

This changes key exchange only. Certificate validation remains a separate
authentication property. The locked rustls and AWS-LC versions accept ML-DSA
certificates, but independent client and trust-chain interoperability is still
needed before relying on ML-DSA identity certificates in deployments.

## DNSSEC boundary

The locked Hickory `0.26.4` DNSSEC implementation represents algorithm 18 as
`Unknown(18)` and cannot verify ML-DSA DNSKEYs or RRSIGs. A securely proven DS
set containing only unsupported algorithms or digest types is treated as an
insecure delegation, consistent with RFC 6840 §5.2. A mixed DS set can validate
through a supported entry. A supported DS with only unsupported RRSIGs fails
validation. These outcomes are covered by candidate diagnostic case
`S05-PQ-DNSSEC-001`; they do not establish daemon integration or pinned
Technitium parity.

Do not describe the current resolver as ML-DSA capable. Add that capability
only after the DNSSEC dependency can parse, validate and sign algorithm 18
records, and after independent chain, rollover, denial, size, truncation and
interop checks. Keep ML-DSA signing experimental until S10 and S15 evidence is
reviewed.

## TLS checks

- `S03-PQ-TLS-001`: an ML-DSA-44 identity is accepted by the locked TLS
  provider and completes a local TLS 1.3 handshake with the hybrid group.
- `S03-PQ-TLS-002`: provider defaults negotiate the hybrid group when both
  peers support it and fall back to X25519 when the server only supports the
  classical group.
- `S03-PQ-TLS-003`: hybrid-required configuration rejects a classical-only
  peer.
- `S03-PQ-TLS-004`: the daemon flag parses explicitly and is rejected with
  native resolver configuration.

These are local implementation checks. They do not measure deployment peer
support or establish post-quantum authentication of classical certificates.
