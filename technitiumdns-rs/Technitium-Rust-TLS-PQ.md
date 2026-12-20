# TLS post-quantum key exchange

## Implemented policy

The AWS-LC rustls provider offers `X25519MLKEM768` first by default and keeps
classical groups available for compatibility. `tdnsd --tls-require-hybrid`
restricts TLS listeners and legacy `--forwarding-config` DoT, DoH and DoQ
forwarders to `X25519MLKEM768` and TLS 1.3. A peer that cannot negotiate the
hybrid group fails the handshake. The flag is rejected with native
`--resolver-config`: native DoT and DoH routes use Hickory's default outbound
TLS provider configuration, which currently has no daemon-level hybrid policy
hook. The rejection is deliberate so the flag cannot claim protection it does
not enforce on every configured encrypted route.

This leaves an outbound TLS scope gap for native resolver configuration. The
next improvement is to carry the selected key-exchange policy into every
native Hickory TLS client configuration, including conditional routes, or to
reject encrypted native routes explicitly when hybrid enforcement is required.
Keep UDP/TCP and iterative routes unaffected. Add end-to-end tests for native
DoT and DoH with a hybrid-capable peer and a classical-only peer, and retain
the existing startup rejection until enforcement is demonstrated. DoQ is not
a native `--resolver-config` mode in this candidate.

Library callers can select `TlsKeyExchangePolicy::RequireHybrid` when creating
`TlsIdentity`, `TlsTrust` or `DoqTrust`. Existing constructors retain provider
defaults. The trust digest includes selected policy so cached resolver
work cannot cross default and hybrid-required trust configurations.

This changes key exchange only. Certificate validation remains a separate
authentication property. Locked rustls and AWS-LC versions accept ML-DSA
certificates, but independent client and trust-chain interoperability is still
needed before relying on ML-DSA identity certificates in deployments.

## DNSSEC boundary

The project-owned Hickory `0.26.4` patch now has candidate verification for
algorithm 18, ML-DSA-44; algorithm 19 remains unsupported. Adapter tests
validate a signed chain and reject a corrupted signature. An authenticated DS
set containing only unsupported algorithms or digest types is treated as an
insecure delegation, consistent with RFC 6840 §5.2. A mixed DS set can
validate through a supported entry. A supported DS path with only unsupported
RRSIGs fails validation. See the [candidate evidence](../evidence/s05/PQ-DNSSEC-MLDSA44-CANDIDATE.md);
Q044 still requires independent interoperability and remaining route-policy evidence.

Case `S05-PQ-DNSSEC-001` has [adapter diagnostics](../tools/resolver-spike/src/validation_trials/pq.rs)
and [historical integrated daemon runs](../evidence/s05/PQ-DNSSEC-INTEGRATED-14-19.md).
Those runs predate the ML-DSA patch: they cover valid algorithms 14/15 and
unsupported-only DS, mixed DS and unsupported RRSIG paths 16–19, checked/CD
clients, AD, EDE and peer-work assertions. Pinned Technitium parity remains
unestablished.

Algorithm 19 remains unsupported. Isolated daemon-route verification,
authenticated-DS downgrade policy, expiry and signed-denial behavior remain
Q044 gaps. The current isolated replay covers algorithm-18 large-answer
UDP truncation and TCP retry. Add capability claims only after independent
chain, rollover, denial, size and interoperability checks support them. Keep
ML-DSA signing experimental until S10 and S15 evidence is reviewed.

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
support or establish post-quantum authentication with classical certificates.
