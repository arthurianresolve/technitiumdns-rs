# Dual classical and ML-DSA-44 DNSSEC candidate

Case `S05-PQ-DNSSEC-001` (Q044). Candidate source
`63f278fdaea3a10b371564a17facf620a2fff121`, crates tree
`0838752c9c25795f8f57bc1b0bf9378da5ed1cea`, Cargo.lock SHA-256
`cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`.
Rust 1.99.1 on Linux. This is candidate verification, not slice acceptance,
original-server parity, independent interoperability or production readiness.

## Reproduced defect and correction

The source-bound pre-fix daemon at `0bd9a387` reached the first mixed
Ed25519/ML-DSA-44 answer after ten peer requests, then returned checked
SERVFAIL, AD clear and EDE 6. The direct Hickory adapter had accepted the
same two-algorithm fixture. The ignored reproduction is
`.reference/q044-dnssec-algorithm-runs/run-2535999-1797800986560983961/`;
its diagnostic log SHA-256 is
`467261db3ad5fa6ea34a0aec145e49a6e70e4d5f80bbd55839911fe4e8f6d6bd`.
The later [positive original comparison](pinned-pq-positive/README.md)
records unsupported PQ-only paths and mixed-DS cold/warm AD differences.
It does not compare the invalid-signature or expiry schedules in this report.

Hickory marks the RRSIG used to prove an RRset secure and leaves the other
RRSIGs unverified. The project-owned [reply admission](../../crates/tdns-resolver/src/reply.rs)
previously rejected every unverified RRSIG, even when its data RRset was
authenticated. It also let an unused expired signature end a secure answer's
cache and stale lifetime. The correction admits checked RRsets whose **data**
is secure, retains both wire signatures, and derives lifetime from signatures
that actually proved the RRset. Bogus or indeterminate data still fails;
expiration of the proving signature still ends the answer. This follows the
any-valid-signature rule in [RFC 4035 §5.3.2](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3.2).
The focused [regression](../../crates/tdns-resolver/src/reply.rs) failed
before the correction and passes after it, including bogus-data and expired
proving-signature controls.

## Source-bound candidate replay

The [synthetic peer](../../tools/resolver-spike/src/validation_trials/reference_peer.rs)
signs the child DNSKEY and A RRsets with Ed25519 (15) and ML-DSA-44 (18).
The [adapter trial](../../tools/resolver-spike/src/validation_trials/pq.rs)
passes nine two-algorithm cases. The [daemon trial](../../crates/tdnsd/tests/resolver_ecs_validation.rs)
passes 32 workloads in each of two fresh loopback-only user/network namespaces.
The first 26 workload observations are unchanged from the prior 26-workload
candidate; the six new dual-chain workloads have these checked outcomes:

| Workload | Checked RCODE / AD | Result |
|---|---|---|
| Both signatures valid | NOERROR / set | Both algorithms returned; TCP fallback |
| Classical leaf signature bad | NOERROR / set | PQ signature authenticates the RRset |
| PQ leaf signature bad | NOERROR / set | Classical signature authenticates the RRset |
| Both leaf signatures bad | SERVFAIL / clear | EDE 6 |
| PQ-only DS, both signatures valid | NOERROR / set | PQ key authenticates the DNSKEY RRset |
| PQ-only DS, PQ DNSKEY signature bad | SERVFAIL / clear | Classical DNSKEY self-signature cannot bypass the PQ DS |

Both runs made ten peer requests in each dual workload. CD inspection returned
the signed data with AD clear for the two bogus cases. Successful dual answers
carried both RRSIG algorithms and used UDP truncation followed by TCP. The
published [typed summary](pq-dnssec-dual-chain-63f278f.json) is byte-identical
for both runs (SHA-256
`525983294632cd02277d33d1db5f901e742318ebe0c0659e888d6911e2ec2785`).
Ignored full runs:

- `.reference/q044-dnssec-algorithm-runs/run-2543267-1797801346694089074/`
- `.reference/q044-dnssec-algorithm-runs/run-2543434-1797801359868793534/`

The test, daemon and peer binary SHA-256 values are respectively
`8021afc1737e935707e4d0ffcfa3dd6410d3f93b1d4555e82defa6d64fd6e9ad`,
`8a41a43a1f1d9c9c0ac7942663ade197df8dc86382dcabc25cbd75dccac5c69f`,
and `2bd7d4d4c65011ba5a47038bf761e62c89f99f5cf3e37ab5ae1956691d94fea7`.

## Other S05 source bindings

After the resolver correction, 19 native replay pairs and the signed-negative
and iterative ECS pairs were recaptured. All changed tracked JSON fields are
source, process or binary provenance; their typed outcomes are unchanged.
The current [scoped TTL-zero denial pair](resolver-ecs-zero-denial-native-current-63f278f/comparison.json)
also passed twice with nine controls. Its per-query peer transaction IDs
changed; the client and peer outcomes did not. The ignored capture
`.reference/native-ecs-zero-denial-runs/capture.48uNBJ/` passed raw binding
and export checks. The direct cache-publication observations at `fc8a9ac`
remain historical; this recapture did not instrument the current daemon's
cache. The stock evidence verifier passes 226 comparator tests after its
current-source pins are refreshed.

Independent BIND/PowerDNS vectors, a reviewed authenticated-DS downgrade
policy, original comparison, signing/key lifecycle, broader cache-state
observations and independent S05/S06 acceptance remain open. Algorithm 19
remains unsupported.
