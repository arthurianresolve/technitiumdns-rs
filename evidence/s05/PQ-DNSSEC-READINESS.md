# S05 post-quantum DNSSEC readiness assessment

## Scope and pinned state

The integrated resolver uses the patched Hickory 0.26.4 validator for
algorithm 18 (ML-DSA-44) and the [draft-07 verifier](PQ-DNSSEC-MTL-CANDIDATE.md)
for algorithm 19. At `726bd27` the [42 algorithm workloads](pq-dnssec-algorithms-726bd27.json)
and [55 advertised-PQ policy scenarios](pq-dnssec-policy-726bd27.json)
each passed twice. These are candidate results for `S05-PQ-DNSSEC-001` and
`S05-PQ-DNSSEC-002`. See the [Q044 status](../../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status)
for interoperability evidence and remaining gates.

## Adapter regressions

The [validation trials](../../tools/resolver-spike/src/validation_trials/pq.rs)
check valid and altered signatures for algorithms 14, 15, 18 and 19.
Unsupported-only DS algorithms 16 and 17 and the unsupported digest produce
an insecure result. Mismatched supported DS records for 18 and 19 produce
a bogus result. The mixed DS cases retain a valid path, and the mismatched
signature cases fail validation.

Run the two filters below from the repository root with the locked
dependencies available offline. Each must select one passing test.

```sh
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  cargo +1.99.1 test --manifest-path tools/resolver-spike/Cargo.toml --locked --offline --features validation s05_dnssec_alg_001_supported_algorithms_14_15_18_19_validate_and_reject_bogus_signatures
  cargo +1.99.1 test --manifest-path tools/resolver-spike/Cargo.toml --locked --offline --features validation s05_pq_dnssec_001_algorithms_16_through_19_follow_unsupported_ds_policy_separately
'
```

## Historical baseline

Before the ML-DSA patch, the adapter validated algorithms 14 and 15 and
rejected their corrupted signatures. Unknown-only DS records for 16–19
returned insecure NOERROR with AD clear. Mixed records validated through
the supported path and unsupported signatures below a supported DS failed.
The [first integrated algorithm-18 replay](PQ-DNSSEC-INTEGRATED-18-CANDIDATE.md)
subsequently covered 18 while 19 was still unsupported. These observations
apply to those earlier builds only.

## External evidence reviewed

- [IANA DNSSEC Algorithm Numbers](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers-1.csv), registry metadata last updated 3 December 2026: 18 is MLDSA44 and 19 is MTLMLDSA44; all four signing/validation fields are MAY. The registry cites draft `-03` and MTL draft `-05`.
- [PowerDNS source pinned in the comparative matrix](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db), checked at that exact commit: includes an OpenSSL ML-DSA-44 engine; compile-time detection uses `NID_ML_DSA_44`; build information advertises `libcrypto-mldsa44`; signer and Recursor tests are conditional. It contains algorithm 18, not 19. Its test vectors identify draft `-02`, so current draft/vector interoperability must be checked before using those vectors. The 8 December 2026 PowerDNS guidance reports release-candidate support and advises against production zone migration yet due to packet size and ecosystem readiness.
- [Cloudflare 1.1.1.1 deployment report, 10 September 2026](https://blog.cloudflare.com/post-quantum-dnssec-1111/): validates algorithm 18, uses truncation and TCP retry for oversized UDP responses, and describes authenticated-DS-triggered PQ downgrade protection as local policy. Root, most TLDs and registrars had not migrated in the report. That policy is not assumed to be the default DNSSEC behavior for this project.
- [Brandefense migration guide](https://brandefense.io/pqc/migration/email-and-dnssec/), updated 12 December 2026: useful secondary context separating email confidentiality exposure from DNSSEC signature-forgery risk and noting algorithm-18 packet and deployment limits. It is not normative input.
- [dnstest.dev PQ test](https://dnstest.dev/post-quantum/): pairs PQ-only valid and invalid zones with dual classical/PQ upgrade and downgrade cases and a classical-invalid control. It correctly cautions that resolution without AD may mean an unsupported delegation was treated as insecure, not that ML-DSA validated.
- [dnstest.dev algorithm-discovery check](https://dnstest.dev/dnssec-algorithms/): pairs valid and deliberately invalid zones for algorithms 8, 10, 13, 14, 15, 16 and 18. A valid answer without AD can be an unsupported delegation treated as insecure, so it is not proof of verification. Its status-colored result separates required algorithms from recommended and optional algorithms. It cannot alone establish denial, expiry, all-route or anti-downgrade coverage.
- [dnstest.dev catalog](https://dnstest.dev/): includes valid, invalid and expired RRset and DNSKEY signatures across algorithms 8, 10, 13, 14, 15, 16 and 18, plus root-key rollover and algorithm-discovery checks. This motivates separate trust-anchor, DNSKEY, leaf-signature, expiry and denial-proof controls. The site uses public zones and the browser-selected resolver; its live outputs are operator diagnostics, not synthetic regression expectations. The site says browser checks use randomized names; fixed `dig` examples may be cached.
- [dnstest.dev KSK-2024 check](https://dnstest.dev/ksk-2024/): uses RFC 8509 trust-anchor sentinels and ordinary valid/invalid controls to distinguish a supported sentinel from actual KSK-2024 trust. It assesses root trust-anchor rollover, not post-quantum algorithm support. Sentinel unsupported or timed-out results are inconclusive, not proof the key is absent.

## Required implementation direction

The recommendations below describe the pre-patch baseline. Algorithm 18 now
has integrated valid/bogus, expiry, denial and UDP-to-TCP candidate coverage;
algorithm 19 has its separate draft-07 verifier and route coverage. A
persistent-resolver [BIND algorithm-18 KSK replay](PQ-DNSSEC-BIND-KSK-CB3C5CC.md)
exercises the native TCP daemon across DS and DNSKEY TTL expiry and recovery
after failure backoff. Q044 still requires broader route and interoperability
coverage, independent review and MC/DC.

1. Keep capability detection exact and separately keyed for algorithms 18 and
   19. Until each verifier and route is current-source validated, runtime
   capability reports must not claim broader signing or production support.
2. Keep unknown-only DS handling at the current standards-oriented default;
   do not interpret an insecure response as a PQ-secure success.
3. Before PQ capability is advertised, retain independent synthetic known-valid,
   known-invalid and expired algorithm-18 signatures in integrated daemon
   route tests; keep algorithm 19 as a separate draft-specific path. Cover
   authenticated DS processing, negative proofs, AD/CD/EDE, and full-size
   UDP truncation followed by TCP retry.
4. Evaluate authenticated-DS-triggered downgrade protection only as an
   explicit future per-view policy after an algorithm-18 verifier exists.
   Test the dual-path “classical valid / PQ invalid” case separately from the
   “PQ valid / classical invalid” case. Do not silently change RFC-compatible
   defaults.
5. Keep authoritative signing, key import/retirement/rollover and denial
   proofs in S10. Keep interoperability, size, load, telemetry and release
   capability claims in the S15 review.

The current candidate passes two source-bound daemon replays for algorithm
18, including large-answer UDP truncation and TCP retry. Independent
interoperability and remaining Q044 gates stay open. This assessment does not
claim complete adoption, production readiness or S05 acceptance.
