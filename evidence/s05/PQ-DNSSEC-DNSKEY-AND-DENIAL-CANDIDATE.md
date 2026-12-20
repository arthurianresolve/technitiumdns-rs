# DNSKEY signature and ML-DSA-44 denial candidate

Case: `S05-PQ-DNSSEC-001` (Q044). Status: **candidate replay passed; Q044 and S05 remain open**.

## Finding and correction

At source `4407093`, the isolated daemon replay first tested an expired
algorithm-18 DNSKEY RRset RRSIG. The checked query returned NOERROR where the
regression expected SERVFAIL. The test stopped at that assertion, so its AD
field was not recorded. The ignored pre-fix trace is
`.reference/q044-dnssec-algorithm-runs/run-2383937-1797798089915354292/`;
its peer received ten DNS queries. This is a candidate failure, not a pinned
C# observation.

In Hickory `hickory-net` 0.26.4, `verify_dnskey_rrset` verified matching DS
records, then used the resulting secure key proofs to accept the entire
DNSKEY RRset when its RRSIG failed. The fallback comment described trust
anchors, but the condition also accepted keys newly authenticated by DS.
The [local patch](../../vendor/hickory-net/src/dnssec/mod.rs) retains the
fallback only when **every DNSKEY was already an explicit trust anchor before
the DS lookup**. DS-authenticated keys still require a valid DNSKEY RRset
RRSIG. This applies to every DNSSEC algorithm. The patch base and licensing
are recorded in [PATCHES.md](../../vendor/hickory-net/PATCHES.md).

## Final candidate evidence

Two separate loopback-only user/network namespaces passed the 26-workload
daemon test at source `fc8a9ac3758c33ec20b2a34483f25c8d15ce72a1`:

- `.reference/q044-dnssec-algorithm-runs/run-2400135-1797798943794023213/`
- `.reference/q044-dnssec-algorithm-runs/run-2400280-1797798949669531847/`

The ignored `run.json`, per-workload peer traces and `summary.json` retain
source, process, binary, lockfile and namespace binding. Both summaries have
identical case observations. The Cargo lock SHA-256 is
`cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`;
the test, daemon and validation-peer binary SHA-256 values are respectively
`60c8c6f4719d77e9cf31cf7f2e2676f2d2a4eb6bf7bfb45e2036259e65e16f57`,
`cb27038c40790ad4a1e081ef2f8a4bb06ae189f9a0adb080194c81adc3a0d470`
and `799d3021c2d49feee8e6455d1333255eb4f5420e6637dbc5cf0b3c1eede88035`.

The added algorithm-14, -15 and -18 expired DNSKEY signatures returned
checked SERVFAIL, AD clear and EDE 6; CD returned the signed data with AD
clear. Algorithm 18 also rejected a missing or corrupted DNSKEY RRSIG and an
expired leaf RRSIG. Valid algorithm-18 NODATA and NXDOMAIN returned AD with
ML-DSA-44-signed NSEC and SOA proofs; corrupted denial proofs returned
checked SERVFAIL and EDE 6. The test asserted exact peer request counts,
source address, DO flag, reply code, AD/CD, answer and authority types and
UDP truncation/TCP retry. Its previous valid 14/15/18, mixed DS, unsupported
DS 16–19 and unsupported RRSIG 16–19 controls still passed. Algorithm 19
remains unsupported.

Run with the validation-enabled `tdns-resolver-spike` peer and the
`tdns-resolver/fixture-roots` daemon:

```sh
TDNS_SIGNED_PEER_BIN="$PWD/tools/resolver-spike/target/debug/tdns-resolver-spike" \
TDNS_OUTER_NETNS="$(readlink /proc/self/ns/net)" \
unshare --user --map-root-user --net -- sh -ec \
  'ip link set lo up; exec cargo +1.99.1 test --locked --offline \
    -p tdnsd --features tdns-resolver/fixture-roots \
    --test resolver_ecs_validation \
    s05_pq_dnssec_001_integrated_routes_cover_algorithms_14_through_19 \
    -- --ignored --nocapture'
```

This evidence is independent synthetic candidate verification. No pinned
original ML-DSA-44 response exists. Independent BIND/PowerDNS vector
interoperability, dual classical/PQ chains, a separately designed
authenticated-DS downgrade policy, signing/key lifecycle and independent
review remain open. No S05 acceptance or production PQ readiness is implied.
