# Integrated DNSSEC algorithm routes 14–19

This is the historical pre-ML-DSA-44 route probe at `1535783`. The
[current-source 32-workload rerun](PQ-DNSSEC-32-WORKLOAD-66F2FB9.md) covers
the later algorithm-18 implementation; the unsupported-algorithm statements
below describe this recorded historical build.

Case: `S05-PQ-DNSSEC-001`. Status: **two isolated daemon runs passed; Q044
remains open.** This evidence checks current resolver route behavior with
independently generated synthetic signed zones. It does not claim support for
ML-DSA-44 or MTL-ML-DSA-44.

The probe was rerun on source `15357834144864e67ee82e2f7196b5303aadc191` using Rust
`1.99.1`, workspace lockfile SHA-256
`0fd122a877ec800b41f1e1f3f94768c6bf01e26cc14e0a1e01334ff14b9a92db`, fixture
daemon SHA-256
`12be6f70135d7fc92163dbe051cc41732371a71d01596136dc68a0dc70a8ea92`, and
validation peer SHA-256
`4d0da1b3337e11b9d5e39130a42934729e9ee344d61731050b8f00f641417ae1`. The
test binary SHA-256 was
`5d5b70e34744c4fc18da12498335af5efb510d701f7200634a1a2426bf478e67`.
Each run asserted a distinct outer and inner network namespace, loopback-only
connectivity, per-case peer and daemon process identities, exact source and
DO behavior, and eight controlled upstream queries for each workload. The
two typed summaries are byte-identical at SHA-256
`0d0c140804e784d765e2be53e5e4b463d36ec41ee2631ddd208f17024ffd3990`.

| Workload | Checked result | CD result |
| --- | --- | --- |
| Algorithm 14, ECDSA P-384 | NOERROR, A and RRSIG, AD set | NOERROR, A and RRSIG, AD retained for authenticated data |
| Algorithm 15, Ed25519 | NOERROR, A and RRSIG, AD set | NOERROR, A and RRSIG, AD retained for authenticated data |
| Unsupported-only DS 16, 17, 18 and 19, each separate | NOERROR, A returned, AD clear | NOERROR, A and RRSIG returned, AD clear |
| Mixed valid algorithm-15 DS plus unknown DS 16, 17, 18 and 19, each separate | NOERROR, A and RRSIG, AD set through the supported DS | NOERROR, A and RRSIG, AD retained |
| Unsupported RRSIG 16, 17, 18 and 19 beneath a supported algorithm-15 DS, each separate | SERVFAIL, no answer, AD clear, EDE 6 | NOERROR with A and RRSIG visible, AD clear; EDE 6 remains as a diagnostic |

Each workload made eight total peer requests across the checked cold request
and paired CD request; the CD request added no upstream work in this fixture.
This gives integrated-route coverage for unsupported algorithm disposition,
mixed supported/unknown DS handling, signature failure, AD, CD and EDE.

The command was run twice, each time in a fresh user/network namespace:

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

The ignored run directories, including per-process provenance and full
synthetic peer traces, remain outside Git at
`.reference/q044-dnssec-algorithm-runs/run-1680435-1797784045427892281/` and
`.reference/q044-dnssec-algorithm-runs/run-1680545-1797784056152606312/`.
The refreshed source-`1535783` runs are
`.reference/q044-dnssec-algorithm-runs/run-1993845-1797790406930240566/` and
`.reference/q044-dnssec-algorithm-runs/run-1994007-1797790415547946397/`. Both
recorded source `1535783` and the same binary digests. The prior run identities
above are historical.

Remaining work: Hickory 0.26.4 has no algorithm-18 or algorithm-19 verifier,
so this test cannot create known-valid or known-invalid ML-DSA signatures or
test a PQ-valid/classical-invalid dual path. It also does not test a
PQ-aware downgrade policy or full-size UDP truncation followed by TCP retry.
Those are explicit Q044 gaps; algorithm 18 and 19 remain unsupported product
capabilities.
