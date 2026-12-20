# S05 source refresh after DNSKEY verifier correction

Candidate source: `fc8a9ac3758c33ec20b2a34483f25c8d15ce72a1`; crates tree
`1e29354a9d8e4f8ba44047dd14bbe93ab093b5b5`; Cargo.lock SHA-256
`cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`.
Rust 1.99.1, Linux x86_64. This is candidate evidence, not independent review,
slice acceptance or release qualification.

The [DNSKEY RRset correction](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
vendors Hickory `hickory-net` 0.26.4 and changes the lockfile. Existing S05
reports tied to the previous source were rerun. Frozen original inputs and
reference observations were not changed.

## Source-bound reruns

- Nineteen native replay pairs passed in separate loopback-only namespaces.
  The pairs cover negative/positive EDE admission, stale fallback, ECS zero,
  private, benchmarking, IPv6 and scoped TTL-zero cases, CNAME denial, TC
  fallback, late UDP, waiter limits, stale referral, timeout fallback, views
  and oversized EDE. Comparison of refreshed JSON with its prior committed
  version found **no change to any `result`, `results`, `rows`, `comparison`,
  `differences_from_original` or `profiles` field**; only process/source and
  executable provenance changed. The raw runs and the plain daemon binary
  (SHA-256 `aafa06f607f1ff60aa285c4308660e64f6d77c4ddef1fa4fa42fbd125eddb529`)
  are ignored in `.reference/native-q044-refresh-fc8a9ac/`.
- The signed-negative and iterative unsolicited ECS replay pairs passed with
  the fixture-roots daemon (SHA-256
  `1c5f09a8eb33ac01b836f37e394690fe9088fe2ddd7a5bc92a1669902154f2ab`)
  and validation peer (SHA-256
  `799d3021c2d49feee8e6455d1333255eb4f5420e6637dbc5cf0b3c1eede88035`).
  The first signed attempt used the plain daemon and failed before readiness
  because it cannot load fixture roots. It produced no candidate result;
  the corrected feature build passed both pairs.
- The [current TTL-zero ECS denial pair](resolver-ecs-zero-denial-native-current-fc8a9ac/comparison.json)
  passed twice and rejected nine report controls. Separate
  [instrumented cache observations](resolver-ecs-zero-denial-native-current-fc8a9ac/cache.json)
  matched all eight publication snapshots in each run, rejected six controls
  per run and matched the stock daemon's client and peer outcomes. The stock
  daemon SHA-256 is
  `7b9c433f6d7be8dbf3f7b617749bf08fdd2ae389d9b7a7959c0442e3f1f6b6ab`;
  the disposable instrumented daemon SHA-256 is
  `7f9b232afa37edb60f7a3723659a8f1567579b6d91f74f2b657df6f8c474c28a`.
  The ignored capture is
  `.reference/native-ecs-zero-denial-runs/capture.dG8ALd/`; only typed
  summaries were published. The disposable observer worktree was restored
  and removed.
- The [algorithm 14–19 daemon test](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
  passed twice with identical 26-workload summaries, including valid and
  expired 14/15/18 DNSKEY paths, valid and corrupted ML-DSA-44 signed denial,
  and unsupported algorithm controls. Its raw runs remain ignored.

The unmodified `python3 -B tools/reference/verify_evidence.py` passed after
reviewing 21 refreshed candidate report-group pins and the new zero-denial
pair/cache pins. It ran 226 comparator tests and checked 64 matching
deviation/adjudication rows. Previous zero-denial reports remain verified as
historical. The current-source checks now point at `fc8a9ac`.

Q027, Q043 and Q044 still require their remaining evidence and individual
dispositions. Q040 denial review, structural MC/DC and S05/S06 integrated
acceptance remain open. No original observation or expectation was replaced
by Rust output.
