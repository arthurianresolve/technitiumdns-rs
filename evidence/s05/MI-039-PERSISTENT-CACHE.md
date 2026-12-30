# MI-039 persistent cache implementation evidence

Base implementation: `7e146ed1aea8bc9f7289bcc2531b1925d0efcbb3` (parent
`e1f4568b7e3a3dac89782c0f882faf6a76e1c2b4`). The multi-peer extension was
implemented on the reconciled `origin/dev` tip `3c511aa3` and is recorded in
candidate source commit `04141201d00a4975a23ac23a301945b925c5ff28`.

The candidate uses Rust 1.99.1, locked offline dependencies, Linux loopback
peers, and synthetic DNS data. Persistence is opt-in through
`--forwarder-cache-persistence FILE`.

## Implemented scope

The project-owned explicit-peer `PeerForwarder` cache persists fresh unsigned
positive answers and SOA-backed negative answers. Snapshot version 2 records
ordered multi-peer route identity: each target's namespace, peer address,
transport and TLS identity, plus the normalized query key. A restored route
entry can match only the same ordered route. Single-peer version-1 snapshots
remain readable.

Snapshots bind to the effective forwarding policy identity and are bounded by
configured cache limits and file size. Restore rejects invalid records,
unsupported file types, public file permissions, policy mismatches, and
wall-clock rollback. Writes use a private temporary file, file sync, atomic
rename, and parent-directory sync. The SHA-256 checksum detects accidental
corruption; it does not authenticate a file against a writer who can replace
it. Operators must keep the configured path under trusted filesystem access.
Restored answers rebind the client request ID and age TTLs by the saved
wall-clock interval. SIEVE admission remains enabled when configured.

The feature remains experimental. It does not persist native Hickory caches,
DNSSEC proof or validation caches, signed answers, or stale-only entries.

## Executed regressions

The resolver persistence suite covers fresh-answer restore and TTL aging,
policy mismatch, checksum and truncation rejection, invalid versions, trailing
bytes, malformed records, backward wall time, private file permissions,
symlink rejection, ECS-scope selection, and SIEVE eviction after restore. The
current run also verifies version-1 single-peer snapshot restore, malformed
multi-peer route rejection, exact ordered-route restore, no upstream work on
a restored route hit, a miss after route reordering, and a warm hit for the
reordered route. The daemon crash-recovery and forwarding-policy reload tests
also pass at this candidate source.

The broader resolver and daemon suites were not rerun for the multi-peer
extension.

Commands and results for the current candidate:

```text
cargo +1.99.1 fmt --all
  passed
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 check -p tdns-resolver -p tdnsd --all-targets --locked --offline
  passed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-resolver --test persistent_cache --locked --offline
  5 passed, 0 failed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdnsd --test persistent_cache --test forwarding_reload --locked --offline
  8 passed, 0 failed
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 clippy -p tdns-resolver -p tdnsd --all-targets --locked --offline -- -D warnings
  passed
python3 tools/check_migration_plan.py
  passed: 49 questions, 122 deviations, 61 decision areas
git diff --check
  passed
```

No reference-server capture or performance trial was run for this extension.
Repository-wide campaigns that depend on changed resolver or daemon sources
still need requalification; the focused persistence suite does not refresh
those S05, transport, or slice-acceptance claims.

## Remaining qualification

MI-039 remains **Partial**. Native Hickory cache persistence is not implemented.
The supported scope still needs comparison with pinned Knot Resolver and the
original server where applicable, a broader cache-ownership review, and
independent review. No production default is enabled.
