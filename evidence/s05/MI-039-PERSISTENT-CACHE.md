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

## Native resolver extension

The native `--resolver-config` path can now use the same opt-in snapshot file.
Its policy digest covers the complete resolver configuration bytes and the
post-quantum DNSSEC policy. Snapshot keys include the direct route index,
route generation, peer address, UDP or TCP protocol, and normalized question.
Only direct nonvalidating UDP/TCP routes receive a persistence identity.

Admission stays deliberately narrow. The client request must be a standard
IN/A query without DO, CD, or ECS. The response must pass the shared unsigned
wire-cache checks: either one positive A record, or one SOA-backed NXDOMAIN or
NODATA result, with a positive effective TTL. Signed, validating, ECS,
truncated, diagnostic, CNAME-chain, and other cache-owner results stay in
memory-only paths. UDP restore shapes to 1232 bytes; stream and encrypted
client ingress shape to the 65535-byte DNS message limit.

The focused regressions restore positive and negative UDP answers without
peer work, reject a policy mismatch, restore an unsigned answer from a
TCP-only upstream route, and prove that a DO=1 request bypasses the unsigned
snapshot. A daemon process regression starts from `--resolver-config`, waits
for the periodic snapshot, kills the daemon, restarts it, and confirms the
restored answer does not contact the peer. Native snapshots retain the shared
codec's file validation, atomic replacement, TTL aging, and policy checks.

This closes the native direct-answer subset. It does not persist Hickory
Recursor or ordinary Resolver caches, DNSSEC proof or validation state, or
cache owners outside the subset above.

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

The original multi-peer extension did not rerun the broader resolver and
daemon suites. This native extension adds focused resolver and daemon process
coverage. The full resolver and daemon suites and the evidence checks below
now pass for the candidate.

Commands and results for the current candidate worktree based on reconciled
`origin/dev` `bff79a64`. The full all-target run was performed immediately
before reconciliation; the intervening 29 commits changed no files under
`crates/tdns-resolver` or `crates/tdnsd`. Focused checks were repeated here.

```text
cargo +1.99.1 fmt --all
  passed
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 check -p tdns-resolver -p tdnsd --all-targets --locked --offline
  passed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-resolver --test persistent_cache --locked --offline
  5 passed, 0 failed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-resolver --test native_persistent_cache --locked --offline
  3 passed, 0 failed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdnsd --test persistent_cache --test forwarding_reload --locked --offline
  8 passed, 0 failed on the multi-peer base
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdnsd --test persistent_cache --locked --offline
  2 passed, 0 failed, including native daemon crash recovery
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-resolver -p tdnsd --all-targets --locked --offline -- --test-threads=1
  passed, 0 failed
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 check -p tdns-resolver -p tdnsd --all-targets --locked --offline
  passed after reconciliation
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 clippy -p tdns-resolver -p tdnsd --all-targets --locked --offline -- -D warnings
  passed
python3 tools/check_migration_plan.py
  passed: 49 questions, 122 deviations, 61 decision areas
git diff --check
  passed
```

No reference-server capture or performance trial was run for either
extension. Repository-wide campaigns that depend on changed resolver or
daemon sources still need requalification; focused persistence tests do not
refresh those S05, transport, or slice-acceptance claims.

## Remaining qualification

MI-039 remains **Partial**. The implemented native subset does not cover
Hickory-owned recursive and ordinary resolver caches or other answer owners.
The supported scopes still need comparison with pinned Knot Resolver and the
original server where applicable, a broader cache-ownership review, and
independent review. No production default is enabled.
