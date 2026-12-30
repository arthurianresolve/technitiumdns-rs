# MI-039 persistent cache implementation evidence

Candidate implementation: `7e146ed1aea8bc9f7289bcc2531b1925d0efcbb3`
(parent `e1f4568b7e3a3dac89782c0f882faf6a76e1c2b4`).
Rust 1.99.1, locked offline dependencies, Linux loopback peers and synthetic DNS data.
The opt-in daemon flag is `--forwarder-cache-persistence FILE`.

## Implemented scope

The explicit-peer `PeerForwarder` cache can write and restore fresh unsigned
positive A answers and SOA-backed negative answers. Restored answers retain
their peer, transport, TLS identity, forwarding namespace, and ECS scope. The
daemon writes a snapshot every second and on graceful shutdown. A restart
rebinds the answer ID and ages TTLs by the saved wall-clock interval. SIEVE
admission remains enabled after restore when configured.

The snapshot is versioned, bounded by the configured cache limits and file-size
limit, and bound to the effective default peer and forwarding policy identity.
Forwarding route namespaces are deterministic across restart. A policy mismatch,
clock rollback, malformed record, unsupported file type, or public file
permissions starts with an empty cache. Publication uses a private temporary
file, file sync, atomic rename, and parent-directory sync.

SHA-256 is an unkeyed checksum. It detects truncation and accidental corruption;
it does not authenticate a snapshot against a writer who can replace the file.
Operators must keep the configured path under trusted filesystem access. Restore
remains experimental.

The capability excludes native Hickory caches, multi-peer route cache entries,
DNSSEC proof and validation caches, signed answers, and stale-only entries. The
tests below establish candidate behaviour only; they do not establish parity
with Technitium or Knot Resolver.

## Executed regressions

The [resolver persistence tests](../../crates/tdns-resolver/tests/persistent_cache.rs)
cover restore and TTL aging, policy digest mismatch, checksum and truncation,
invalid version, trailing bytes, short records, backward wall time, private
permissions, symlink rejection, ECS-scope selection, and preservation of SIEVE
eviction after restore. Four tests passed.

The [daemon crash test](../../crates/tdnsd/tests/persistent_cache.rs) populated
positive and SOA-negative entries, waited for atomic publication, terminated the
writer with `SIGKILL`, and restarted. Both replies were served without another
upstream request and retained reduced TTLs. Restarting with a different default
upstream rejected the previous policy identity and used the new upstream.

The [forwarding reload test](../../crates/tdnsd/tests/forwarding_reload.rs)
changed a live route from peer A to peer B, waited for the new snapshot, then
restarted with the changed configuration. The restored peer-B answer stayed
warm and did not generate another peer request.

Commands and results:

```text
cargo +1.99.1 fmt --all
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-cache --locked --offline
  31 passed, 0 failed
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 test -p tdns-resolver -p tdnsd --locked --offline
  576 passed, 0 failed, 5 ignored across 39 test binaries
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 clippy -p tdns-cache -p tdns-resolver -p tdnsd --all-targets --locked --offline -- -D warnings
  passed
git diff --check
  passed
```

The ignored tests require separately provisioned isolated network namespaces or
fixture roots. No reference-server capture or performance trial was run for this
candidate.

The repository-wide `evidence_freshness.py` report marks existing campaigns
that include the changed resolver and daemon sources as requiring
requalification. The focused MI-039 tests do not refresh those separate S05,
transport, or slice acceptance claims.

## Remaining qualification

MI-039 remains **Partial**. The saved scope is deliberately limited to the
project-owned explicit-peer cache, and the original-server comparison, broader
cache ownership review, and independent review remain open. No production
default is enabled by this change.
