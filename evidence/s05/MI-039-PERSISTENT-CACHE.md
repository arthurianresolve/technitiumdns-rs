# MI-039 persistent cache implementation evidence

## Scope

The original explicit-peer implementation began at
`7e146ed1aea8bc9f7289bcc2531b1925d0efcbb3`. The ordered multi-peer snapshot
extension was recorded at `04141201d00a4975a23ac23a301945b925c5ff28`. Native
UDP/TCP A persistence was committed at
`48142894ecaecc6923a65ad04cf410d991e5d079` on
`bff79a64812163c931c74ccf5448e4ebe1a143b9`. The unsigned AAAA extension and
daemon ownership report landed in `cc8d34211f363f1ae3190d7e6bd2f1b7bd18ee43`
on base `f0aedd8d24b2ad3f6f91c3e87023130d2d064539`. Enable persistence
with `--forwarder-cache-persistence FILE`.

The opt-in snapshot is versioned and bounded. Version 2 preserves ordered
multi-peer route identity and reads version-1 single-peer snapshots. Restore
checks policy identity, file type and permissions, record bounds, checksum,
clock movement, and record validity. Writes use a private temporary file,
sync, atomic rename, and parent-directory sync. The checksum detects
accidental corruption; it does not authenticate a replacement by a writer
with access to the snapshot path.

The native `--resolver-config` path now admits fresh unsigned IN/A and IN/AAAA
answers and SOA-backed NXDOMAIN or NODATA answers for those questions. It is
limited to direct, nonvalidating UDP or TCP routes. Requests with DO, CD, or
ECS, and signed, validating, truncated, diagnostic, CNAME-chain, or other
cache-owner results remain memory-only. The policy digest covers the complete
resolver configuration and post-quantum DNSSEC policy. Snapshot keys include
route index and generation, peer, protocol, and normalized question.

Native persistence has a separate best-effort owner sample. It reports entry
and byte limits plus current charged usage without waiting for its lock. Busy
or poisoned locks are unavailable, not zero. The daemon emits a versioned
`native_persistent_cache_ownership` line when persistence is enabled and omits
it when disabled. This cache budget is separate from the ordinary native
answer cache.

Hickory Recursor and ordinary Resolver caches, DNSSEC proof and validation
caches, signed answers, stale-only entries, and other answer owners are not
persisted. UDP restore is shaped to 1232 bytes; stream and encrypted client
ingress are shaped to the 65535-byte DNS message limit.

## Verification

The [resolver integration tests](../../crates/tdns-resolver/tests/native_persistent_cache.rs)
use synthetic loopback peers. The AAAA test saves the cache, drops the service
and restores it in process. It checks a positive UDP answer and SOA-backed
NXDOMAIN, request ID rebinding and no additional peer work. The
[wire test](../../crates/tdns-wire/tests/datagram.rs) exercises the same two
answer shapes. AAAA NODATA, TCP restore and daemon crash recovery were not
exercised by these tests.

The A cases cover DO bypass, policy mismatch, TCP-route eligibility and
separate cache accounting. The earlier [SIGKILL and restart test](../../crates/tdnsd/tests/persistent_cache.rs)
at `48142894` exercised native A recovery in a separate daemon process.

The following results were recorded for the `cc8d3421` change with Rust
1.99.1 and locked offline dependencies. The two target directory variables
stand for the separate local build directories used for those runs.

```text
CARGO_TARGET_DIR="$RESOLVER_TARGET" CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo +1.99.1 test --locked --offline -p tdns-resolver --test native_persistent_cache
  4 passed, 0 failed

CARGO_TARGET_DIR="$WIRE_TARGET" CARGO_BUILD_JOBS=1 cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram unsigned_aaaa_cache_rebinds_positive_and_soa_negative_answers
  1 passed, 0 failed

cargo +1.99.1 fmt --all -- --check
  passed

python3 tools/check_migration_plan.py
  passed: 49 questions, 123 deviations, 61 decision areas

git diff --check
  passed
```

The resolver suite measured nonzero charge for two retained entries and
read the configured entry and byte limits.

The [daemon output regression](../../crates/tdnsd/src/main.rs#L1393)
`native_persistent_cache_report_separates_its_budget_and_live_charge` remains
unverified. Its test build stopped while compiling `reqwest` because the host
filesystem ran out of space (`No space left on device`). The earlier resolver
build attempt in a second target directory stopped for the same reason while
building `aws-lc-sys`. The resolver run above completed after space became
available. The daemon test never ran. To repeat it once space is available,
run the following command.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd native_persistent_cache_report_separates_its_budget_and_live_charge
```

No Technitium or Knot Resolver comparison, performance trial, independent
review, or slice acceptance was produced by this change. The [runtime checkpoint](../material-improvements/REQUALIFICATION-CHECKPOINT.md)
records the effect on source-bound campaigns.

## Remaining qualification

MI-039 remains **Partial**. Hickory-owned recursive and ordinary resolver
caches and other answer owners remain outside persistence. Compare the
supported scope with pinned Knot Resolver and the original server where
applicable, decide whether to cover the remaining owners, complete the daemon
report regression, and obtain independent review. Persistence remains opt-in
and experimental.
