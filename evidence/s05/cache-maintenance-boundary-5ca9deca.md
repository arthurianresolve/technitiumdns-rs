# MI-029 byte-pressure expiry scan boundary at `5ca9deca`

This candidate regression extends `S05-CACHE-MAINTENANCE-001` in
[`pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs). It isolates
byte pressure from the entry limit by setting the byte cap to the exact charge
of 17 resident answers, then inserting one equal-sized answer.

The test places one expired answer at every FIFO position from 0 through 16.
Positions 0 through 15 are reclaimed and increment only the expiry-reclaim
counter. At position 16, the bounded scan cannot reach the expired answer, so
the cache follows FIFO, retains that expired answer, and increments only the
FIFO-eviction counter. Every run also checks the configured byte ceiling,
entry/order consistency, and the sum of retained byte charges.

The first draft expected the configured entry ceiling of 32 after admission;
the isolated test intentionally held only 17 entries and exercised the byte
limit. Its position-0 assertion failed. The expected retained count was
corrected to 17, after which the focused test and full resolver suite passed.

This is candidate library-state evidence. It does not extend the pinned
original-server packet comparison, measure production pressure or lock cost,
or supply MC/DC and independent-review credit. The existing
[cache-maintenance lifecycle record](cache-maintenance-lifecycle/README.md)
retains its own daemon and library observations and limitations.

Verification on Rust 1.99.1:

| Check | Result |
| --- | --- |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_cache_maintenance_byte_pressure_scans_expired_entries_across_the_sixteen_entry_boundary` | 1 passed |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver --lib` | 163 passed, 1 ignored |
| `cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config` | 62 passed |
| `cargo +1.99.1 fmt --all -- --check` | Passed |
| `cargo +1.99.1 clippy --locked --offline -p tdns-resolver -p tdnsd --all-targets -- -D warnings` | Passed |

The candidate test change invalidates registered reports that fingerprint the
library test source. `evidence_freshness.py --committed-only` still reports 28
of 29 campaign inputs requiring requalification and one unchanged; no campaign
baseline advances from these focused candidate checks.
