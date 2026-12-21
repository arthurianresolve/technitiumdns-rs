# Retry state for a reused signature-capable cache entry

Case `S05-STALE-002` (Q027). The
[Verify job at `db9bee4`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50718605768)
failed the isolated `early_servfail` replay: the first stale A reply carried
TTL 30 instead of the original's TTL 10. The same daemon replay reproduced
locally. The [pinned original](RESOLVER-STALE.md) and its fixture remain unchanged.

A DO=0 caller can reuse a cache entry obtained with DO=1. The failed refresh
looked for an entry under the caller's weaker cache key, missed the complete
entry and recorded a cold failure. The selected stale generation therefore
had no retry deadline and kept the default stale TTL of 30 seconds.

`State::publish` now applies retry state to the eligible, exact complete entry
when it is the preferred cached answer. A fresh plain entry still takes
priority over a stale complete entry. A failure at a different ECS prefix
remains local to that request; it does not change the retry state of a broader
covering entry. No response bytes, DNSSEC verdict or signature provenance are
replaced by the failure.

Two regressions in
[`pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs) cover:

- `s05_stale_002_plain_client_refresh_sets_retry_on_complete_cache_entry`:
  a real local peer returns SERVFAIL. The failed run returned TTL 30 instead
  of the configured retry TTL 15; the corrected run returns 15, retains the
  same cached answer and serves warm DO=0/DO=1 reads without more peer work.
  The distinct cold-failure interval is one second.
- `s05_stale_002_failed_prefetch_preserves_fresh_plain_entry_priority`:
  failure marks the fresh plain generation, preserving the stale complete
  generation's independent retry state. This failed against the first narrow
  correction and passes after selection follows fresh-entry priority.

All 103 resolver library tests pass, including the existing IPv4/IPv6 covered
failure isolation controls. The corrected full isolated service replay passes
the original first/next reply, TTL, EDE and peer-work assertions for all eight
stale scenarios, plus admission, sharing, routing, prefetch and iterative
checks. Raw before/after logs remain under `.reference/q027-proof-*`; the
original CI reproduction is also retained in
`.reference/q044-mtl-ci-service-before.log`.

The original DO=1 warm-read behavior for this exact cache combination was not
captured. The new warm-read controls are Rust functional evidence. The
[source-bound refresh at `edd819d`](PQ-DNSSEC-MTL-CANDIDATE.md#refresh-after-the-cache-retry-correction)
passes two 42-workload DNSSEC runs, paired TTL-zero denial and timeout-fallback
captures, and two disposable cache-observer runs. Independent integrated
acceptance and mapping of the new condition occurrences to MC/DC remain open.
