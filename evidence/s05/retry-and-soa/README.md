# Plain UDP retries and SOA ownership during stale refresh

The Rust changes at `e667064a` cover MI-023 and MI-027. The [paired
report](report.json.gz) for MI-027 was produced by `68857437` on that
runtime. Q027, S05 compatibility decisions and independent review remain open.

## Plain retry misses

In S05-FAILURE-001 the first EDNS query requests signatures. After a
timeout the resolver can retry without OPT on nonvalidating UDP routes
without ECS and with enough time for two attempts. DO=0 clients may use
the resulting answer. DO=1 clients require a response to a query that
requested signatures. An unsigned A can meet that condition.

The [native pool](../../../crates/tdns-resolver/src/pool.rs) adds two
saturating counters to version 4 of the opt-in resource report. A lookup
must have no eligible complete answer or cached failure. It checks the
same question, route and generation with only the signature requirement
changed. The check leaves cache selection and admission unchanged.

| Field | Observation |
|---|---|
| `cache_plain_signature_misses` | DO=1 caller found a fresh, otherwise reusable plain retry. |
| `cache_plain_ttl_misses` | DO=1 caller found the matching plain retry at or beyond TTL expiry. Reclaimed entries cannot be classified. |

Each caller counts once, including joined callers. The 16 resolver events
still count physical attempts separately. Busy or poisoned state produces
`unavailable`. Existing version 4 fields keep their meanings.

The new [pool regression](../../../crates/tdns-resolver/src/pool/tests/retry.rs)
failed against `2b9b5779` because the signature counter was absent. The
corrected run measured two signature misses sharing one fetch and one
expired sibling. Six lookups produced two hits, four misses, one join
and four peer exchanges. Other routes, generations, names and a retained
failure did not increment either counter. Saturation preserved both maxima.

The [daemon test](../../../crates/tdnsd/tests/transport_counters.rs) observed
signature counts of 0, 1 and 1 on a plain retry, a complete fetch and a warm
read, then 1 at shutdown. TTL misses stayed at zero. In the separate
[late publication race](../../../crates/tdnsd/tests/resolver_failure.rs),
three upstream requests produced the initial timeout, the held plain reply
and the complete answer. The one-slot cache retained the complete answer
for both warm callers with no additional request. The [pinned original](../FAILURE-CACHE-REVIEW.md#late-plain-retry-after-a-complete-answer)
coalesced the two calls. The [sequential comparison](../plain-retry-cache/README.md)
also records a DO=1 difference.

## SOA ownership during refresh

For S05-STALE-001 each trial primed `host.example.` with A `192.0.2.29`
at TTL 1. Both servers allowed 120 seconds of stale eligibility, 600 ms
of refresh wait and 15 seconds of retry backoff. The peer supplied an
NXDOMAIN with SOA TTL and MINIMUM both 20. Only the zone changed between
profiles. Early replies arrived before the wait elapsed. Delayed replies
were held until the first client received stale data.

| Refresh | Pinned Technitium first and next read | Rust first and next read |
|---|---|---|
| Delayed positive control | Old A at TTL 30 with EDE 3, then new A at TTL 20 | Same |
| Early covering `example.` | NXDOMAIN at TTL 20 twice | Same |
| Delayed covering `example.` | Old A at TTL 30 with EDE 3, then NXDOMAIN at TTL 20 | Same |
| Early unrelated `unrelated.test.` | NXDOMAIN at TTL 20 twice | Old A at TTL 15 with EDE 3 twice |
| Delayed unrelated `unrelated.test.` | Old A at TTL 30 with EDE 3, then NXDOMAIN at TTL 20 | Old A at TTL 30 then 15, both with EDE 3 |

Four original processes ran three trials each with a cache flush between
trials. Twelve fresh Rust processes each ran one trial and a local
authority control. All 12 schedules used one prime and one refresh peer
query per server, with zero extra warm requests during the 50 ms window.
Six of 36 paired client observations differed, all after an unrelated
denial. The client queries had DO clear. Technitium sent DO clear upstream
and Rust set DO. Validation was off. Original cache snapshots confirmed
publication of the unrelated denial. Rust recorded one failed refresh
for each unrelated denial and no failure for the covering denials.

The separate [Rust pool regression](../../../crates/tdns-resolver/src/pool/tests/retry.rs)
keeps the same cache through both denials. It seeds a 61-second-old A
with TTL 60 and advances only the retry deadline after the warm stale
read. The unrelated denial retains the original entry and sets retry
without a failure entry. The covering denial replaces the A, clears
retry and caps the SOA TTL of 30 at MINIMUM 20. Four reads use two peer
requests. The single-cache sequence with both SOA owners remains
unmeasured on Technitium. These results supplement the
[cold comparison](../RESOLVER-NEGATIVE-MALFORMED.md).

## Reproduction

The locked offline Rust 1.99.1 workspace passed 1,158 tests with 16
explicit ignores. Formatting, strict all-target Clippy, workspace build
and warnings-denied Rustdoc passed. Use the repository toolchain pin.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib -- pool::tests::retry s05_failure_001_late_plain s01_resource_001_native_busy
cargo +1.99.1 test --locked --offline -p tdnsd --test transport_counters --test resolver_failure -- s05_failure_001_ s01_resource_001_native --test-threads=1
PYTHONPATH=tools/reference python3 -B -m unittest test_stale_soa test_compare_resolver_stale
```

The [collector](../../../tools/reference/capture_stale_soa.py) uses the S00
pinned assemblies and the existing development-only stale runner. Use
a fresh work directory at the producer revision. The isolated Rust build
enables fixture roots. Each run verifies the original assembly identities,
wire owners, direct original cache state, peer order, candidate counters
and response contents. Replaying the retained inputs reproduced the
compressed report byte for byte. Raw packets and private paths stay outside Git.

```sh
python3 -B tools/reference/native_stock_build.py "$work/stock" --target "$work/target"
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_stale_soa.py "$work/stock" "$work/paired"
unshare -Urn python3 -B tools/reference/capture_stale_soa.py "$work/stock" "$work/paired" --replay
```

The [offline regression](../../../tools/reference/test_stale_soa.py)
pins the submitted report and checks its recorded source. It rejects
changes to the zone, loaded assemblies, process identity, publication,
warm traffic, EDE, TTL, counts and order. The capture checks current
inputs as well. This evidence grants no MC/DC or acceptance credit.
