# Signed validation lifetimes at `647fc959`

**A 15-second signature could authorize a 59-second reply after eviction.**
The earlier validator capped the reply but stored the verdict before applying
the received RRSIG TTL. The corrected validator takes the minimum before
storage and on each read. It checks wall time as well as monotonic age.
A positive cache minimum cannot keep a zero-lifetime signed verdict alive.

## Paired observations

The [six lifetime cases](../RFC8198-REVIEW-CORPUS.json) under
`S05-VALIDATION-002/DS-REUSE-RECEIVED-TTL` used 13 schedules each with
positive reuse disabled and with one entry. The [collector](../../../tools/reference/capture_validation_lifetimes.py)
ran the [previous build](../denial-corpus-608c18b5/build.json) and
[corrected build](build.json) against the same freshly signed fixture,
then repeated the profiles in reverse order with new keys and reversed
the order of the builds. The [typed observations](lifetimes.json.gz)
cover 52 pairs, 104 fresh processes and 392 client replies. The peer
received 446 requests from the prior build and 448 from the corrected one.

| Input or control | Observed result |
| --- | --- |
| First DS TTL 60, selected RRSIG TTL 15, then both 60 | After a DNSKEY lookup displaced the answer, the prior build returned 59 seconds. The corrected build returned 14. Both contacted the DS peer again. |
| First DS TTL 15, selected RRSIG TTL 60 | Both returned 14 on the later read. Shortening either received TTL to five on a fresh response capped both output records at five. |
| Fresh DS or selected signature TTL zero | The current signed reply kept AD with TTL zero. Repeats reached the peer. Neither positive DS admission nor an increase in retained bytes occurred. |
| First selected signature TTL zero, followed by 60 | With positive reuse off, the corrected build fetched the parent DNSKEY on the second read in both orders. These two requests account for the difference in total work. The separate one-entry store could supply the key when enabled. |
| Expired or future replacement signature | With unchanged DS data, both returned SERVFAIL, EDE 6 and AD clear. The same-signature wall-clock controls are separate library tests. |
| DNSKEY, SOA, NSEC and NSEC3 | After a 15-second initial signature limit, the older build returned 59 and the corrected build returned 14. The signed NSEC and NSEC3 responses used `absent.corpus.example. A` and returned NXDOMAIN with AD set. |

The answer cache held one entry. The separate positive validation store
had a 65,536-byte budget when enabled. Version 3 resource snapshots show
2,322 reserved bytes for the DS result and 2,306 for its parent DNSKEY.
A zero-lifetime DS left the parent key and its charge unchanged. These
are aggregate measurements in a controlled single-entry store.
The internal verdict cache has no occupancy counter. Peer work and
returned TTLs expose the effect of its reuse.

## Regression and coverage

With the runtime at `45e0ce2d` and the three new [signed tests](../../../crates/tdns-resolver/tests/validation_reuse.rs),
eight tests passed and three failed. After 1.1 seconds the later DS TTL
was 58 despite the initial 15-second signature. A zero signature under
a 30-second floor failed the fresh-validation check. Moving the validator's
clock before inception left the same DS Secure. The fixed suite passed
all 11 cases, including forward and backward clock changes. The test clock
is local to the task. The host clock stayed unchanged.

The [ordinary denial replay](report.json.gz) repeated the [frozen plan](../denial-corpus-608c18b5/plan.json)
and reproduced the [earlier results and diagnostic limits](../denial-corpus-608c18b5/README.md).
It covered 59 IDs, 154 fresh processes, 322 replies and 878 peer queries.
The lifetime family adds six distinct IDs. **65 of 97 IDs have run and
32 remain outside these two schedules.** A question reaching the daemon
does not establish that it reached validation. Direct RRSIG dispatch,
unsupported-parameter timeouts and untested family variations remain open.

The locked Rust 1.99.1 workspace suite passed 1,121 tests with 16 ignored.
Formatting and workspace all-target Clippy with warnings denied passed.
These are functional checks. Pinned Technitium comparisons, integrated
requalification, MC/DC and independent review remain open. No aggressive
proof admission or synthesis is enabled.

## Reproduction

Run offline verification from the repository root with Git history.

```sh
python3 -B tools/reference/verify_denial_corpus.py
python3 -B tools/reference/verify_validation_lifetimes.py
PYTHONPATH=tools/reference python3 -B -m unittest test_validation_lifetimes test_denial_corpus
cargo +1.99.1 test --locked --offline -p tdns-resolver --features fixture-roots --test validation_reuse --test denial_review
```

For live repetition, use the two digest-matched fixture-root daemons, the
locked build settings in each manifest and the capture sources at
`e8ceb5db`. The ordinary denial capture used `429c24be`. Both procedures
use dnspython 2.9.2, cryptography 51.0.1 and separate Linux network
namespaces. Set the executable paths and a fresh private output directory.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_validation_lifetimes.py \
  --before "$BEFORE" --after "$AFTER" --output "$OUT/lifetimes.json.gz"
unshare -Urn python3 -B tools/reference/capture_denial_corpus.py \
  --binary "$AFTER" --build evidence/s05/denial-corpus-647fc959/build.json \
  --output "$OUT/ordinary"
```
