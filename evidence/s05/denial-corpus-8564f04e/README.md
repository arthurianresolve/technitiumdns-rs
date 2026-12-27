# Q040 signed denial lifetimes and NSEC3 parameter sets

**The three schedules exercised 71 of the 97 corpus IDs.** The
[fixture-root daemon](build.json) at `8564f04e` includes the resolver
correction at `3d2df51c`. It ran in isolated loopback namespaces.
The [review dossier](../RFC8198-REVIEW.md) keeps the 26 other IDs, family
variations, pinned Technitium comparison and independent review open.
These runs exercise ordinary resolution. Aggressive proof admission and
synthesis remain disabled.

## What changed at expiration

At the exact expiration second, RFC 4035 §5.3.1 still permits a fresh
signature check. The remaining authenticated lifetime is zero under §5.3.3.
The validator included that second, but the resolver applied its strict
cache check to fresh results too.

The [baseline](bounds-before.json.gz) recorded SERVFAIL, EDE 6 and a
retained failure for both NSEC and NSEC3. An immediate repeat made no
peer request. The [corrected replay](bounds.json.gz) returned NXDOMAIN
with AD set and TTL zero on the SOA, denial and both signatures. No
answer or failure entry remained. Each repeat requested the leaf and its
DNSKEY again. Both passes required the two complete client exchanges to
fall within the exact signed second. The host clock was unchanged.

The [resolver](../../../crates/tdns-resolver/src/reply.rs) uses one
wall-clock reading for signature eligibility and outgoing TTLs. Cached
and stale replies still require time strictly before expiration. The
serial-number regression covers both ordinary and wrapping intervals.
These daemon checks cover immediate refetch. The [later outage replay](../stale-ttl-d465cf5e/README.md#exact-signature-expiry)
also verified that the daemon withheld cached denials and stale addresses
at equality. It extends an existing ID.

## Observations

| Schedule | Scope and result |
| --- | --- |
| [Ordinary replay](report.json.gz) | The [77 frozen profiles](../denial-corpus-608c18b5/plan.json) ran in both orders. The 59 IDs accounted for 154 processes, 322 replies and 878 peer queries. [Dispatch and timeout limits](../denial-corpus-608c18b5/README.md#what-the-two-passes-establish) still apply. |
| [Received DS and signature lifetimes](lifetimes.json.gz) | The [six prior DS reuse cases](../denial-corpus-647fc959/README.md#paired-observations) repeated across 104 processes and 392 replies. The earlier and corrected builds made 446 and 448 peer queries respectively. |
| [Six new IDs](bounds.json.gz) | Each build ran 36 profiles in both orders with 72 fresh daemon processes, 192 replies and 66 trust anchors. Peer work rose from 576 to 584 requests because four exact-expiration repeats each made two new queries. |

For `S05-VALIDATION-002/R8198-LIFETIME`, the limiting field varied
independently across the denial TTL, selected signature TTL, Original TTL,
SOA TTL, SOA signature TTL and SOA MINIMUM. Both proof types returned
three seconds cold, two seconds after aging, and three after refetch.
Zero in any field prevented answer retention. Exact inception succeeded.
Expired and future signatures returned SERVFAIL with AD clear and EDE 6.

For `R8198-NSEC3-SHAPE/multiple-complete-parameter-sets`, each complete
one-owner chain authenticated on its own. Both orders of the same two
signed chains together returned SERVFAIL and EDE 6. The ordinary answer
store retained a diagnostic entry charged at 3,263 bytes. Repeats required
no new peer work. This records the mixed-set rejection policy for review.

## Reproduction

The [collector](../../../tools/reference/capture_denial_bounds.py) at
`c50d44da` produced the baseline using the [previous build](../denial-corpus-647fc959/build.json).
For the corrected runs, rebuild at `8564f04e` with
[the stock build recipe](../../../tools/reference/native_stock_build.py).
At `a7330b6f` use dnspython 2.9.2 and cryptography 51.0.1. Set `STOCK` to
the retained build directory, `OLD` to the [digest-matched earlier daemon](../denial-corpus-608c18b5/build.json)
and `OUT` to a new private directory. Keep the build artifacts and raw
trial logs outside Git.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_denial_bounds.py \
  --binary "$STOCK/tdnsd" --output "$OUT/bounds"
unshare -Urn python3 -B tools/reference/capture_denial_corpus.py \
  --binary "$STOCK/tdnsd" --build "$STOCK/build-record.json" --output "$OUT/ordinary"
unshare -Urn python3 -B tools/reference/capture_validation_lifetimes.py \
  --before "$OLD" --after "$STOCK/tdnsd" --output "$OUT/lifetimes.json.gz"
```

Run the offline checks from the submitted revision with Git history.

```sh
python3 -B tools/reference/verify_denial_bounds.py
python3 -B tools/reference/verify_denial_corpus.py
python3 -B tools/reference/verify_validation_lifetimes.py
PYTHONPATH=tools/reference python3 -B -m unittest test_denial_bounds test_denial_corpus test_validation_lifetimes
cargo +1.99.1 test --locked --offline -p tdns-resolver --features fixture-roots
```
