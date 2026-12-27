# Signed denial, lifetime and outage comparisons

**Technitium and Rust differed on 138 of 322 response flag words** in
the ordinary denial corpus. A further 68 flag matches had different
extended DNS errors (EDEs). These counts cover the same questions in
both orders. They measure compatibility, not correctness. The
[review corpus](../RFC8198-REVIEW-CORPUS.json) supplies the independent
expected verdicts. The [Rust replay](../denial-corpus-8564f04e/README.md)
and [Technitium replay](report.json.gz) use fresh synthetic signatures.

The three captures below used 330 isolated processes. They extend
Q027 and Q040 under `S05-STALE-001/002`, `S05-VALIDATION-001/002` and
`S05-DNSKEY-REUSE`. They add no new IDs to the 71 of 97 already
exercised. Aggressive admission and synthesis remain disabled. George
Dietrichsbruckner (MacArthur) has no recorded disposition on these results.

| Capture | Processes | Resolver replies | Peer exchanges | Local authority replies |
| --- | ---: | ---: | ---: | ---: |
| [Pinned Technitium](report.json.gz) at `90402015` | 250 | 626 | 1,502 | Outside schedule |
| [Paired signed shapes](shapes.json.gz) at `437e8df9` | 8 | 64 | 72 | Outside schedule |
| [Rust with co-hosted authority](integrated.json.gz) at `c82ed621` | 72 | 192 | 584 | 192 |

## Denial proofs and peer work

Each of 77 profiles ran cold and again in a fresh client exchange.
The entire sequence then ran in reverse with new keys and empty caches.
Five profiles also requested RRSIG directly. Two requested a second
name covered by the same intervals. Of 154 cold replies, 60 matched on
flags and 46 matched on both flags and EDE codes. On repeat, 110 and
66 matched respectively. All ten direct RRSIG refusals matched on flags
and differed on EDE. The four covered-name checks matched on both fields.

| Case or family | Pinned Technitium | Rust |
| --- | --- | --- |
| Exact NSEC owner, five bitmaps | All five cold NSEC queries returned NOERROR with AD. Variants 2 and 4 also carried EDE 12 and changed to SERVFAIL on repeat. Direct RRSIG returned REFUSED and EDE 21 without a peer request. | NSEC returned SERVFAIL in every variant. Direct RRSIG returned REFUSED without EDE or peer traffic. Only the [library tests](../../../crates/tdns-resolver/tests/denial_review.rs) exercised the RRSIG validator directly. |
| Child SOA with parent interval or sibling wrap | Both returned NXDOMAIN with AD on both reads. | Both returned SERVFAIL. The parent-signed interval has endpoints outside the child. Nested signer checks with endpoints inside the child remain separate. |
| DNAME | NSEC and NSEC3 returned authenticated A NODATA at the owner. Below it NSEC returned authenticated NXDOMAIN twice. NSEC3 returned NXDOMAIN with AD and EDE 12 then SERVFAIL. | Owner NODATA authenticated. Both descendant denials failed. An actual redirection and a denial at a CNAME target need separate cases. |
| NSEC3 opt-out | The published name error, wildcard answer and wildcard denial all set AD. A complete opt-out DS denial set AD. Omitting the closest provable encloser gave NOERROR with AD and EDE 12 then SERVFAIL. | Opt-out dependence cleared AD. Complete DS denial returned NOERROR and incomplete DS denial failed. |
| NSEC3 endpoints and parameters | Short, long or malformed owners, short, long or empty successors, mixed salt or iteration counts and both orders of two complete chains returned NXDOMAIN with AD. Mixed zones gave EDE 12 then SERVFAIL. | Those shapes returned SERVFAIL. Each complete chain authenticated in isolation. |
| Unknown algorithm and reserved flag | Algorithm 253 gave SERVFAIL with EDE 0 and 13. Flag 2 gave authenticated NXDOMAIN. | Both produced timeout diagnostics. The dispatch and timeout paths do not establish validator rejection. |
| Valid signature with an invalid spare | NXDOMAIN with AD clear on the first read and set on repeat. | Both reads set AD. This case does not cover divergent rollover policies. |

Across 24 profiles per pass Technitium returned the supplied denial with
AD and EDE 12 on the cold query, then SERVFAIL with EDE 12 without
another peer exchange. The offline checks bind the observed signatures
to their signer, owner, type and validity window. The valid and mismatched
parent DS controls retained the same signed leaf and all other chain data.

| Physical work across both orders | Technitium | Rust |
| --- | ---: | ---: |
| Cold exchanges | 890 | 866 |
| Immediate repeat exchanges | 0 | 4 |
| Covered-name exchanges | 4 | 8 |
| Direct RRSIG exchanges | 0 | 0 |
| All exchanges | 894 | 878 |
| DNSKEY requests within that total | 444 | 434 |

The four Rust repeat requests were for expired or future signatures.
Both resolvers sent a new leaf request for each covered name. Rust
also requested the zone DNSKEY. With a wrong parent DS, Rust retried the
child DNSKEY twice and queried the leaf NS. Technitium made one child
DNSKEY request. With the AD-only assertion, Rust queried three NS names
and Technitium queried one extra DS. Verdicts and dispatch differ, so
these totals cannot isolate the effect of DNSKEY reuse or establish a
performance ranking. The [BIND comparison](../S05-DNSKEY-REUSE-48BBEC4.md)
has a different workload.

## TTL and signature boundaries

The 36 [denial profiles](../../../tools/reference/denial_bound_cases.py)
ran twice per implementation. The [reporting-off comparison](../../../tools/reference/verify_integrated_bounds.py)
checked every Rust reply and upstream request against the reporting-on
schedule, allowing for fresh keys. Each query was followed by an
authoritative A query returning `192.0.2.77` without peer traffic.
Only the [reporting-on run](../denial-corpus-8564f04e/bounds.json.gz)
measured internal occupancy. The co-hosted zone is a routing control.
The signed forwarder responses came from a separate loopback fixture.

- With a zero or three-second limit on the proof, selected RRSIG, RRSIG
  original TTL, SOA, SOA signature or SOA minimum, Rust limited the entire
  denial and refetched at expiry. Technitium refetched only for SOA TTL
  and minimum. It rendered a received zero TTL as two seconds. An original
  TTL of zero inside the signature left the received TTL of 60 visible.
- At the precise expiration second both authenticated a newly received
  denial. Rust returned TTL zero and refetched on repeat. Technitium
  returned TTL 60 twice with one leaf exchange. Both rejected signatures
  strictly outside the window. Inception controls authenticated.
- Sixteen additional Technitium processes varied DS and DNSKEY data and
  signature TTLs independently between zero or five seconds and 60.
  Expired data triggered one DS request or two DNSKEY requests. When only
  the signature TTL elapsed, Technitium returned AD and EDE 3 with a
  two-second signature TTL and no new peer work, even with serve-stale off.
  The [Rust reuse checks](../denial-corpus-647fc959/README.md#paired-observations)
  include forced eviction and a one-entry reuse budget. The original
  positive controls measure ordinary client caching without forced eviction.

## Outages and signed answer shapes

At second zero the peer supplied a verified answer. It returned SERVFAIL
during the outage and made a replacement available at second five.

- In eight Technitium processes the selected signature expired at second
  four. The one-second A and AAAA answers kept AD and EDE 3 at expiry,
  with TTL eight after the ten-second reset. The cached NSEC and NSEC3
  denials kept AD without EDE. None queried the recovered peer at second
  five. [Rust](../stale-ttl-d465cf5e/README.md#exact-signature-expiry)
  withheld all four at expiry and published the replacement after recovery.
  Both used advertised stale TTL two for addresses. The negative Rust
  controls used 86,400, Technitium two. Neither served a stale denial
  under the advertised stale TTL.
- In the [paired comparison](../../../tools/reference/verify_signed_shapes.py)
  the signatures stayed valid for an hour. Each pair used the same chain,
  CNAME-to-AAAA or MX answer, and replacement. The inputs had TTL one,
  a 20-second stale window and advertised TTL two. Technitium returned
  the old generation with AD and EDE 3 after failure, including when
  the replacement was available. Rust restricted authenticated stale
  delivery to [direct A and AAAA](../../../crates/tdns-resolver/src/reply.rs#L399).
  The four outage reads returned SERVFAIL with AD clear and EDE 22 and 13.
  Rust served the replacement at TTL 20 twice, the second time without
  peer work. The phase named `expiration` is the fourth-second read in
  this schedule. No signature expired in this pair. Rust reads at 2.1,
  3.3, 4.5 and 5.7 seconds avoid racing its one-second failure cache.

## Reproduction and exclusions

The [reference collector](../../../tools/reference/capture_signed_original.py)
checks the pinned DnsServer and TechnitiumLibrary revisions, .NET SDK
10.0.405, four assembly identities and digests, and runtime 10.0.16.
The [host](../../../tools/reference/ResolverSignedHost.cs) uses a validating
root forwarder, one CPU and a disposable trust anchor. The private key
objects stay in memory. Raw logs, configurations and executable files
stay outside Git. Only normalized synthetic observations are included.

The first exploratory run stopped when the typed decoder rejected the
empty NSEC3 successor. The final collector requires an exact owner, class,
wire value and single parse error before restoring that record from the
fixture. The pilot also exposed a race when retrying at exactly one
second. The paired schedule separates those reads by 1.2 seconds. A
failed host build omitted the reflection import and produced no trials.
The corrected host built without warnings or errors. No pilot rows
contribute to the reports.

Run these offline with the producer commits available.

```sh
python3 -B tools/reference/verify_signed_original.py
python3 -B tools/reference/verify_signed_shapes.py
python3 -B tools/reference/verify_integrated_bounds.py
PYTHONPATH=tools/reference python3 -B -m unittest test_signed_original test_archive_qualification
```

For fresh capture, use the private pinned reference tree, the audited
[fixture-root daemon build](../denial-corpus-8564f04e/build.json), dnspython
2.9.2 and cryptography 51.0.1. Supply new private output directories.
The collectors check the network namespace before creating listeners.
The reports include generation times and fresh signature digests, so
repeat captures require separate review and digest pins.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn "$PY" -B tools/reference/capture_signed_original.py --private "$PRIVATE" --output "$OUT/original"
unshare -Urn "$PY" -B tools/reference/capture_signed_shapes.py --private "$PRIVATE" --binary "$BINARY" --output "$OUT/shapes"
unshare -Urn "$PY" -B tools/reference/capture_integrated_bounds.py --binary "$BINARY" --output "$OUT/integrated"
```
