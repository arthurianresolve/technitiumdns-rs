# RRSIG expiry and signed validation at `36937aa4`

For Q040 and `S05-VALIDATION-002`, the [reference report](report.json.gz)
covers 254 processes, 634 replies and 1,526 upstream requests. The pinned
Technitium DNS library rounds fractional UTC seconds when converting
`TotalSeconds` to an unsigned integer in `DnsRRSIGRecordData.cs`.
An earlier attempt sampled the expiration second without controlling for
rounding. We excluded it because three cold reads returned SERVFAIL and
one returned NXDOMAIN.

For each of NSEC and NSEC3 in both schedule orders, the new control
separates the cold validation windows within the expiration second.

| Cold window | Cold and repeat observation | Upstream queries |
|---|---|---|
| Completed before 500 ms | NXDOMAIN with AD and signed authority data | Six cold, zero repeat |
| Started after 500 ms | SERVFAIL, AD clear, EDE 7 and empty answer and authority | Six cold, zero repeat |

The [checker](../../../tools/reference/verify_signed_original.py) rejects
a cold window touching or crossing the midpoint and either read leaving
the selected second. Both observations are specific to the reference.
The [ordinary Rust bounds](../denial-corpus-0ffdc971/bounds.json.gz)
and [co-hosted run](integrated.json.gz) each cover 192 replies and
584 peer requests. The co-hosted run adds 192 local controls.
The [shape comparison](shapes.json.gz) adds 64 replies and the
[signed outage replay](../stale-ttl-502ece5a/signed.json.gz) adds 160.
Both reference runs used the same driver binary and pinned assemblies.

The [ordinary corpus](../denial-corpus-0ffdc971/report.json.gz) still
matches the reference flags on 184 reads and both flags and diagnostics
on 116. The original made 894 peer requests and Rust made 878. The
[handoff](../denial-handoff/README.md) and [child completion](../insecure-child-control/README.md)
retain three differences and seven [capability gaps](../RFC8198-REVIEW.md#remaining-scope-gaps).
No additional corpus IDs or deviations have independent approval.
