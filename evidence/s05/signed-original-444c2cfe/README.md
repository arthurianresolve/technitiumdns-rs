# Signed reference replay after the UDP admission fix

Producer `444c2cfe` used the [stock build](../denial-corpus-7212323b/build.json)
from `7212323b`. Both revisions contain the UDP admission change at
`e3326582`. The two reference runs used the same .NET driver and pinned
assemblies. The eight Rust schedules shared the audited fixture-root
daemon. The paired lifetime check also used the separately pinned
[before-fix image](../denial-corpus-68dc24e0/before-build.json).

## Timing controls

Earlier runs stopped at the first inception check or the first alias
profile when startup left too little time for the measured exchange.
The [scheduler](../../../tools/reference/signed_reference_window.py)
now prepares the fixture for the second after the next UTC boundary.
The host loads its anchor before the scheduled read. Both timestamps
must fall within the requested second. A cold expiration read touching
the 500 ms midpoint fails the half-second check.

A missed window retries only that profile, at the same schedule index,
up to three attempts total. Each attempt starts with a fresh fixture,
anchor and process. Rejected attempts and their timing diagnostics stay
in the private capture directory. Other exceptions stop the capture.
Only the successful fixture reaches the paired Rust process.

Two early NSEC expiration attempts missed the midpoint during a separate
pre-admission trial. They were excluded. The post-admission reference
and shape runs completed without retries. Both NSEC and NSEC3 returned
authenticated NXDOMAIN before the midpoint and SERVFAIL with AD clear
and EDE 7 after it, in both schedule orders. The [offline verifier](../../../tools/reference/verify_signed_original.py)
checks those windows and outcomes independently.

## Observations for Q027 and Q040

| Schedule | Processes | Resolver replies | Upstream exchanges |
|---|---:|---:|---:|
| [Pinned Technitium reference](report.json.gz) | 254 | 634 | 1,526 |
| [Paired signed alias and MX outages](shapes.json.gz) | 8 | 64 | 72 |
| [Ordinary denial corpus](../denial-corpus-7212323b/report.json.gz) | 154 | 322 | 878 |
| [DS and DNSKEY lifetime pairs](../denial-corpus-7212323b/lifetimes.json.gz) | 104 | 392 | 446 before, 448 after |
| [Denial bounds with reporting](../denial-corpus-7212323b/bounds.json.gz) | 72 | 192 | 584 |
| [Denial bounds without reporting](integrated.json.gz) | 72 | 192 | 584 |
| [Signed address and denial outages](../stale-ttl-444c2cfe/signed.json.gz) | 20 | 160 | 196 |
| [Complementary handoff and iteration sweep](../denial-handoff/444c2cfe-report.json.gz) | 52 + 14 | 142 + 28 | 442 + 84 |
| [Insecure-child completion](../insecure-child-control/444c2cfe-report.json.gz) | 8 | 40 | 104 |

For `S05-VALIDATION-002`, 184 of 322 ordinary replies matched on flags
and 116 matched on both flags and diagnostics. The reference sent 894
upstream requests for those replies. All 192 Rust boundary results
matched with reporting enabled and disabled. The latter run included
192 local authority controls.

Three [differences](../denial-handoff/README.md#results-and-limitations)
and seven [scope gaps](../RFC8198-REVIEW.md#remaining-scope-gaps) remain.
Independent review is pending. No new corpus IDs or deviations were
approved, and aggressive synthesis remains disabled.

Run the nine checks from the repository root with the pinned Python
dependencies and complete Git history.

```sh
for check in signed_original signed_shapes denial_corpus validation_lifetimes \
    denial_bounds integrated_bounds signed_stale_ttl denial_handoff insecure_child
do
    python3 -B "tools/reference/verify_${check}.py" || exit 1
done
```
