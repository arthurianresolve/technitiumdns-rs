# Signed reference replay at `ad6263d4`

Producer `ad6263d4` ran the nine Q027 and Q040 comparisons against the
[stock build](../denial-corpus-e0250dfb/build.json) from `e0250dfb`.
This revision includes process descriptor reporting and the admission
documentation change. Both reference schedules used the same .NET driver
and pinned assemblies. Eight Rust schedules shared one audited fixture-root
daemon. The paired lifetime check retained the separate
[before-fix build](../denial-corpus-68dc24e0/before-build.json).

Run the checks from the repository root with the reference dependencies
and full Git history.

```sh
python3 -B tools/reference/verify_s05_followups.py --signed-reference
```

Omit the flag for all 43 S05 follow-ups. Both modes report every failure
and exit nonzero if any selected comparison fails.

## Timing controls

The [reference scheduler](../../../tools/reference/signed_reference_window.py)
prepares each timed fixture for the second after the next UTC boundary.
The reference host loads its anchor before the first read. The
[reporting-off collector](../../../tools/reference/capture_integrated_bounds.py)
now starts its daemon before that read too. Both timestamps must fall
inside the requested second. A cold reference expiration read must also
stay strictly on its assigned side of the midpoint.

Only a missed window retries. The scheduler keeps the same index and uses
a fresh fixture, anchor and process for each of at most three attempts.
The alias and MX comparisons pass the successful fixture to Rust. The
shared NSEC3 chain controls stay together. Other errors stop the capture.

During preparation on an earlier source tree, a reporting-off exchange
crossed a second boundary. Separate reference runs exhausted the retry
limit at the NSEC3 outage and at the early NSEC expiration read. A host
also rejected an inherited processor count of two. The launcher now
removes that override from the child so the single-CPU affinity applies.
Incomplete runs and timing diagnostics remain private.

The submitted reference, shape and reporting-off runs completed with
zero retries. The reference run started with the processor override set
to two in the parent and passed the host’s single-processor check. For
both NSEC and NSEC3, the early expiration read returned authenticated
NXDOMAIN and the late read returned SERVFAIL with AD clear and EDE 7
in both orders.

## Observations for Q027 and Q040

| Schedule | Processes | Resolver replies | Upstream exchanges |
|---|---:|---:|---:|
| [Pinned Technitium reference](report.json.gz) | 254 | 634 | 1,526 |
| [Paired signed alias and MX outages](shapes.json.gz) | 8 | 64 | 72 |
| [Ordinary denial corpus](../denial-corpus-e0250dfb/report.json.gz) | 154 | 322 | 878 |
| [DS and DNSKEY lifetime pairs](../denial-corpus-e0250dfb/lifetimes.json.gz) | 104 | 392 | 446 before, 448 after |
| [Denial bounds with reporting](../denial-corpus-e0250dfb/bounds.json.gz) | 72 | 192 | 584 |
| [Denial bounds without reporting](integrated.json.gz) | 72 | 192 | 584 |
| [Signed address and denial outages](../stale-ttl-ad6263d4/signed.json.gz) | 20 | 160 | 196 |
| [Complementary handoff and iteration sweep](../denial-handoff/ad6263d4-report.json.gz) | 52 + 14 | 142 + 28 | 442 + 84 |
| [Insecure-child completion](../insecure-child-control/ad6263d4-report.json.gz) | 8 | 40 | 104 |

For `S05-VALIDATION-002`, 184 of 322 ordinary replies matched on flags
and 116 matched on both flags and diagnostics. The reference sent 894
upstream requests for those replies. All 192 Rust boundary results
matched with reporting enabled and disabled. The latter run included
192 local authority controls.

Three [differences](../denial-handoff/README.md#results-and-limitations)
and seven [scope gaps](../RFC8198-REVIEW.md#remaining-scope-gaps) remain.
Independent review is pending. No new corpus IDs or deviations were
approved, and aggressive synthesis remains disabled.

The [previous comparison](../signed-original-444c2cfe/README.md)
predates process descriptor reporting.
