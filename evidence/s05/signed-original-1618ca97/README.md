# Signed reference replay at `1618ca97`

The connection pool documentation at `a286832d` changed the Rust source
snapshot. All eight Rust schedules shared the [rebuilt stock daemon](../denial-corpus-a286832d/build.json).
The nine comparisons used the same schedules, pinned assemblies and
[before-fix lifetime control](../denial-corpus-68dc24e0/before-build.json)
as the [previous replay](../signed-original-ad6263d4/README.md).

## Timing controls

The [reference and reporting-off timing rules](../signed-original-ad6263d4/README.md#timing-controls)
were unchanged. Both reference schedules used the same driver. All three
timed runs completed without retries. Both NSEC and NSEC3 returned
authenticated NXDOMAIN before the expiration midpoint and SERVFAIL with
AD clear and EDE 7 after it, in both schedule orders. The latest early
read finished 470 ms into the second. The earliest late read started
510 ms into the second. These are rounded observations. The verifier
uses the recorded nanoseconds to reject reads touching the midpoint.

Run the nine comparisons from the repository root with full Git history
and the reference dependencies.

```sh
python3 -B tools/reference/verify_s05_followups.py --signed-reference
```

## Observations for Q027 and Q040

| Schedule | Processes | Resolver replies | Upstream exchanges |
|---|---:|---:|---:|
| [Pinned Technitium reference](report.json.gz) | 254 | 634 | 1,526 |
| [Paired signed alias and MX outages](shapes.json.gz) | 8 | 64 | 72 |
| [Ordinary denial corpus](../denial-corpus-a286832d/report.json.gz) | 154 | 322 | 878 |
| [DS and DNSKEY lifetime pairs](../denial-corpus-a286832d/lifetimes.json.gz) | 104 | 392 | 446 before, 448 after |
| [Denial bounds with reporting](../denial-corpus-a286832d/bounds.json.gz) | 72 | 192 | 584 |
| [Denial bounds without reporting](integrated.json.gz) | 72 | 192 | 584 |
| [Signed address and denial outages](../stale-ttl-1618ca97/signed.json.gz) | 20 | 160 | 196 |
| [Complementary handoff and iteration sweep](../denial-handoff/1618ca97-report.json.gz) | 52 + 14 | 142 + 28 | 442 + 84 |
| [Insecure-child completion](../insecure-child-control/1618ca97-report.json.gz) | 8 | 40 | 104 |

For `S05-VALIDATION-002`, 184 of 322 ordinary replies matched on flags
and 116 matched on both flags and diagnostics. The reference sent 894
upstream requests for those replies. All 192 Rust boundary results
matched with reporting enabled and disabled. The latter run included
192 local authority controls.

Three [differences](../denial-handoff/README.md#results-and-limitations)
and seven [scope gaps](../RFC8198-REVIEW.md#remaining-scope-gaps) remain.
Independent review is pending. No new corpus IDs or deviations were
approved, and aggressive synthesis remains disabled.
