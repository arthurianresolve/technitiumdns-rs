# Signed reference replay at `e2446ad6`

All nine Q027 and Q040 checks passed. The eight Rust schedules shared
the [fixture-root daemon](../denial-corpus-c1ee97d7/build.json) built at
`c1ee97d7`. The [previous comparison](../signed-original-1618ca97/README.md)
and [before-fix lifetime control](../denial-corpus-68dc24e0/before-build.json)
retain their original source bindings.

## Timing controls

The [timing rules](../signed-original-ad6263d4/README.md#timing-controls)
were unchanged. The reference and reporting-off collectors rejected runs
when their checkout changed during capture. Both schedules completed
again in an isolated checkout. The rejected runs remain private and
supply no observations below.

Run `python3 -B tools/reference/verify_s05_followups.py --signed-reference`
with full Git history and the reference dependencies.

## Observations for Q027 and Q040

| Schedule | Processes | Resolver replies | Upstream exchanges |
|---|---:|---:|---:|
| [Pinned Technitium reference](report.json.gz) | 254 | 634 | 1,526 |
| [Paired signed alias and MX outages](shapes.json.gz) | 8 | 64 | 72 |
| [Ordinary denial corpus](../denial-corpus-c1ee97d7/report.json.gz) | 154 | 322 | 878 |
| [DS and DNSKEY lifetime pairs](../denial-corpus-c1ee97d7/lifetimes.json.gz) | 104 | 392 | 446 before, 448 after |
| [Denial bounds with reporting](../denial-corpus-c1ee97d7/bounds.json.gz) | 72 | 192 | 584 |
| [Denial bounds without reporting](integrated.json.gz) | 72 | 192 | 584 |
| [Signed address and denial outages](../stale-ttl-e2446ad6/signed.json.gz) | 20 | 160 | 196 |
| [Complementary handoff and iteration sweep](../denial-handoff/e2446ad6-report.json.gz) | 52 + 14 | 142 + 28 | 442 + 84 |
| [Insecure-child completion](../insecure-child-control/e2446ad6-report.json.gz) | 8 | 40 | 104 |

All 192 boundary replies matched across the reporting modes. The
reporting-off run also verified 192 local authority replies. The
[three differences](../denial-handoff/README.md#results-and-limitations)
and [seven scope gaps](../RFC8198-REVIEW.md#remaining-scope-gaps) remain
open for independent review. Aggressive synthesis remains disabled.
