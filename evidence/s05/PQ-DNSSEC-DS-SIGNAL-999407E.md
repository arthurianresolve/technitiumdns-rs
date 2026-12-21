# Strict DNSSEC delegation lookup reuse at `999407e`

For Q044 (`S05-PQ-DNSSEC-002`), a strict validation could fetch a signer
zone's DS once to authenticate its DNSKEY RRset and again to determine
whether the zone advertised a usable PQ delegation. The focused regression
at the pre-change runtime observed two queries for the same DS in a single
checked A lookup.

The strict DNSSEC handle now keeps up to 16 authenticated DS signals for one
validation request. Admission requires an exact positive DS RRset and its
authenticated signature. The signal expires at the earliest applicable TTL
from lookup start and must still be inside the signature validity interval.
The policy lookup still checks every required suffix, using the existing
authenticated lookup whenever it has no live signal. Each new validation
starts with its own table. [Implementation](../../vendor/hickory-net/src/dnssec/mod.rs) ·
[Focused regressions](../../vendor/hickory-net/src/dnssec/handle_tests.rs)

The focused suite verified one DS query for the first checked A lookup and a
fresh DS query for a distinct AAAA lookup. It also checked zero TTL, the
monotonic TTL boundary, both signature time boundaries, insecure proof,
foreign owner and truncated response controls. Functional observations are
separate from compiled MC/DC review.

| Replay | Result |
|---|---|
| Algorithms 14–19 | All 42 typed workloads matched the earlier replay in two isolated runs. [Record](pq-dnssec-algorithms-999407e.json) |
| Advertised-PQ policy | Across 55 scenarios in two isolated runs, each scenario used fewer cold peer queries. The total fell from 1,347 to 1,042 queries per run. Client outcomes, warm peer work, CD and the hybrid DoT controls matched the prior record. [Before](pq-dnssec-policy-6b4d61c.json) · [After](pq-dnssec-policy-999407e.json) |
| Signed ECS overlap | The ordinary view remained at 16 cold peer queries, and the strict view dropped from 32 to 16. The 256 client reads retained the expected addresses, ECS scope and expiry behavior. [DoT](resolver-signed-ecs-overlap-dot-999407e.json) · [DoH](resolver-signed-ecs-overlap-doh-999407e.json) |
| PowerDNS Recursor | The repeated ten-scenario comparison checked 444 client replies, including the authenticated NSEC and NSEC3 alias-target denials and the ordinary/strict mixed-signature outcomes. [Record](pq-dnssec-powerdns-recursor-999407e.json) |

The peer-count comparisons apply to these synthetic fixtures. The pinned
Technitium server has an ordinary DNSSEC comparison for the signed scope
schedule. A pinned-original advertised-PQ policy comparison and independent
review remain open. [Pinned scope comparison](RESOLVER-DOT-ECS-CANDIDATE.md#pinned-technitium-signed-scope-comparison)

```sh
(cd vendor/hickory-net && cargo +1.99.1 test --locked --offline --lib \
  --features dnssec-aws-lc-rs,tokio)
```
