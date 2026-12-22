# Ordinary and strict DNSSEC views during NSEC3 rollover

Q044 case `S05-PQ-DNSSEC-002`. At `921e83b`, a single persistent Rust
daemon served ordinary and advertised-PQ validation views during the six
ML-DSA-44 KSK publications in the [BIND NSEC3 replay](PQ-DNSSEC-BIND-KSK-NSEC3-0EAD5A3.md).
The client addresses selected the views. Each view used a separate upstream
source address against the same BIND authority. Both views received the same
questions and the same authority data.

Each encrypted transport ran once with each view first. After priming one
view, the replay observed its warm response and then sent the same question
to the other view. The second view reached BIND from its own configured
source address while the first view's cache entry was still live. The verifier checks the recorded
read intervals against the record TTL or failure backoff. It also checks
that each upstream request came from the expected route. The longest interval
from the first view's cold A request to the last cold reply in the second view
was 196 ms against the two-second record TTL.

Both views authenticated A, NSEC3 NXDOMAIN and NODATA through the valid
publications. Both returned SERVFAIL and EDE 6 with AD clear when only the
retired KSK signed the DNSKEY RRset. After repair, fresh daemon controls
authenticated the chain while the persistent daemon served its cached
failures in both views. The persistent daemon recovered after the configured
four-second failure backoff.

The four trials produced 360 replies. All 144 warm and 24 backoff reads
made zero upstream requests. The offline verifier rejected thirteen
controls, including wrong-view peer attribution, reversed priming order,
and a cold read delayed beyond the other view's cache lifetime.

[Typed replies and upstream requests](pq-dnssec-bind-ksk-views-921e83b.json)

The signed fixture gives both policies the same validation outcome. The
separate [shared BIND policy replay](PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views)
shows distinct outcomes when valid classical data accompanies an invalid PQ
signature. A rollover fixture with divergent policies, applicable pinned
Technitium comparison, and independent review remain open.

```sh
python3 -B tools/reference/check_bind_ksk.py --bind-build "$BIND_SIGNING_BUILD" --encrypted-named "$BIND_DOH_NAMED" --nsec3 --mixed-views
python3 -B tools/reference/check_bind_ksk.py --verify evidence/s05/pq-dnssec-bind-ksk-views-921e83b.json
```
