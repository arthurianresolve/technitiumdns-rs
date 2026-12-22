# NSEC3 during an ML-DSA-44 KSK rollover

Q044 case `S05-PQ-DNSSEC-001`. At `0ead5a3`, the [encrypted BIND
rollover](PQ-DNSSEC-BIND-KSK-ENCRYPTED-5FE8C5F.md) ran twice over hybrid DoT
and twice over HTTP/2 DoH with NSEC3 in the child zone. BIND independently
verified all signed publications. The fixture used zero iterations, no salt,
and no opt-out.

The persistent daemon authenticated the A, NXDOMAIN, and NODATA replies before
and after DS cutover. Authenticated NXDOMAIN carried three NSEC3 records and
NODATA carried one. Their owners, complete NSEC3 data, and ML-DSA-44 signature
hashes matched direct authoritative replies. When only the retired KSK signed
the DNSKEY RRset, all three queries returned SERVFAIL and EDE 6 with AD clear.
After repair, a fresh daemon authenticated the new chain during the persistent
daemon's four-second failure backoff. The persistent daemon recovered after
the backoff expired.

The four trials produced 180 replies. All 72 warm reads and all 12 reads
during failure backoff made zero upstream requests. In the retired-signature
phase, cold NXDOMAIN made 10 upstream requests over DoT or eight over DoH,
with four DNSKEY requests and two NS lookups on each route. Cold NODATA made
six requests on either route. These counts extend the Q040 peer-work evidence.
[Typed replies and upstream requests](pq-dnssec-bind-ksk-nsec3-0ead5a3.json)

The offline verifier checks the earlier TCP and NSEC profiles alongside the
NSEC3 profile. Its ten controls include a changed NSEC3 algorithm identifier,
a missing proof, and an authenticated-data flag on a failed denial.
The [mixed-view replay](PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) repeated this
schedule through two concurrent views. Other NSEC3 configurations and
independent review remain open.

```sh
python3 -B tools/reference/check_bind_ksk.py --bind-build "$BIND_SIGNING_BUILD" --encrypted-named "$BIND_DOH_NAMED" --nsec3
python3 -B tools/reference/check_bind_ksk.py --verify evidence/s05/pq-dnssec-bind-ksk-nsec3-0ead5a3.json
```
