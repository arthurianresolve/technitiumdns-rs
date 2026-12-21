# Scoped refresh and publication verification

19 December 2026. S05 and S06 remain open.

## S05-STALE-002 and S05-ECS-001

The [cache regression](../../crates/tdns-resolver/src/pool/tests.rs) uses three
prefixes per address family. It checks absent ECS, reported zero and a
nonzero covering scope. A failed refresh for a covered prefix records a
one-second failure under the requested key. The test visits both sides of
that deadline without sleeping. Failure on the exact key sets a 15-second
retry. A fresh narrower answer must leave the other prefix eligible for
the broad stale answer. A different route cannot use that answer.

The [instrumented job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50453847008/job/155677868190)
first ran the ordinary daemon twice. It then inserted the [publication observer](../../tools/reference/cache_observer.rs)
into a disposable checkout, built a different executable and repeated the
frozen client queries in two fresh namespaces. The [driver](../../tools/reference/observe_cache.py)
checks typed client results, peer records and TTL drift against the ordinary
build. The instrumented version records the scoped index and exact cache
entry after publication and worker removal. Only the disposable build has
the logging code.

The [two records](resolver-ecs-zero-denial-native-current-571d814/cache.json)
agree for both NXDOMAIN and NODATA. The original source prefix was 25 and
the outbound prefix was 24. Both synthetic names followed this sequence.

| Publication | Retained networks after publication | Exact entry |
|---|---|---|
| Prime broad | 198.51.0.0/16 | Yes |
| Prime disjoint | 198.51.0.0/16 and 203.0.113.0/24 | Yes |
| Deny covered with TTL zero | 203.0.113.0/24 | No |
| Read covered again | 198.51.100.0/24 and 203.0.113.0/24 | Yes |

The fifth client read used the disjoint entry with no additional peer work.
No publication retained a failure or a running flight for its key. The
stale age limit in the record is derived from the stored TTL and the
configured window. It is not a measured signature expiry. The ordinary
[comparison](resolver-ecs-zero-denial-native-current-571d814/comparison.json)
still reports no direct observation in the stock executable. The two
instrumented runs supplement that record. Their six mutation controls cover
client and outbound prefixes, entries, worker state, failure and exact hit.
These observations do not cover the full signed, source, route and view
matrix or approve the recorded SOA and ECS differences.

## S06-PUBLISH-001

The [preview](../../crates/tdns-authority/src/preview.rs) is a Rust library API.
It owns the proposed manifest and pins the inspected snapshot. The caller
can inspect changed origins, added and removed zones, serials, catalogue
ownership and the local-zone switch without publishing. Publication checks
snapshot identity inside the store writer lock and runs normal successor
and deployment validation. The existing reload path is unchanged.

The [regression](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50451595810/job/155670766523)
checked ownership conflict, removal, an intervening publication and rejection
of a now-stale proposal with a higher generation. The recovered DNS serial,
CNAME and address matched the last committed version. This is a reopen
test. It does not simulate power loss.

## Signed replay

[Job 155665762978](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50450009439/job/155665762978)
failed because the signed driver installed a service observer with an
incompatible argument list. The signed driver now uses the native fallback
observer. [Job 155668315990](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50450820509/job/155668315990)
then exposed a second mismatch. At that checkpoint Rust emitted EDE 33 even
for an unsigned leaf on a globally nonvalidating route. The [later correction](FAILURE-CACHE-REVIEW.md#negative-trust-anchor-disclosure) limits local EDE 33 to a conditional validation exception. Only RRSIG presence depends on the leaf being signed.
The [corrected trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50451350327/job/155669985671)
ran 33 routes twice and retained 64 additional-signature observations.
