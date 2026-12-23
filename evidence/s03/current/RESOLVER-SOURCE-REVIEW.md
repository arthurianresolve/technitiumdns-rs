# Resolver source review at the S03 pinned snapshot

This review uses `crates/tdns-resolver/src/backend.rs` and `src/lib.rs` at
runtime commit `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`, default Linux
features. The [source-review table](shared-source-review.tsv) pins both exact
file hashes and classifies all 128 and 181 exported shared spans respectively.
All 309 are proposed critical. No classification supplies a pair, an
independent approval or an exclusion.

The native backend and explicit-peer forwarder implement different runtime
paths. Source binding, encrypted endpoint identity, request deadlines and
UDP fallback belong to S03. Validation boundaries, cache and stale admission,
ECS provenance and shared-work ownership also belong to their S05 scopes.
The table preserves these shared responsibilities. In particular, a matched
client answer cannot establish that an ECS scope, unchecked client or
completed worker used the right cache or in-flight identity.

## Additional source-only obligations

The following source occurrences are not independently established by the
exported branch at their enclosing caller. A mapped call to `is_some_and`,
`any`, `filter` or `matches!` does not automatically observe its callback or
pattern arms. Each needs occurrence mapping, a scope decision and, when
critical, observations of the actual evaluated predicate.

| Source decision ID | File and line | Obligation |
| --- | --- | --- |
| `SRC-BACKEND-ECS-QUERY-TYPE` | backend.rs:92 | DNSKEY/DS request filter and its guarded single-question pattern before attaching ECS |
| `SRC-BACKEND-TRACE-RCODE` | backend.rs:123 | Successful versus NXDOMAIN result pattern before recording ECS scope |
| `SRC-BACKEND-HAS-ECS` | backend.rs:167 | Returned EDNS and subnet-presence callback |
| `SRC-BACKEND-ECS-OPTION-SHAPE` | backend.rs:187 | Absent, unique typed, unsolicited and invalid subnet option match arms |
| `SRC-BACKEND-OWNED-UDP-PROTOCOL` | backend.rs:362 | UDP protocol pattern on the second operand of owned-adapter selection |
| `SRC-BACKEND-HAS-PLAIN-FALLBACK` | backend.rs:474 | Returned fallback-client presence |
| `SRC-BACKEND-ITERATIVE-ECS-MODE` | backend.rs:481 | Iterative-mode pattern used to reject unsupported ECS |
| `SRC-BACKEND-TLS-CONFIG-MODE` | backend.rs:488 | TLS/HTTPS pattern passed to conditional TLS configuration construction |
| `SRC-BACKEND-SOURCE-USABLE` | backend.rs:506 | Per-source usability callback; the caller branch alone does not establish its invocation |
| `SRC-BACKEND-ROOT-SOURCE-FAMILY` | backend.rs:579 | Per-root source-family comparison inside `is_some_and` |
| `SRC-BACKEND-FORWARD-SOURCE-FAMILY` | backend.rs:628 | Per-forwarder source-family comparison inside `is_some_and` |
| `SRC-BACKEND-UNCHECKED-FACTORY` | backend.rs:685 | Conditional construction of a separate unchecked client |
| `SRC-BACKEND-REFUSED-FACTORY` | backend.rs:693 | Conditional construction of the no-ECS refusal fallback |
| `SRC-BACKEND-PREFIX-ORDER-FILTER` | backend.rs:715 | Per-entry network inequality while refreshing prefix-client eviction order |
| `SRC-BACKEND-FORWARD-REBIND-MODE` | backend.rs:852 | Forwarded-client pattern selecting terminal-question reconstruction |
| `SRC-BACKEND-ALIAS-RDATA` | backend.rs:977 | Optional typed CNAME extraction inside each selected alias |
| `SRC-BACKEND-BOGUS-PROOF` | backend.rs:997 | Per-record bogus proof comparison and returned `any` result |
| `SRC-BACKEND-REFERRAL-NONEMPTY` | backend.rs:1036 | Inner nonempty server-list predicate, distinct from the optional-list caller |
| `SRC-BACKEND-CNAME-SIGNATURE` | backend.rs:1085 | Per-signature covered-type comparison |
| `SRC-BACKEND-TRANSLATE-REFERRAL` | backend.rs:1118 | Inner nonempty delegation-list predicate during error translation |
| `SRC-BACKEND-SOA-ZONE-SEARCH` | backend.rs:1154 | Per-authority SOA search predicate establishing the denial zone |
| `SRC-BACKEND-SOA-PRESENCE` | backend.rs:1185 | Per-authority SOA predicate before inserting the supplied SOA |
| `SRC-FORWARD-INVALID-EXPIRY-IDENTITY` | lib.rs:240 | Expiration equality callback selecting the current suppression entry |
| `SRC-FORWARD-MULTI-STALE-AGREEMENT` | lib.rs:337 | Per-peer stale-policy inequality inside `any` |
| `SRC-FORWARD-MULTI-CACHED-STATUS` | lib.rs:373 | Successful/negative cached-result status pattern |
| `SRC-FORWARD-MULTI-INVALID-RESULT` | lib.rs:470 | Invalid-response result pattern before retaining multi-peer suppression |
| `SRC-FORWARD-MULTI-FLIGHT-IDENTITY` | lib.rs:497 | Actual `Arc` identity callback before removing a multi-peer flight |
| `SRC-FORWARD-MULTI-SUCCESS-STATUS` | lib.rs:607 | Result status pattern selecting the winner before task shutdown |
| `SRC-FORWARD-ENCRYPTED-CONSTRUCTOR` | lib.rs:703 | TLS/HTTPS/QUIC protocol pattern rejected by the plain constructor |
| `SRC-FORWARD-ENCRYPTED-PEER` | lib.rs:830 | TLS/HTTPS/QUIC protocol pattern rejected by plain peer selection |
| `SRC-FORWARD-DOH-REUSE` | lib.rs:755 | Conditional creation of the reusable HTTP pool |
| `SRC-FORWARD-DOQ-REUSE` | lib.rs:761 | Conditional creation of the reusable QUIC pool |
| `SRC-FORWARD-STALE-RETRY-STATE` | lib.rs:1105 | Returned retry-remaining comparison on a single-peer stale hit |
| `SRC-FORWARD-MULTI-STALE-RETRY-STATE` | lib.rs:1197 | Returned retry-remaining comparison on a route-wide stale hit |
| `SRC-FORWARD-INVALID-RESULT` | lib.rs:1371 | Invalid-response result pattern before retaining single-peer suppression |
| `SRC-FORWARD-FLIGHT-IDENTITY` | lib.rs:1398 | Actual `Arc` identity callback before removing a single-peer flight |
| `SRC-FORWARD-PADDING-PROTOCOL` | lib.rs:1558 | TLS/HTTPS pattern in the second operand of padding eligibility |
| `SRC-FORWARD-TIMEOUT-RESULT` | lib.rs:1581 | Timeout result pattern on the third observation-admission operand |
| `SRC-FORWARD-WINNER-STATUS` | lib.rs:1656 | Successful/negative response pattern in the selection-state filter |
| `SRC-FORWARD-UDP-RESULT-PATTERN` | lib.rs:1800 | Some versus None UDP-result selection; the truncation-guard pair establishes only two decoded Some replies |
| `SRC-FORWARD-ECS-NETWORK-MEMBERSHIP` | lib.rs:2045 | Inner `network.contains` callback after successful network construction |
| `SRC-FORWARD-REFRESH-FAILED` | lib.rs:2068 | Returned definitive-refresh negation and error/result match arms |

This list preserves additional obligations found while classifying the
exported spans. It is not a complete source decision denominator. Review
remaining match arms, iterator/loop bounds, conditional methods, propagated
errors and asynchronous selection before declaring that denominator closed.
Build-feature-only DNSCrypt and fixture-root paths require separate declared
configurations; their source cannot receive default-daemon coverage credit.

Nested mapped decisions retain separate IDs: the ECS family selector from
its enclosing scope bound, per-root address eligibility from the enclosing
configuration guard, individual authority proof checks from the `any` caller,
and HTTPS authority matching from the outer URI guard. The evidence verifier
tests these boundaries explicitly. Earlier functional replays and callers'
branch counts remain separate evidence.
