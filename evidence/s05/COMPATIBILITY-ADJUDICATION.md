# S05 compatibility deviation adjudication queue

18 December 2026. This is a row-by-row evidence-sufficiency review of the
[43 registered differences or potential differences](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The register retains the exact original observation, intended Rust value,
source rationale, implementation, regressions and links. Every linked evidence
path exists. The dispositions below decide which proposed differences remain
technically motivated and identify the specific work needed for a release
decision. They are **not independent approval**. The architecture requires
both an integrated candidate comparison and independent review before a
deviation leaves pending status. Approved differences: **zero**. Do not treat
an intentionally stricter result as a compatibility match.
The [current-source `a6211ab` rerun](INTEGRATION-2026-12-18-A6211AB.md) exercises the
available integrated controls, including the later TTL-zero, signed-denial
and unsolicited-ECS regressions. It does not fill the unmatched Q043 matrix
or replace a reviewer decision for any of the 43 rows. The later
pinned-original covering-client capture confirms the corrected upper-half
miss. Its lower-half broad-scope
selection remains under `S05-ECS-LONGEST`; the later covered IPv6 socket-client
capture repeats the upper miss and lower broad selection at `/64` and `/56`.
Separate lower-only IPv4 and IPv6 captures establish
`S05-ECS-COVERING-SHORT-SOURCE`; the focused Rust regressions are included in
the current local integrated rerun.

| ID | Engineering disposition | Remaining evidence or decision |
| --- | --- | --- |
| S05-ECS-UNSOLICITED | Reject a peer ECS response to a native query without ECS before diagnostics or global cache admission. The [paired pinned-original UDP capture](resolver-ecs-unsolicited-reference.json) and [TCP capture](resolver-ecs-unsolicited-tcp-reference.json) accepted a scoped A, served it warm to a different client without peer work and retained it in the direct cache query without ECS metadata; the [candidate failure and correction](NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled) cover UDP, TCP and the direct child path, with ordinary-answer recovery controls. | Independently review the measured security difference and capture the original encrypted/iterative routes; Q043 and integrated S05 remain open. |
| S05-ECS-ZERO-COLLISION | Retain RFC 7871 separation of explicit source zero from a global response; paired chronology shows a real client-answer difference. | In-process daemon route counts two retained entries; finish Q043 matrix and independent review of answer and ECS scope. |
| S05-ECS-LONGEST | Retain longest live eligible scope; IPv4 and IPv6 narrow-first and concurrent broad-first replays support it. The original retained both live entries yet selected /16 or /48 for a client inside the narrower /24 or /56; Rust selected /24 or /56 without new peer work. The later [covered socket-client captures](ECS-CACHE-REVIEW.md#pinned-original-with-a-covered-socket-client) selected broad /24 over live /25 and broad IPv6 /56 over live /64 for lower clients, while correctly missing the narrow scopes for upper clients. The [matched IPv6 daemon replay](ECS-CACHE-REVIEW.md#matched-rust-ipv6-daemon-udp-replay) returned narrow /64 to the lower client with zero new peer requests. | Review both families and insertion orders independently, then complete the remaining Q043 view/source matrix and cache-state observation. |
| S05-ECS-COVERING-SHORT-SOURCE | Keep a live ordinary /25 or IPv6 /64 scope eligible for a shorter-source /24 or /56 ECS query whose actual socket client lies inside it, as RFC 7871 §7.3.2 directs. The [lower-only pinned captures](ECS-CACHE-REVIEW.md#shorter-source-query-with-only-a-live-narrow-entry) refetched despite retaining only the live narrow entry; the Rust resolver reused the narrow answer in both families, and the IPv4 daemon did likewise. The [matched IPv6 daemon replay](ECS-CACHE-REVIEW.md#matched-rust-ipv6-daemon-udp-replay) also reused the narrow entry without peer work. The [paired stale-path capture and replay](ECS-CACHE-REVIEW.md#expired-ipv6-scope-outside-the-socket-clients-range) agree that an expired lower-half /64 cannot answer the upper-half socket client while a peer reply is held. | Independently review the measured fresh-answer, scope and peer-work difference; finish the wider Q043 matrix, separate cache-state observation and current integrated acceptance. |
| S05-ECS-EXPIRED | Retain live narrow answer when broad entry expires; both natural-expiry replays passed. | Finish Q043 integration and independent review. |
| S05-ECS-EXACT | Retain exact-source admission for an upstream /32 scope and do not widen it to a /25 client. | Compare complete state, peer traffic and scope across the pinned query forms; independent review. |
| S05-ECS-CAP-REPLY | Retain client source /25 and upstream reported scope in cold and warm replies. The [paired scoped stale refresh](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) adds a /24 reported-scope control: original cold source /24 and warm source /25; Rust preserves /25 in both phases. | Broader ECS matrix and independent review of scope provenance. |
| S05-ECS-V6-CAP-REPLY | Retain client source /64 and upstream reported /128 scope in cold and warm replies. | Broader IPv6 ECS matrix and independent review. |
| S05-ECS-ZERO-UPSTREAM | Retain explicit source-zero ECS on the selected peer query; matched daemon packet path exists. | Review privacy and peer disclosure for other routes; independent approval. |
| S05-ECS-ZERO-WARM | Retain ECS in warm reply to an ECS client; matched daemon packet path exists. | Q043 warm-state matrix and independent review. |
| S05-ECS-VIEW | Retain scope zero for absent peer ECS while partitioning private views; both view orders replayed. | In-process daemon route counts two retained entries in both orders; independently review the public-scope difference and S05 integration. |
| S05-ECS-VIEW-UPSTREAM | Retain only the explicit client prefix on the selected peer query; never emit private view markers. | Capture other upstream route policies and independently assess disclosure. |
| S05-SHARE-STRICT | Retain exact wire and namespace separation for in-flight work as a safety boundary. | Original unmatched EDNS variants and independent review remain unmeasured. |
| S05-UDP-STALE-ID | Retain transaction correlation for late UDP packets; adapter regression passed. | Pinned server injection and independent review are missing. |
| S05-UDP-STALE-MALFORMED | Retain ignoring uncorrelated malformed late bytes; failing and corrected Rust runs exist. | Pinned injection and independent review are missing. |
| S05-TC-INCOMPLETE | Retain TCP fallback after an incomplete correlated TC reply; corrected regression passed. | Original-server observation and independent review are missing. |
| S05-VIEW-ATOMIC | Retain atomic replacement of a view entry; synthetic daemon replay passed. | Exact matched candidate replay and independent review are missing. |
| S05-PEER-BROADCAST | Retain forwarder broadcast rejection as a network safety boundary. | Two paired pinned-app captures admitted and selected the limited-broadcast route; the Rust daemon rejects it before readiness. Independent approval remains pending. See [the capture review](FORWARDING-PEER-BROADCAST.md). |
| S05-SOURCE-ADMISSION | Retain explicit source-bind failure instead of fallback; the S03 reference measured transport-level binds and reuse. | Original settings acceptance and error response remain uncaptured; matched settings outcome and independent approval are open. |
| S05-DOT-TRUST | Retain trust-partitioned DoT entries; valid and wrong-name candidate paths replayed. | Default original trust policy and independent review are missing. |
| S05-NEG-ADMISSION | Retain bounded, related negative-cache authority admission. | Complete malformed-original probes and independent review. |
| S05-STALE-REFERRAL | Retain prior usable answer after incomplete referral. | Pinned referral observation and independent review are missing. |
| S05-STALE-SCOPE | Retain disjoint scoped stale entries; do not broaden a stale answer. | Pinned ECS stale probe and independent review are missing. |
| S05-WAITER-CAP | Retain bounded waiters; Rust overload schedules passed. | Original independent waiter-saturation capture and reviewer decision are missing. |
| S05-INGRESS-PEER-CAP | Retain configurable per-source ingress cap; default and matched-profile daemon trials passed. | Independent resource-policy approval remains open. |
| S05-MULTI-CAP | Retain 64 concurrent targets per route as a resource ceiling; pinned 64/65 outcomes and daemon controls exist. | Decide exact ceiling from dedicated-host load, review 65-target incompatibility independently. |
| S05-MULTI-STALE | Retain selected-peer publication and route-level stale partition; six measured schedules replayed. | Unmeasured variants, exact-query cache partition and integrated comparison remain open. |
| S05-MULTI-EDE-REDACTION | Retain peer-address redaction in generated client diagnostics; original disclosure is observed. | Independent privacy and diagnostic-compatibility decision remains open. |
| S05-MULTI-EDE-BOUND | Retain bounded diagnostic tail so SERVFAIL remains encodable. | Pinned oversized original diagnostic and independent review are missing. |
| S05-MULTI-SHARE-STRICT | Retain equivalence of clamped EDNS payloads within one view and route; measured sharing schedules replayed. | Other EDNS shapes and route sets plus independent review remain open. |
| S05-DOH-TRUST | Retain explicit CA/name trust and partitioned warm cache; wrong-name and warm-hit replays passed. | Original default trust policy, failure EDE and independent approval remain open. |
| S05-DOH-BOOTSTRAP | Retain concrete endpoint bootstrap before readiness to avoid recursive dependency. The pinned server completed a hostname-only `localhost` DoH route with one authenticated HTTP/2 request and a warm hit. | General hostname bootstrap and recursive-dependency behavior remain unmeasured; independently review the measured loopback difference. See [the DoH review](RESOLVER-DOH.md#hostname-only-loopback-control). |
| S05-DOH-HTTP-ADMISSION | Retain strict configured URI, DNS media type and body bound; original redirect/text acceptance is measured. | Independently approve the intentional response-admission difference. |
| S05-DOH-AGE | Retain HTTP Age subtraction from DNS TTL; paired Age 30/70 and daemon replays passed. | Independently approve the measured standards-oriented difference. |
| S05-TLS-CERT-EDE | Retain fixed certificate-rejection EDE without endpoint exception text; DoH/DoT original and candidate observations exist. | Independently approve the client diagnostic difference. |
| S05-VAL-SIG-PROOF | Retain selected-signature proof semantics and reject contradictory internal proof states; paired two-signature response passed. | Independent review of the synthetic contradictory-proof control. |
| S05-NEGATIVE-SEMANTIC | Retain the first checked SERVFAIL with AD clear for correctly signed NSEC records that cannot prove the claimed denial. The [paired pinned original capture](NEGATIVE-PROOF-REVIEW.md#signed-semantic-denial-controls) instead exposed the cold negative reply with AD set and EDE 12; the Rust daemon failed closed with EDE 6. A [post-validation guard](NEGATIVE-PROOF-REVIEW.md#post-validation-response-boundary) now rejects contradictory secure-marked NSEC data at the Rust response boundary. | Independently review the answer and EDE difference, measured peer work, and current integrated S05/S06 candidate. |
| S05-EDNS-RETRY-ID | Retain fresh upstream transaction ID after EDNS timeout; recovery replay passed. | Independently approve the observed peer-ID difference. |
| S05-CACHE-LIVE-EVICTION | Retain bounded live-entry eviction so new answers remain admissible. The [paired pinned capture and daemon replay](CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison) measure the one-entry difference before reference maintenance: the original keeps two live names and Rust refetches the evicted first name. The [controlled maintenance follow-up](CACHE-ADMISSION-REVIEW.md#pinned-maintenance-phase-follow-up) observes removal of the older original entry and matching later client and peer behavior. The [source review](CACHE-ADMISSION-REVIEW.md#byte-budget-boundary) finds no matched byte-budget setting on the pinned cache path. | Review the admission-phase state and upstream-work difference independently. Validate Rust's candidate-only byte accounting against production-path memory, then measure cold churn and warm-hit latency on a dedicated host. |
| S05-SIGNED-AAAA-STALE | Directly covered signed AAAA stale behavior now matches the original's client replies in three schedules, each captured and replayed twice. Keep the signature lifetime bound. | Review the measured validation peer-work difference, broader signed forms and current integrated candidate independently before closing this provisional row. |
| S05-STALE-RETRY-CONFIG | Use a separate `stale_retry_secs` setting for failed refreshes and keep `failure_secs` for cold failures. The default 10-second and observed 15-second replies passed two current daemon replays. | Independently review the intentional upper-bound difference: original 10–900 seconds; Rust 10–300 seconds under RFC 8767 and RFC 9520. The previously accepted Rust 1–9-second stale settings are rejected. |
| S05-STALE-SIGNATURE-EXPIRY | Keep the Rust signature validity bound. Two pinned original processes served an expired RRSIG with AD and EDE 3 before releasing the held refresh; the focused Rust daemon replay uses the frozen expiry report and waits for its fresh generation. The [latest completed S05/S06 rerun](INTEGRATION-2026-12-17-64CA3E2.md) passed twice. | Independently review the standards-oriented answer difference. The original observation is confined to the directly covered signed A case. |
| S05-STALE-ZERO-TTL | Retain the received TTL zero for the first client and invalidate old stale data. Six unscoped and four [scoped](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) pinned original processes returned the new A with TTL 30 and held it internally as stale after the TTL-zero peer answer; Rust returned TTL zero and retained no entry. In the scoped schedule, both kept the disjoint answer warm and refetched the first scope on the next read. | Independently review the [client TTL and internal state difference](CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh) under RFC 8767; repeat integrated S05/S06 acceptance on the current candidate. |

Before a row can be approved, record a reviewer, reviewed candidate commit,
exact original and Rust observations (or the explicit original evidence gap),
the decision on that field, and a passing integrated rerun. Keep every other
row pending. This queue is deliberately separate from the register so its
historical observations and unresolved requirements cannot be erased by a
blanket status change.
