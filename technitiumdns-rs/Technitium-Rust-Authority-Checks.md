# Authoritative DNS and transport checks

**Revision 0.31 · Q034–Q042 and Q048–Q049** · [Architecture](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) · [Behaviour register](Technitium-Rust-Behaviour-Questions.tsv) · [Decision coverage](Technitium-Rust-Decision-Coverage.md#authority-and-transport-decisions)

[Q011 revision 2](../evidence/s06/REPLAY.md#q011-review) covers the initial paired UDP check. For each rerun, query a cold name with recursion requested and observe the controlled peer. Add a complete answer to the native zone, reset the cache and repeat. Require AA, the expected RRset and zero resolver entries and zero peer requests. Repeat under Q025 saturation and across Q024 policy changes and Q033 forwarder zones. Retain the [S05 results](../evidence/s05/EXIT.md#reproduction-and-handoff) separately.

The 18 Q034–Q042 cases span S06 through S15. [Q048 and Q049](#authority-view-and-online-publication-extensions) extend the S06 checks for client views and publication. The [S06 review](../evidence/s06/EXIT.md) records the accepted scope, including [permission differences and both referral profiles](../evidence/s06/EXIT.md#referral-and-permission-differences). S07 begins with Q038. [Knot DNS 3.6.3](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L1-L37) supplies design and test ideas. Keep the Rust 1.99.1 minimum. Neither Knot nor its tools are required for builds, CI or operation.

| First gate | Required evidence | Later integration |
|---|---|---|
| S06 | Q034–Q037 and Q048–Q049. Check zone publication, client views, online approval, record preservation, decoding bounds and transport limits. | S07 repeats transfer and update paths. S10 checks signing. S13 repeats catalogue ownership. |
| S07 | Q038–Q039. Authorise changes, recover transfers and exercise refresh scheduling. | S10 repeats scheduling against signature validity. |
| S10 | Q040–Q041. Distinguish trust from signature validity and rehearse key recovery. | S14 repeats backup and restore checks. |
| S15 | Q042. Qualify the ordinary socket path and record the acceleration decision. | Qualify each optional backend only if proposed for release. |

Use the [evidence protocol](Technitium-Rust-Architecture.md#6-behavioural-verification) with isolated synthetic zones and a controlled clock. For compatibility claims capture the pinned Technitium behaviour twice, then replay on Rust. Record a project requirement separately where there is no equivalent upstream feature. Preserve inputs, builds, variant IDs, generations, wire results, observed work and post-restart state. For each control alter a disposable observation and require the comparison to reject that specific difference. Missing measurements stay open.

## Q034 Zone publication

[Revision 2 review](../evidence/s06/ZONES.md#q034-publication-and-ownership) covers local generation changes, interrupted validation, restart and independent ownership. Explicit catalogue enrolment and direct manifest replacement have different semantics.

Adapt [Knot's validation tests](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/tests-extra/tests/zone/external_vldt/test.py#L70-L99) and [catalogue precedence](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/src/knot/catalog/catalog_update.c#L279-L307). Compare the pinned [zone loader](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L436) and [membership operations](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L1848-L1951).

- `S06-PUBLISH-001`. Serve generation A while staging B with a distinct SOA serial, address and alias target. Exercise success, rejection, timeout and shutdown during validation. Publish only after durable commit. At each interruption and after restart require a complete committed generation. A rejected candidate must leave A serving. Compare records within one response or one pinned snapshot, since separate requests can straddle publication. Exercise `tdnsd authority preview` and `approve` with an unchanged candidate, changed candidate bytes, stale base generation and explicit zone removal confirmation. In S07 include outgoing transfers.
- `S06-PUBLISH-002`. Add a catalogue member whose name matches an independently configured zone. Refresh, remove membership, reload and restart. Preserve independent ownership, serial and content. Use a catalogue-only neighbour to prove the refresh ran. Repeat on the secondary in S13.

For `S06-PUBLISH-001`, `tdnsd authority preview` shows the RRset diff, manifest SHA-256 and base generation. Supply that digest and generation to `tdnsd authority approve`. The offline commands require exclusive store access, so stop the daemon before using them and restart it after approval. With [online review](Technitium-Material-Improvements.md#online-authority-review) enabled, add `--online` to both commands to use the running daemon’s writer. Test unattended SIGHUP reload separately.

**Control.** Pair B's address with A's serial in a single captured snapshot, then change only an ownership tag in a second copy.

## Authority view and online publication extensions

**Q048 · Client- and destination-scoped authority.** For `S06-LOCAL-001/002` and `S06-PUBLISH-001`, compare [view selection](../crates/tdns-authority/src/zone.rs) with the [daemon lookup](../crates/tdnsd/src/authority.rs). Ingress selection uses the longest destination prefix first, then the longest client prefix; an omitted destination list applies to every local address. An unknown destination cannot match a destination-scoped view. The [view tests](../crates/tdns-authority/tests/views.rs) exercise both address families, mapped addresses, precedence, declaration-order independence, equal-selector rejection, empty namespaces, publication previews, pinned generations and restart. The Linux [daemon regressions](../crates/tdnsd/tests/authority.rs), recorded in the [report at `08d85b18`](../evidence/s06/destination-views-current/README.md), check both selection dimensions and wildcard UDP/TCP destination propagation, including an isolated empty view; another IPv6 test verifies destination selection and reply source. A [QUIC ingress regression](../crates/tdns-transport/tests/encrypted.rs) checks that wildcard connections preserve their actual destination. The [pinned-original source check](../evidence/s06/destination-views-source-gap.md) found no destination-selected namespace in the core authority call path: `AuthZoneManager.QueryAsync` receives the remote client IP for access checks, while its global zone tree receives no listener destination. Treat destination-scoped views as an additive feature, not a parity or superiority result. Keep candidate checks separate from original-server parity. Repeat publication and namespace isolation with a controlled recursive peer. A missing zone in a matched view must never expose default authoritative data. Check recursion permission and peer work separately.

**Q049 · Live approval.** The [online regression](../crates/tdnsd/tests/authority.rs#L151) serves DNS through a partial frame and preview, rejects wrong digest and base generation, then checks publication and restart. For `S06-PUBLISH-001/002`, exercise the [control socket](../crates/tdnsd/src/authority_control.rs) with abandoned previews, competing writers, cancellation and lost replies. Require `--confirm-remove ZONE` for default removals and `--confirm-remove-view VIEW ZONE` for scoped removals. A confirmation in one namespace cannot authorise removal in another. Inspect the active generation after a lost reply before retrying.

[Original comparisons](Technitium-Rust-Compatibility-Deviations.tsv), integrated review and compiled pairs remain open for both extensions. S09 owns operator identity and permissions.

## Q035 Delegation compatibility

[Revision 2 review](../evidence/s06/ZONES.md#q035-legacy-delegation) covers unsigned legacy answers and exact opaque data across reload, export and import. Retain the transfer and signing reruns below.

The [IANA registry](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml) lists temporary assignments for DELEG (61440) and DELEGPARAM (54) with expiry on 16 October 2027. Pin [draft-ietf-deleg-13](https://datatracker.ietf.org/doc/html/draft-ietf-deleg-13), the registry date and the [Knot record definitions](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/src/libknot/descriptor.h#L89-L127) with fixtures. Recheck before enabling support. [Knot changed the latter code](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L15) in 3.6.3. Revisit affected fixtures when the draft or allocation changes.

- `S06-DELEG-001`. Extend the [opaque record test](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/crates/tdns-wire/tests/private_rdata.rs#L19-L33) with both types and an unrelated unknown type. Round-trip type, owner, class, TTL and exact RDATA through wire, zone export, import and restart. Preserve unknown parameters. Repeat over AXFR and IXFR in S07.
- `S06-DELEG-002`. With extensions disabled, compare NS-only and NS plus DELEG delegations for legacy clients. Require unchanged NS referrals, glue and DS handling. DELEGPARAM alone must not create a cut. Record DELEG-only behaviour separately. If an experimental feature is enabled, repeat the [client and authority matrix](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/tests-extra/tests/basic/deleg/test.py#L10-L44) with both signalling states, bounded indirection and explicit resolver behaviour. In S10 verify signed delegation, denial and legacy coexistence before enabling it in a signed zone.

**Control.** Change one opaque byte and separately replace a legacy referral with a DELEG response. Default acceptance requires preservation and legacy behaviour. Experimental interpretation remains off by default.

### S06 referral integration

Repeat [S06-REFERRAL-001](../evidence/s06/EXIT.md#referral-and-permission-differences)
with and without the child binding. Keep client permissions, parent records,
glue and all competing peers identical. Require a single RD-clear child query
on the eligible cold path and a cached answer on repeat. Retain the six
forwarding refusals in both profiles. Repeat after changing and restoring
glue and with overlapping views. Check signed answers, parent DS mismatch,
bad signatures and unchecked cache isolation independently. Carry multi-key
rollover and signed denial proofs into S10.

## Q036 Bounded wire decoding

[Revision 2 review](../evidence/s06/LIMITS.md#q036-bounded-decoding) covers eight original layouts, measured work, allocation thresholds and UDP/TCP recovery. Empty records use the same section pass. Test the reduced traversal budget directly at the wire layer.

Use the [reference name decoder](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsDatagram.cs#L494), the [Rust decode paths](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/crates/tdns-wire/src/datagram.rs#L96-L115) and [Knot's parsing changes](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L47-L53). Declare limits for message size, expanded name length, traversal work and allocations before running these cases.

- `S02-DECODE-001`. Compare equivalent valid compressed and uncompressed names across multiple records. Check exact consumption, the next record boundary and results at the supported limits. Include the empty opaque record fallback. Repeat [Q021](Technitium-Rust-DNS-Checks.md#q021--udp-size-and-record-encoding) over UDP and framed TCP.
- `S02-DECODE-002`. Run a fixed corpus of invalid, truncated and over-budget names through both applicable paths. Account for total work across retries. Require bounded rejection, no partial zone update, zero handler dispatch for rejected messages and a successful subsequent valid request. Track work independently of elapsed time.

**Control.** Retain the expected rejection while omitting fallback work from the total. Require complete accounting.

## Q037 Encrypted transport limits

[Revision 2 review](../evidence/s06/LIMITS.md#q037-encrypted-listeners) covers fresh and resumed handshakes, server resets, slot reuse and shutdown. Successful DoH writes share the ingress deadline with lookup. Repeat with UPDATE in S07 and sustained load in S15.

Review the [TLS configuration](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/crates/tdns-transport/src/tls.rs#L56-L68), [QUIC limits](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/crates/tdns-transport/src/quic.rs#L22-L59) and [Knot's transport changes](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L48-L83). Preserve the [DoQ framing and message ID checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/crates/tdns-transport/tests/encrypted.rs#L426-L472).

- `S03-EARLY-001`. Keep 0-RTT application data disabled on DoT, DoH/2, DoH/3 and DoQ listeners. Compare fresh and resumed sessions. Record ticket policy, whether the client actually offered early data, whether it was accepted and when dispatch occurred. Check the observer with an isolated control. A client that sent no early data cannot demonstrate server rejection. Require no application work before handshake completion. Verify a successful request after completion. Repeat in S07 with UPDATE and observe zero early mutations.
- `S03-EARLY-002`. Hold a response reader, cancel streams and close connections under a fixed resource budget. Observe write deadlines, task and stream counts, CPU, peak and settled resident memory, shutdown time and successful reconnection. Check that permits return and progress resumes within declared bounds. The [Linux release probe](../evidence/s06/LIMITS.md#s03-early-002) records two short runs per transport and checks each group of 16 stalled streams on multiplexed connections. Repeat under sustained load in S15.

The [default Linux daemon trials](../evidence/s03/current/README.md#additional-boundary-cases) extended `S03-EARLY-002`. After a reset, HTTP/2 stream 31 received an answer with 15 earlier requests. With 16 earlier tasks, stream 33 received `REFUSED_STREAM`. The [QUIC controls](../evidence/s03/current/credit.json) stalled DoQ and HTTP/3 replies with zero stream credit to exercise write timeouts. Separately, [outbound DoT and HTTP/2 trials](../evidence/s03/current/leases.json) covered idle renewal, eviction on the seventeenth view and the 60-second age limit. Keep outbound connection lifetime separate from listener admission and the S15 sustained-load rerun.

**Control.** Retain the replies while reporting one unreleased permit. An absent observer cannot establish zero dispatch.

The [shared encrypted-client tests](../evidence/s03/CLIENT-FAIRNESS.md) extend the resource checks across DoT, HTTP/2 DoH, DoQ, HTTP/3 DoH and optional DNSCrypt. Check connection, request and resolver-waiter ownership through cancellation and response writes. Keep the [admission-option candidates](../evidence/s03/client-admission-cli/README.md) separate from the operational checks and the original Q037 review.

## Q038 Updates and transfer recovery

Follow [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html), [request verification](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsDatagram.cs#L1473) and [Technitium update handling](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3043). Distinguish the [Knot TSIG regression](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L160-L169) from the [later configuration changes](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L6-L11).

- `S07-UPDATE-001`. Reject empty signing secrets at configuration time. Verify TSIG and bind the authenticated key to the zone and operation before evaluating an authorised change. Vary verification outcome, permission and prerequisite independently. Include a permitted TTL-only change. Compare response status and signing disposition, serial, RRsets, journal and notifications after restart. A denied operation must commit nothing.
- `S07-XFR-001`. Use an isolated primary, secondary and downstream consumer. Exercise a complete delta, interrupted transfer, inconsistent serials and unavailable history. Keep serving the last committed zone. Allow a bounded authenticated AXFR retry only where transfer policy permits. Check the resulting serial, zone digest and next downstream IXFR or documented full transfer. Include a nondefault SOA primary, mailbox, TTL, refresh, retry, expire and minimum, and verify those fields on wire and after restart before accepting a configurable SOA schema. Repeat Q021 with TSIG.

The [pinned original AXFR and IXFR capture](../evidence/s07/ZONE-TRANSFER.md)
covers one primary's policy, equal and absent serials, malformed IXFR, journal
delta, restart, TSIG authorization, custom SOA fields and multi-frame AXFR.
A fresh secondary served the same two-frame transfer to a downstream client
before and after its own restart. After one primary A replacement, it served
the same six-record downstream IXFR delta before and after restart, retaining
the changed record and serial. A loopback TCP observer captured the secondary's
upstream IXFR request at the prior serial, with no later AXFR in that successful
refresh. Interrupted IXFR, reconciliation after a failed transfer, and
the Q021 signed-size rerun remain open.

[Knot's explicit retransfer with `+fixfr`](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/man_knotc.rst#L140-L146) uses a full transfer and computes the downstream difference. Evaluate that recovery policy separately using [equal and lower serials](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/tests-extra/tests/zone/retransfer/test.py#L34-L75). Never silently rewrite serials or relax peer authorisation during fallback.

**Control.** Change only the durable journal after a refused update. Separately claim transfer completion with the prior zone digest.

## Q039 Maintenance scheduling

Use [SOA refresh](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/reference.rst#L3549-L3561) and [DNSSEC jitter](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/reference.rst#L2306-L2319) as examples. Capture the original [secondary timer](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/SecondaryZone.cs#L226) separately from the Rust scheduling policy.

- `S07-REFRESH-001`. Start many zones with identical intervals under a controlled clock. Compare zero jitter with bounded, deterministic per-zone jitter. Record due times, peak simultaneous work and actual executions. Reproduce the schedule after restart with identical inputs. Keep urgent NOTIFY handling independent.
- `S07-REFRESH-002`. Test minimum intervals, retries near expiry, reload and cancellation. Reject invalid schedules and keep the last valid policy. In S10 repeat both cases for signing, key rollover and retirement. Preserve the lead time needed to finish before signature expiry.

**Control.** Shift an event beyond its allowed window while preserving the number of completed jobs.

## Q040 Independent DNSSEC checks

**Signed replay.** For `S05-VALIDATION-002`, the [signed comparison](../evidence/s05/signed-original-1618ca97/README.md) used producer `1618ca97` and stock daemon `a286832d`. Of 322 ordinary denial replies, 184 matched Technitium on flags and 116 matched on both flags and diagnostics. All 192 Rust boundary results agreed with reporting enabled and disabled. Keep that internal consistency check separate from the cross-server comparison.

**Reference timing.** The [capture scheduler](../tools/reference/signed_reference_window.py) prepares the signed fixture before the target UTC second. Check that the entire exchange falls within that second. For expiration controls, reject reads touching or crossing the midpoint. Retry only a missed window, with a fresh fixture, anchor and process at the same schedule index, for at most three attempts in total. Pair Rust with the successful fixture. The [reference and reporting-off collectors](../evidence/s05/signed-original-1618ca97/README.md#timing-controls) share the same timing checks for exact-second reads.

**Ordinary denial validation.** At `bb03ab7b` the [resolver package suite](../evidence/s05/RFC8198-IMPLEMENTATION-CORRECTIONS.md#candidate-checks) passed, including 17 denial tests. The [RFC 8198 corpus](../evidence/s05/RFC8198-REVIEW-CORPUS.json) maps 40 of 97 IDs in nine families to 53 distinct signed configurations. The [daemon replay](../evidence/s05/denial-corpus-608c18b5/README.md) used the specified questions for all 40 mapped IDs and 19 more. Direct RRSIG dispatch ended in REFUSED. The unknown-algorithm and disallowed-flag cases timed out. The [corrected runtime](../evidence/s05/denial-corpus-647fc959/README.md) repeated these 59 IDs and added six DS lifetime cases. The [third schedule](../evidence/s05/denial-corpus-8564f04e/README.md) added five lifetime cases and one mixed NSEC3 case.

The [complementary handoff](../evidence/s05/denial-handoff/a270ccb1-report.json.gz) used runtime `6e772bdb` and recorded a fingerprint match at `c0b4cef2`. Its 52 main and 14 iteration-boundary daemons supplied 170 resolver replies, 170 local-authority controls and 526 physical exchanges. The [pinned DS-cut comparison](../evidence/s05/denial-handoff/DS-CUT-ORIGINAL-COMPARISON.md) found matching SERVFAIL and AD state with different EDE and cold exchange counts. The [registered replay](../evidence/README.md#current-runtime-qualification) passed the handoff. Three corpus differences, [seven scope gaps](../evidence/s05/RFC8198-REVIEW.md#remaining-scope-gaps) and independent review remain open. No new corpus IDs were accepted.

**Exact signature expiration.** For [`S05-VALIDATION-002/R8198-LIFETIME/exact-expiration`](../evidence/s05/RFC8198-REVIEW-CORPUS.json#L3428-L3452), the [validator](../vendor/hickory-net/src/dnssec/mod.rs#L2080-L2087) includes the expiration second. The [paired daemon replay](../evidence/s05/denial-corpus-8564f04e/README.md) reproduced a cached SERVFAIL with EDE 6 before the [resolver correction](../crates/tdns-resolver/src/reply.rs#L65-L79). At equality both NSEC and NSEC3 then returned NXDOMAIN with AD set and TTL zero. Repeats refetched both the leaf and its DNSKEY. In [20 outage trials](../evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) the daemon withheld cached NSEC and NSEC3 denials and stale A and AAAA at equality. The leaf refetch returned SERVFAIL with AD clear and EDE 22 and 13.

The [pinned comparison](../evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) authenticated fresh denials twice at TTL 60 with one leaf exchange. During the [outage](../evidence/s05/signed-original-90402015/README.md#outages-and-signed-answer-shapes), Technitium kept AD set on addresses and denials at equality and did not query the recovered peer at second five. Rust withheld those answers at expiry and published the replacement after recovery. Keep the different negative stale TTL settings visible in review. The separate CNAME-to-AAAA and MX outage controls used signatures valid for an hour.

| Corpus case | Specified and replayed query | Earlier library regression |
|---|---|---|
| `R8198-NSEC3-ROLES/published-wildcard-positive` | MX for `a.z.w.example.` | [A for the same owner](../crates/tdns-resolver/tests/denial_review.rs#L1111-L1127) |
| `R8198-DS-CUT/optout-complete-cpe` | DS for `c.example.` | [DS for `a.example.`](../crates/tdns-resolver/tests/denial_review.rs#L524-L545) |

The [adjudication record](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation) distinguishes the pre-fix parent-zone error from the sibling-zone negative control. Check signer identity independently of SOA-zone membership, especially across nested zones. Repeat the pinned-original comparisons and signed integration. [Independent review](../evidence/s05/RFC8198-REVIEW.md) remains pending. Aggressive negative synthesis stays disabled.

The [DNSKEY reuse and source-bound S05 replay](../evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md) measured fewer authenticated DNSKEY requests on valid NSEC3 denial. The retired-signature path still repeats failed key and fallback work. Keep both paths in the peer-work comparison. Test the separate [route-local positive DS and DNSKEY cache](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) with reuse disabled and enabled. Require that a reused proof cannot extend newly received data or signature TTLs.

Run the [signed daemon matrix](../tools/reference/replay_signed_routes.py) and the [negative-proof replay](../tools/reference/replay_daemon_negative_proof.py) with an independent validator, explicit synthetic trust anchor and controlled validation time. The [ordinary denial comparison](../evidence/s05/NEGATIVE-PROOF-REVIEW.md) matched client replies but recorded extra cold requests. For [contradictory signed NSEC](../evidence/s05/resolver-negative-semantic-reference.json), compare the first checked reply separately. The original set AD with EDE 12. Rust returned SERVFAIL with AD clear. Q040 remains open for independent review of both differences.

- `S05-VALIDATION-001`. Hold the signed leaf and its DNSKEY constant. Change only the parent's signed DS between a match and a mismatch. Include an authenticated absence of DS. Reset daemon and validator caches between DS variants, keeping each read sequence together. Compare the independent chain verdict, RCODE, AD, CD, EDE, RRsets and observed peer work. Check cold, warm, checking-disabled and checked-again reads separately.
- `S05-VALIDATION-002`. Exercise signed NODATA and NXDOMAIN with valid, absent and expired denial proofs. Check the SOA, denial records, signatures, validity window and AD disposition against the selected trust policy. Verify that unchecked reads cannot populate the checked cache. Repeat during S10 rollover.

For `S05-ITERATIVE-ORIGINAL-001` and `S05-FORWARD-002`, compare DO, AD and returned signatures independently. The [first corrected matrix](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50446494259/job/155654628546) exercised a DO-aware client with validation off. Keep the extra RRSIG under `S05-DO-UNVALIDATED-RRSIG` pending independent review. An unsigned delegation must still return only A for this fixture.

Supplemental S05 check `S05-VAL-SIG-PROOF-001`. Replay the [dual-signature response](../evidence/s05/RESOLVER-VALIDATION.md#first-production-validation-boundary) and compare AD, returned signatures and peer work. Separately test that a secure signature paired with a bogus RRset in the Rust adapter cannot produce a CD answer. This internal proof state has no original-server counterpart and earns no Q040 chain-validation credit.

Optional [`kdig +validate`](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/man_kdig.rst#L186-L192) checks signatures with an extra DNSKEY lookup. Run it separately to preserve measured peer counts and cache state. A per-zone result cannot establish an anchored chain verdict. Record tool versions and skipped diagnostics.

**Control.** Substitute a successful per-zone check for a missing chain verdict. Require the anchored assertion to remain unverified.

## Q041 Signing key recovery

Compare [Technitium deletion](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/PrimaryZone.cs#L1088) with [Knot's retained-key policy](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/operation.rst#L1433-L1466) and [key recovery checks](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/tests-extra/tests/dnssec/trash_bin/test.py#L107-L130). Treat reversible deletion as an explicit Rust policy. Record compatibility differences before changing the default.

- `S10-RECOVERY-001`. Retire a synthetic key and check rollover eligibility before deletion. For recoverable deletion retain the key in its original keystore, exclude it from signing and record the zone, public fingerprint, actor, reason and deadline. Test a restart, denied cross-zone restore and authorised re-import to an inactive state. Require separate permission and fresh timing checks for activation. Confirm identity using the public fingerprint and verify the resulting signatures.
- `S10-RECOVERY-002`. Test zero retention, expiry, explicit destruction, compromised keys and interrupted cleanup. Block reactivation of compromised or purged keys. Check that shared keys still required by another zone survive. Distinguish pending removal from confirmed keystore destruction. Where supported, keep HSM handles non-exportable. Repeat in S14 with current and older backups. Exclude retained keys from routine exports and reconcile prior revocations before restored keys can sign.

**Control.** Preserve the key ID but mark the recovered key active before approval. Separately omit the audit entry. Evidence must contain no private key material.

## Q042 Socket performance and optional acceleration

**Keep the existing socket path.** The Linux loopback trials support dedicated-host testing of receive batching with reusable payload storage. The full rule requires at least 5% paired throughput improvement, at most 5% higher low-load p99 and CPU, and no additional loss in any paired phase.

| Trial | Result | Interpretation |
|---|---|---|
| [`S03-UDP-BATCH-001`](../evidence/s03/udp-batch-evaluation/README.md) | 24 processes, four variants. Combined receive batching and payload reuse gained 3.1% in paired median throughput. | The gain fell short of the target. |
| [`S03-UDP-BATCH-002`](../evidence/s03/udp-reply-evaluation/README.md) | First 120 processes across shared and separate CPUs. With separate CPUs, in-place echo gained 3.94% and grouped sends 1.35%. Each increased loss in at least one pair. | No variant qualified. In the 60 separate-CPU runs, receive-buffer error deltas matched total client loss. Those totals cannot identify the socket or phase of each drop. |
| [`S03-UDP-BATCH-003`](../evidence/s03/udp-queue-evaluation/README.md) | 240 processes. Default-queue fixed reuse gained 6.10% and 7.50%. Doubling the listener queue eliminated saturation drops but reduced throughput for fixed reuse. | Default-queue reuse passed once and missed p99 once. |
| [`S03-UDP-BATCH-004`](../evidence/s03/udp-adaptive-evaluation/README.md) | 144 processes. Fixed reuse gained 6.99% and 7.07%. Starting with a single receive after idle gave no repeatable benefit. | Fixed reuse passed once. The replication increased p99 by 5.31% and lost 295 extra packets in one pair. |
| [`S03-UDP-BATCH-005`](../evidence/s03/udp-waitone-evaluation/README.md) | 288 processes. A dedicated receiver gained 8.34–11.17% throughput. Three of four schedules cleared low-load p99. | One complete pass. Two schedules increased loss and one increased p99 by 6.99%. |
| [`S03-UDP-BATCH-006`](../evidence/s03/udp-buffered-evaluation/README.md) | 144 processes. Doubling the listener queue eliminated saturation loss for the dedicated receiver and the same-queue copy control. | Both schedules increased overload loss in individual pairs. |
| [`S03-UDP-BATCH-007`](../evidence/s03/udp-poll-evaluation/README.md) | 144 processes. Bounded polling reduced low-load p99 against copy and blocking receipt in both schedules. | Extra listener drops in six pairs against copy. |
| [`S03-UDP-BATCH-008`](../evidence/s03/udp-poll-queue-evaluation/README.md) | 144 processes. Polling with a doubled queue gained 11.18% and 9.77% throughput against default copy. Low-load p99 fell 19.37% and 23.38%. | Both passed against default copy. Against doubled copy, one overload pair lost 366 extra packets. |

The [288-process queue follow-up](../evidence/s03/udp-shards-evaluation/README.md) recorded zero listener drops with 64 queues and 26 MiB of aggregate receive capacity. Nine observer ports dropped 9,839 replies in one schedule. With 63 ports during overload, all 393,216 candidate burst replies matched. Saturation throughput fell 8.63% and 7.23% against doubled copy. Keep the existing daemon path.

The [48-queue follow-up](../evidence/s03/udp-compact-evaluation/README.md) grouped replies in place and reduced listener receive capacity from 26 to 19.5 MiB. All 795,648 candidate replies matched. Against 64 queues, paired throughput rose 5.95% and 10.20% and CPU ticks fell 9.09% and 10%. Low-load p99 rose 6.91% in schedule B. Neither schedule met the throughput threshold against doubled copy. Keep batching experimental.

The [equal-capacity comparison](../evidence/s03/udp-grouped64-evaluation/README.md) kept 64 queues and 26 MiB. Grouping improved throughput by 7.63% and 7.34% against individual sends and passed the local gate twice. All three variants delivered every reply in the timed schedules. In separate stalled bursts of 1,232-byte messages, grouped 48 lost 517 of 98,304 packets. Both 64-queue variants lost zero. Prefer grouped 64 for further burst tests. It had no consistent throughput advantage over grouped 48. The [per-socket traces](../evidence/s03/udp-grouped64-evaluation/README.md#where-the-packets-went) distinguish overflow before the listener resumed from observer loss after delivery. Verify both sides separately. Keep 63 observer sockets during overload and check the busiest queue against the measured packet charge.

The first 120 `S03-UDP-BATCH-002` processes sent whole bursts before reading replies. A [further 120 processes](../evidence/s03/udp-reply-evaluation/CONCURRENT.md) used concurrent receipt and per-socket drop counts. In the replication, all nine clients recorded zero drops. The single-send variant gained 12.07% in paired median throughput, but two pairs each lost 123 extra saturation datagrams at the listener. Grouped sends gained 10.96% and lost 1,088 extra overload datagrams in one pair. Both failed the loss requirement.

Retain each schedule’s baseline. Timeout penalties and host activity affected the comparisons. Repeat the single-send and receive-queue tests on a dedicated host, then verify the daemon under representative loads before changing the production path.

The [single-socket daemon trials at `a5468c69`](../evidence/s15/udp-burst-a5468c69/README.md) isolated receive-buffer reuse, batching, polling, grouped sends and queue size in 408 timed processes. Only the hybrid with the default queue passed twice against the experimental scalar control at equal capacity. No mode passed twice against stock. Grouping held admission slots while handlers waited for the writer. Only grouped modes recorded global-limit rejections during timed overload. Compare stock, single receive with buffer reuse and the hybrid with ordinary replies on dedicated hardware.

The [ordinary-receive follow-up](../evidence/s15/udp-burst-a5468c69/REUSE.md) compared four builds in 288 processes. Copying into reusable storage passed all six initial comparisons against stock. In [96 more processes](../evidence/s15/udp-burst-a5468c69/REUSE.md#allocator-sensitivity) it missed p99 twice at default allocator settings. A 2 MiB glibc trim threshold removed measured stock saturation page faults, but seven pairs lost extra replies. At matched thresholds pooling retained an overload delivery benefit and fell short of the saturation throughput requirement. Measure allocator settings and buffer reuse separately, including memory retained through idle recovery.

The [latency trials](../evidence/s15/udp-burst-a5468c69/LATENCY.md) preserve the 512-query low-load check and add a separate 4,096-query check after idle. Across 192 processes testing allocator settings, pooling with a 2 MiB trim threshold finished within the p99 limit twice but retained 2,956 KiB more anonymous memory than stock. In 288 more processes, the listener tried one poll of an admitted request when no handlers were pending, with and without a pool, alongside stock and pool-only controls. Without pooling, mixed low-load p99 fell 5.42% and 9.46% against stock at glibc defaults. Both mixed series passed the full local rule. Short queries exceeded the low-load CPU limit in one series and padded queries exceeded the p99 limit. Test fairness and delayed work alongside ready replies on dedicated hardware. Keep Q042 open.

[MI-074](Technitium-Comparative-Matrix.md#mi-074) separates allocator and fat-LTO effects on the ordinary daemon. The [initial study](../evidence/s15/allocator-lto-32c3731b/README.md) exposed latency and loss regressions alongside faster bursts. The [six-build repeat](../evidence/s15/allocator-lto-d4377384/README.md) measures anonymous huge pages, ingress controls and encrypted workloads separately. Use the [named build comparison](../tools/perf/Q042.md#compare-allocator-and-lto-builds) for a reserved-host repeat. Hold the allocator fixed for socket experiments. Keep Q042 open.

The [loopback diagnostic suite](../tools/perf/README.md) exercises the default
16-per-IP and 128-total ingress boundaries with held cold requests. It records
verified replies, unanswered IDs, peer work, CPU ticks, RSS, latency and elapsed
batch time across local authority, policy, warm, cold and mixed queries.

The [`S15-IO-001` release trials at `68700e9`](../evidence/s15/doq-cache-qualification/README.md) used isolated loopback namespaces on one shared Linux x86-64 host.

| Workload | Observed result | Remaining qualification |
|---|---|---|
| [DoQ delay and loss](../evidence/s15/doq-cache-qualification/README.md#doq-link-delay-and-loss) | With 5 ms delay and 0.5% configured loss per direction, each of four runs verified 512 cold answers and eight more after removing the impairment. Reuse sent fewer packets for both seeds. | Repeat across peers and loss patterns. One-shot p99 ranged from 101.2 to 1,025.8 ms across just two seeds. |
| [Allocation estimates](../evidence/s15/doq-cache-qualification/README.md#allocation-and-saturation-controls) | Cold DoQ requests averaged about 413–414 allocator calls per reply by default and 96 with reuse. The estimates subtract a primed process baseline and include asynchronous and shutdown work. | Measure live memory and per-stage costs separately. Check saturation, recovery and peer connection limits as the number of views grows. |
| [Ingress limits and recovery](../evidence/s15/doq-cache-qualification/socket-recovery.json) | Both runs left one request unanswered when offered 17 requests from one IP and again at 129 overall. A subsequent cold lookup succeeded in each process. | Repeat under sustained load on target hardware and check recovery time. |
| [Native cache pressure](../evidence/s15/doq-cache-qualification/README.md#mixed-ttl-native-cache-pressure) | All 139,264 replies passed across four runs with a 16-entry cache. The previous FIFO refetched the hot answer 128 times across two runs. The current policy avoided every refetch. | Each candidate run lasted about 72 seconds. Repeat with representative TTL distributions, byte limits, cache sizes and longer runs. |

The [VM108 replay at `b142287c`](../evidence/s15/vm108-cache-b142287c/report.json) ran baseline, candidate, candidate, baseline. All 557,056 replies matched. The candidate avoided all 512 hot refetches. Combined CPU rose from 21.96 to 24.03 seconds and the highest measured peak rose from 12,032 to 13,556 KiB. These are shared-host observations without an agreed comparison margin. The [earlier excluded attempt](../evidence/s15/vm108-cache-a7330b6f/README.md#excluded-attempt) stopped on baseline SERVFAIL and contributed no samples.

Q042 remains open for agreed service limits, target hardware, physical network measurements, matched comparisons and independent review. The [qualification plan](../evidence/performance/q042-qualification-plan.json) registers the historical shared-host results as diagnostic-only and lists the required target inputs. The performance workflow records content-addressed build environments for new loopback runs; those records cannot qualify a target host.

The [Q042 workflow](../tools/perf/Q042.md) separates four levels of evidence.
The [five loopback series](../evidence/s15/q042-7212323b/README.md) verified
325,350 replies, including admission boundaries and recovery across ten
receiver modes. The [comparative benchmark](../tools/perf/Q042.md#prepare-a-comparative-benchmark)
uses five alternating pairs with 120-second target phases on a reserved
host such as VM108. A separate generator measures replies. Record CPU
affinity and contention and freeze engineering limits before running.
The dedicated reference and deployment profiles each require 12 alternating
pairs, one-hour target phases and independent generator, observer and host
records. Deployment requires its own approved limits and independent review.
The current evidence leaves ordinary sockets in place and AF_XDP deferred.

The [UDP ingress path](../crates/tdns-transport/src/ingress.rs) reuses the receive buffer, copies each accepted payload and schedules a task for it. On Linux the [wildcard adapter](../crates/tdns-transport/src/udp_destination.rs) carries the local destination through reply transmission. Check [Q045](Technitium-Rust-DNS-Checks.md#q045--wildcard-udp-destination-identity) when comparing concrete and wildcard listeners. The [S05 pressure exercise](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/tools/reference/replay_resolver_service.py#L498-L550) checks sequential cold lookups, overload and recovery on loopback. Its p99 includes the synthetic peer. It cannot establish physical network throughput or the benefit of a different backend.

The [admission regression](../evidence/s15/UDP-ADMISSION-RECHECK.md) distinguishes a ready burst from handlers deliberately held open. At capacity, verify that newly dispatched handlers get a turn to finish, that only completed slots are released and that sustained overload still sheds requests. Check per-IP and global rejections separately from kernel drops.

- `S15-IO-001`. Establish a release-build socket baseline. Use the [default admission limits](../crates/tdns-transport/src/ingress.rs) in an isolated run. Offer 15, 16 and 17 concurrent requests from one IP while holding work open. Then vary aggregate concurrency around 128 across enough addresses to stay below each peer limit. Record actual admissions before interpreting throughput.

  For each timed warm-cache row, prime a deterministic local peer and verify the positive answer or NXDOMAIN with SOA first. Require a measured zero peer-query delta throughout timing for each name. Reject the row if the observer is missing or sees a query. The [development-only daemon check](../tools/perf/check_warm_cache.py) exercises this gate for both answer types. The [two isolated runs at `bee5a1e`](../evidence/s15/WARM-CACHE-PEER.md) verified 100 warm reads per answer type per run. Injecting one peer query failed the control.

  The [two-view UDP replay](../evidence/s15/warm-cache-bb474db3/README.md) at `bb474db3`
  verified 400 timed replies per run. The [transport replay](../evidence/s15/warm-cache-multitransport-915263b8/README.md)
  at `915263b8` verified 1,600 per run across TCP, DoT, DoH/2 and DoQ. Each
  campaign ran twice with positive and NXDOMAIN answers in both views.
  Every timed sample had zero peer-query delta. Both checkers rejected an
  injected peer query at sample 50. These runs establish cache use. Q042
  still requires agreed budgets and matched measurements on target hardware.

  Test local authority, policy answers, warm hits and cold misses separately, then mixed. Hold views, limits, CPU allocation, hardware and inputs constant. Compare reusable payload buffers and bounded workers separately. If a daemon workload warrants revisiting [`recvmmsg` and `sendmmsg` batching](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/src/knot/server/udp-handler.c#L324-L387), use a safe Rust interface compatible with the MSRV and the workspace ban on unsafe code. Include short batches, partial sends, low-rate tail latency and cancellation. Keep the portable implementation available on every supported platform.

- `S15-IO-002`. Decide whether profiling shows a remaining socket bottleneck. If ordinary sockets meet the budgets or the bottleneck lies elsewhere, record deferral. If socket overhead limits throughput after batching, consider an opt-in Linux AF_XDP trial on an isolated supported NIC. Limit the trial to a dedicated query-only UDP listener. Keep TCP, transfers, UPDATE and encrypted transports on ordinary sockets. Reuse the same dispatcher, policy, identity checks, limits, response budgets and telemetry. Test start failure, rollback and return to ordinary sockets without duplicate replies or lost policy checks.

Before testing, specify target load, maximum loss and p99, CPU and memory budgets, recovery window and minimum worthwhile gain. Follow the [benchmark protocol](Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks). Compare correctly matched replies per second under those limits. Report repeats, confidence intervals, CPU per completed query, allocations, per-stage drops and recovery. Reject a faster result that changes reply semantics or hides rejected work. In S08 add distinct counters for ingress limits, resolver admission, expiry and send failures. Correlate with independent NIC and generator counts.

For AF_XDP record kernel, driver, queue pairs, CPU affinity, copy mode and privileges. Require equivalent network filtering and independent traffic accounting before adoption. Verify readiness and cleanup on the target device. Review [Knot's device constraints](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/operation.rst#L1754-L1833) and [TCP and QUIC limitations](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/reference.rst#L801-L827) before expanding scope. A generator such as [`kxdpgun`](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/doc/man_kxdpgun.rst#L14-L22) counts responses without correlating them. Pair counts with an independent correctness observer.

**Control.** Exchange two answer identities while preserving aggregate totals. Separately report a dropped request as a successful response.

Keep TCP Fast Open outside the baseline. For S14 record supported distributions, architectures, kernels and library versions from clean package, upgrade and rollback tests on Linux x86-64 and ARM64. [Knot's packaging changes](https://github.com/CZ-NIC/knot/blob/ffe6e46a77b33879e4b47645eea843542b8e3e7d/NEWS#L134-L142) do not determine this project's support matrix. Ordinary packages must work without XDP privileges, Knot utilities or a .NET runtime.

The [live S05/S06 handoff at `b142287c`](../evidence/s06/authority-handoff/b142287c-report.json.gz) records
Q046, Q048 and Q049 with a stock daemon and both reporting modes. The
[complementary Q040 schedule](../evidence/s05/denial-handoff/README.md) records
the 26 remaining ordinary questions with local authority. Its DNAME, referral
and truncation findings and scope limitations remain open for disposition.
Neither report grants independent approval or aggressive synthesis credit.
