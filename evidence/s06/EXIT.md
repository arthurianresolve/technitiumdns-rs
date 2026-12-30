# S06 functional review

<!-- replay status -->

- Selected [S06 routing and referrals](native-integration-eca66a1b/report.json) from `eca66a1b`.
- [Replay at `47efc68f`](../material-improvements/replay-47efc68f.json) recorded `authority-routing` as **passed**.

<!-- end replay status -->

The [`266af6cb` report](native-integration-266af6cb/report.json) records two
passes with 11 routing and eight referral daemons each. The campaign passed
at `d5534219` after the earlier [`dbf58b30` report](native-integration-dbf58b30/report.json)
had failed the runtime source check. Independent review remains open.

The earlier [routing and referral replay](native-integration-1024c3eb/report.json)
covered 38 daemons in two passes after the [signature-expiry correction](../s05/RESOLVER-REPLAY-1024c3eb.md).
The [earlier routing report](native-integration-a0e0db54/report.json),
[DNSSEC lifetime replay](../s05/RESOLVER-REPLAY-a0e0db54.md) and
[ECS replay](../s05/RESOLVER-REPLAY-74d2b654.md) retain their original scope.
The [candidate tests](../material-improvements/README.md) cover client-prefix
views and online publication. [Q048 and Q049](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions)
now have [live stock-daemon integration evidence](authority-handoff/README.md).
Independent review remains open.

The
[routing/referral refresh](native-integration-admission-refresh/README.md) at
`8f9330b9` repeats that scope after shared client admission, with retained raw
audit and current-source checks. Other integrated comparisons, measured coverage
and independent disposition remain open. The historical subset decision retains
its recorded scope.

The [earlier routing/referral snapshot](native-integration-lifecycle/README.md)
repeats the matrices in 38 daemons at `5ab366b5`, using stock build `6948d1ba`.
The six forwarding refusals and two unbound child referrals now have explicit
pending entries in the compatibility register. This adds traceability without
replacing the historical subset decision or approving the current runtime.

**Accepted on 17 December 2026 for native primary zones, forwarding zones,
local special names, catalogue membership and direct referrals in the
[documented subset](AUTHORITY.md).** The follow-up below adds optional
[single-hop child resolution](AUTHORITY.md#delegated-child-lookups).
The six stricter forwarding decisions remain in both configurations.
This decision supersedes the earlier open integration status. It grants no
pilot, production or release approval. The [later integrated candidate rerun
at `64ca3e2`](../s05/INTEGRATION-2026-12-17-64CA3E2.md) leaves S05/S06
integrated acceptance open.

Codex reviewed the sources, two independent original runs per fixture, the
Rust replays and their failure controls. Separate Codex reviews checked
the routing and admission data, independently decoded DNS traffic with
dnspython 2.9.2 and reconciled all eight differences in the unbound profile. The
[previous resolver review](../s05/EXIT.md) and
[policy review](../s04/REVIEW-02.md) remain prerequisites.

## Exit criteria

| Obligation | Result and boundary |
|---|---|
| Local authority, special names, wildcard, NXDOMAIN, NODATA and referral | [Q011 revision 2](REPLAY.md#q011-review) matched all 21 client and peer observations twice. A cold external control reached the resolver. A complete native answer bypassed it after the cache reset. See the separate RD and permission matrix below. |
| Zone files, metadata and catalogue ownership | [Q034 revision 2](ZONES.md#q034-publication-and-ownership) checked 19 original lifecycle states, 13 Rust store observations and 10 daemon snapshots. Failed validation and conflicting ownership left the live generation intact. Recovery and directory sync follow the documented rules. Rust rejects direct takeover of an independent zone. Explicit enrolment in the original is a different operation. |
| Delegation and opaque records | [Q035 revision 2](ZONES.md#q035-legacy-delegation) covered seven phases, 126 UDP replies and corresponding Rust TCP replies per pass. The native manifest and its RR data survived export, import and restart. This covers the supported manifest format and unsigned legacy referrals. |
| Bounded decode and transport | [Q036 and Q037 revision 2](LIMITS.md) cover eight original layouts, 22 work traces, 16 allocation cases and the encrypted listener experiments. The decoder replay ran twice on this candidate. The earlier opt-in allocation and pressure measurements remain scoped to their recorded build. No production Rust code changed in this integration commit. |
| Recursion, view and route selection | Q009, Q010, Q024 and Q033 revision 2 reruns are below. Native authority and resolver backends ran together. The original signed validation differences from S05 remain visible. |
| Capacity and publication | Q025 revision 2 matched all eight client outcomes twice. A separate Rust test observed the live work map and permits while a second generation was published. |

## Q024 and Q033 routing

The [routing comparison](native-routes-reference.json) used seven UDP peers
returning the same A record at TTL 60. Query 44000 first reached the otherwise
unused server fallback. IDs 44001–44160 crossed two rule orders, five zone
configurations, two client groups, four names and cold and warm reads.
The clients were in overlapping /8 and /32 groups. The original cleared the
cache between clients. Rust used separate backends per view.

**All 161 client packets and peer choices matched per run.** The comparator
checks the client ID and question, then compares every other response byte
by digest. Each stored cold row represents its immediate warm repeat only
after the response body matches and all monitored peers stay silent for
100 ms. The setup row has no repeat. Random upstream IDs are checked for
request/reply correlation before omission.

Each pass observed 73 upstream requests. The fallback saw one, the broad
catch-all 12, wildcard two, exact two, narrow group 16, native target 28
and replacement target 12. The original recorded 145 resolver entries,
64 application decisions and 16 complete local replies. Rust wire captures
measure peer traffic. Separate [dispatcher counters](../../crates/tdnsd/src/authority.rs)
measure bypass. No dispatch count is inferred from silence.

The [original probe](../../tools/reference/NativeRoutes/Program.cs) checks
the actual application target and client prefix. The selected rule is
cross-checked against the same group. The [server order](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3921-L3974)
gives a complete local answer or native forwarder priority over the app.
Both declaration orders produced the same decisions.

### Single edits

Each row counts eight evaluated client/name combinations. Two extra
contexts with a missing client or listener stay unknown. A response change
includes flags. A decision counts once even if both peer and reply change.

| S04-IMPACT-001/002 comparison | Changed | Unchanged | Unknown | Different peer | Different reply |
|---|---:|---:|---:|---:|---:|
| Unchanged replay or reversed rule order | 0 | 8 | 2 | 0 | 0 |
| Replace only the native target | 6 | 2 | 2 | 6 | 0 |
| Add one complete local answer | 2 | 6 | 2 | 2 | 2 |
| Edit only its A address | 2 | 6 | 2 | 0 | 2 |

Adding the local answer set AA without changing A data. Changing just the
route preserved every response body. There were no filter changes or new
allows or blocks. [S04](../s04/CONFIGURATION-IMPACT.md) covers the list edit.
The [daemon reload test](../../crates/tdnsd/tests/authority/forwarder_zone.rs)
also exercised idempotent publication, target replacement, local edits, a
rejected partial binding and restart. The earlier in-flight response did
not replace the new route's cached answer.

### View isolation and signed forwarding

The [native overlays](../../tools/reference/replay_authority_forwarding.py)
repeated S03-RECURSE-001 through 004 with four external and four primary
queries. Only the permitted recursive miss reached the peer. S05-VIEW-001/002
held both view-specific peers concurrently, reversed order with equal and
different answers, and observed all eight cold requests and no warm peer
requests. The swapped-peer control failed even for equal data. These are
Rust functional reruns. The [S05 original app comparison](../s05/RESOLVER-VIEWS.md)
used different view machinery and retains its own warm-cache results.

S05-FORWARD-001 also checked selection, source, certificate name failure
and fallback silence. For S05-FORWARD-002, two [signed daemon runs](../../tools/reference/replay_daemon_dnssec.py)
each exercised 33 scenarios. Ten used native forwarders across DoT and
DoH/2. Each had four full DNSSEC projections and one narrower plain query
check. The latter covers ID, response code, clear AD, no OPT and peer
silence. The native insecure-delegation case still used nine cold peer
queries against seven in the original. The other native counts agreed.
[S05](../s05/EXIT.md#q033-forwarding-and-validation) retains the provider
and validation limits. The private fixture roots remain outside normal builds.

## Q025 admission

The [paired sequence](native-admission-reference.json) covers
S05-ADMISSION-001/002. IDs 45001–45008 produced seven replies and one
bounded UDP omission, with three upstream requests per run.

- A priming request populated the cache. A held UDP miss and eligible TCP
  request shared one upstream answer and received their own IDs.
- The warm answer and local UDP and TCP answers succeeded before release.
  The original recorded no recursive dispatch for either local answer.
- An unrelated UDP request received no response during the 100 ms hold
  check or the subsequent release and retry checks. The original separately
  returned no result for direct dispatch 45009. A fresh request for the
  excluded name succeeded after release.

The [original](../../tools/reference/NativeAdmission/Program.cs) ran with
one processor, one held key and 50 queued marker callbacks. All 50 drained.
The [Rust daemon](../../crates/tdnsd/tests/authority/admission.rs) used one
worker, zero queue and two waiters. Matching outcomes do not imply equal
capacity. Pending client IDs are socket observations.

The separate [pool test](../../crates/tdns-resolver/src/pool/tests/native_admission.rs)
observed one worker, one queued key and four occupied waiter permits.
With a spare waiter but no new work slots, the other view and an unrelated
name were excluded. A same-view caller joined, then an extra waiter was
excluded. Warm and authoritative answers remained available. Publishing
generation 2 changed the A address in both views without another resolver
entry. Cancelling one waiter restored its slot. All work drained and both
previously excluded requests succeeded on retry.

## Referral and permission differences

**S06-REFERRAL-001 matched 26 of 32 outcomes with a configured child
and 24 of 32 without one, twice per profile.** The
[reference](referral-reference.json) crosses two clients, RD clear or set,
local, external, child and native-forwarder names, each queried twice.
The [comparison](../../tools/reference/compare_referral.py) checks all
sections, observed peers and the exact Rust result for each exception.
A return to original behaviour on any exception requires review.

| IDs | Pinned Technitium | Accepted Rust result for this scope |
|---|---|---|
| 46007–08 | Native forwarder answered with RD clear | REFUSED, flags 8085, no peer |
| 46023–24 | Native forwarder answered with RD clear and recursion denied | REFUSED, flags 8005, no peer |
| 46031–32 | Native forwarder answered with RD set and recursion denied | REFUSED, flags 8105, no peer |
| 46013–14 | Permitted RD query followed the child NS, then reused the cached A answer | Bound view matched both. Unbound view returned NS and glue, flags 8180, no peer |

The [original branches](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3874-L3888)
treat native forwarding and child recursion differently. The
[Rust dispatcher](../../crates/tdns-engine/src/lib.rs) requires RD and
recursion permission before forwarding. Retain that policy. The
[replay](../../tools/reference/replay_referral.py) changes only the
binding in the permitted view. A separate correlated query establishes
that the child socket is observable. For 46013 the bound client received
`192.0.2.7` after one RD-clear child request. For 46014 it received the
same A answer with no further peer work. Neither request used the default
or native forwarder. Removing the binding restores the unbound result.

### Child resolution follow-up

The [baseline](https://github.com/arthurianresolve/technitiumdns-rs/commit/9f8cf1cf862dd97a4bde9b0a83733e25d3c18b1a)
reproduced the two direct referrals twice and rejected the new view setting.
Two fresh Technitium 15.6.2.0 captures reproduced the frozen reference
byte for byte after normalization. The candidate kept the reference and
Cargo.lock unchanged. With Rust 1.99.1 on Linux the workspace passed 248
tests with 11 ignored. All 109 Python reference tests passed. Formatting,
default and DNSCrypt Clippy checks, and the evidence verifier passed.
The SHA-256 digest of `git ls-files -s Cargo.toml Cargo.lock crates tools/reference`
was `e68003fffe0e2f85b0e692904e443fd2da9580bd1c103b20e95ebe63ff9fa543`.

The [daemon test](../../crates/tdnsd/tests/authority/child.rs) isolates two
overlapping views on different ports, including simultaneous reads and warm
answers. It checks RD, permissions, DS, UDP ANY, untrusted AD, a non-authoritative
response, competing routes and glue replacement, removal and restoration.
The [signed test](../../tools/reference/independent_child.py) used a fresh
synthetic Ed25519 chain in each of two runs. A matching parent DS and pinned
child key authenticated the answer and its cached repeat. A mismatched DS
or missing validation with DS returned SERVFAIL before any peer work,
including on CD requests. An altered signature primed only the unchecked
path. A checked request made fresh A and DNSKEY lookups and returned SERVFAIL.
These signed checks are independent Rust controls, separate from the
32-case original comparison. Multi-key rollover, signed denial and deeper
delegations remain unverified here.

A later [algorithm review](../s05/DNSSEC-ALGORITHM-REVIEW.md) retained the
Ed25519 fixture and added an ECDSA P-384 signed-child control. Both algorithms
passed matching-DS, wrong-DS, validation-disabled and altered-signature cases
twice in fresh namespaces. The original-server P-384 result remains unmeasured;
this follow-up does not revise the historical S06 acceptance decision.

Use the default daemon build and a loopback-only namespace. The signed
test uses the optional dnspython DNSSEC environment from
[the independent validation procedure](../../tools/reference/independent_dnssec.py).

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
cargo +1.99.1 test --locked --offline -p tdnsd --test authority child::
bash tools/reference/replay_native.sh
for pass in 1 2; do
    python3 -B tools/reference/independent_child.py target/debug/tdnsd
done
```

## Reproduction and handoff

The [original S06 integration build](https://github.com/arthurianresolve/technitiumdns-rs/commit/f4fb8c83ac7f2d24c8e57bb7d2fa064eaa96a6d1)
used Rust 1.99.1, edition 2024, x86_64-unknown-linux-gnu, default features
and a separate resolver `fixture-roots` build for signed tests.
Cargo.lock SHA-256 is `3184f3b41bbdebb891e2ee4016b08d75f2f0950e1c797d9818416bbaa11bccc1`.
The only lock change adds the existing authority crate to resolver tests.
The digest of the eight S06 evidence files with the command below is
`036612f56da6b2479fcfc4fccc078df4525af25fc25ffde3c1fb3f42c4b3b086`.

```sh
(cd evidence/s06 && export LC_ALL=C && sha256sum *.json *.txt *.csv | sha256sum)
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
```

Local results were 233 Rust tests passed, 11 opt-in tests ignored and
106 Python tests passed. Controls reject lost peer attribution, wrong
permission results, missing glue, lost dispatch, duplicate work and
incomplete cleanup. Run the following in a fresh loopback-only Linux
namespace with cached dependencies, OpenSSL and UDP port 53 available
on the synthetic child address. The [Verify workflow](../../.github/workflows/verify.yml)
also runs the [Q011 comparison](REPLAY.md#reproduce). The
[resolver workflow](../../.github/workflows/resolver-spike.yml) owns the signed matrix.

```sh
bash tools/reference/replay_native.sh
bash tools/reference/replay_zones.sh
bash tools/reference/replay_decode.sh
```

Only for original recapture, use the [S00 pins](../s00/review-2026-12-15/reproduction.json)
and development SDK 10.0.405 with runtime 10.0.16. The reviewed JSON files
pin the harness sources and assemblies, including AdvancedForwardingApp
for the route comparison. Each capture requires two different processes.
The local runner brought up loopback with an equivalent interface ioctl
inside each fresh namespace because netlink was unavailable. The normalized
outputs from all three fresh pairs reproduced the frozen files exactly.

```sh
bash tools/reference/capture_authority.sh routes
bash tools/reference/capture_authority.sh referral
bash tools/reference/capture_authority.sh admission
```

**MC/DC remains unmeasured** for both builds. The [decision scope](../../technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv)
covers recursion, admission, forwarding, referral, publication, delegation,
decoding and encrypted transport. These functional observations establish
no independence pairs. Reopen affected comparisons when pins, limits,
handlers, route bindings, corpus or observation rules change.

[S07](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery)
starts with Q038 authenticated changes, prerequisite checks and restart state,
then transfer recovery and Q039 refresh scheduling. Repeat Q021, Q034–Q035
and Q037 on the new paths. S10 owns signing, S13 secondary catalogue
replication and S15 sustained load and release coverage. General delegation
walking and remote CNAME completion remain outside the single-hop subset.

### Admission-runtime routing and referral refresh

The [source-bound replay](native-integration-admission-refresh/README.md)
at `8f9330b9` records 38 daemons and 450 observations after 19 unrecorded control
daemons. Raw audit and current-source verification pass. Both named routing
and explicit-child Rust regressions pass on the same runtime manifest with
locked offline Rust 1.99.1. The pending S06 deviations retain their decisions.
Other integrated comparisons, measured coverage and independent acceptance
remain open; the separate legacy forwarding-index scope is not qualified here.
