# Complementary Q040 ordinary-path observations

The [handoff at `1618ca97`](1618ca97-report.json.gz) used the
[stock build from `a286832d`](../denial-corpus-a286832d/build.json)
shared with the [signed comparisons](../signed-original-1618ca97/README.md).
The 26 questions ran in both orders, followed by 14 iteration controls.
Three differences and seven scope gaps remain open.

## Before the connection pool documentation update

The [previous capture](ad6263d4-report.json.gz) used the
[admission source build](../denial-corpus-e0250dfb/build.json).

## Before the admission documentation update

The [descriptor-reporting replay](2cb17e64-report.json.gz) at `2cb17e64`
verified 52 processes, 142 replies, 142 local controls and 442 peer
exchanges. All 14 iteration controls repeated. Bare referrals, truncated
UDP answers and signature fanout still require review. The seven scope
gaps remain open.

## Before descriptor reporting

The [post-admission replay](444c2cfe-report.json.gz) used the
[stock daemon](../denial-corpus-7212323b/build.json) from `7212323b`.
It repeated all 26 questions in both orders and the 14 iteration controls.
The three differences and seven scope gaps remain open. See the
[signed comparisons](../signed-original-444c2cfe/README.md) for the
related lifetime, outage and child-completion results.

## Before the UDP admission fix

The [post-reload replay](1029825c-report.json.gz) repeated the schedule
below on `1029825c`. The updated checker verifies the archived cohorts
separately. The three recorded differences and seven scope gaps remain open.

## Earlier capture at `36937aa4`

The [replay at `36937aa4`](36937aa4-report.json.gz) repeated the 26 questions
in both orders with 52 processes, 142 resolver replies, 142 local authority
controls and 442 upstream exchanges. Fourteen additional isolated processes
exercised the existing `iteration-policy-limit` question in ascending and
descending order. They added 28 resolver replies, 28 local controls and
84 upstream exchanges. Every repeat was quiet on the network.

The [previous replay](fc809037-report.json.gz) used earlier fixture inputs.
The new capture checks the updated denial and lifetime source files
against the same Rust runtime at `0ffdc971`.

| Signed NSEC3 iterations | Cold and repeat replies | State after repeat |
|---|---|---|
| 0, 99, 100 | NXDOMAIN with AD | One response entry and one cache hit |
| 101, 499, 500 | SERVFAIL, AD clear, no EDE | One failure entry, zero response entries and zero cache hits |
| 501 | SERVFAIL, AD clear, EDE 6 | One response entry and one cache hit |

The checker reconstructs the NSEC3 hash and bitmap, checks the six cold
exchanges and distinguishes failure backoff from a response hit. These
observations close the ordinary iteration boundary gap. They add no new
corpus IDs. [Seven gaps](../RFC8198-REVIEW.md#remaining-scope-gaps) and three
differences remain open.

## Earlier handoff

At `a0ed595bef3c303337acc4b2ae49847eb5a7ce30`, two reversed schedules ran
all 26 question IDs outside the first three ordinary-denial campaigns.
The [typed report](report.json.gz) contains 52 fresh daemon processes,
52 independently generated trust roots, 142 client replies and 442
physical upstream exchanges and 142 interleaved local authority replies.
Every resolver result was followed by an authoritative A query from the
same client IP address. Before-and-after samples confirmed unchanged resolver
counters and upstream attempts. Resource samples remain separately visible. The [offline checker](../../../tools/reference/verify_denial_handoff.py)
reconciles source, build, case IDs, phases, client flags, signatures,
peer traffic, cache charges, cancellation and strict expiry.

These are complementary observations. **They add no accepted corpus IDs.**
The earlier [71-ID qualification](../denial-corpus-8564f04e/README.md)
retains its scope. This earlier run recorded three difference categories and eight
scope gaps. RFC 8198 aggressive synthesis remains
disabled and awaits the independently reviewed design. Tests of ordinary
response caching do not qualify a future proof store.

## Results and limitations

| Corpus family or case | Observed result and remaining work |
| --- | --- |
| DS-CUT child apex and mixed parent/child | Both checked reads returned SERVFAIL with AD clear and EDE 6. The child-apex run supplied a child-side NSEC3 proof before allowing the separate parent DS control. No answer-cache entry remained. The mixed response carried independently signed parent and child components without a complete parent denial. |
| DNAME descendant redirection | The [correction at `6f3bb89a`](../dname-resolution/README.md) authenticates the signed DNAME, exact derived unsigned CNAME and independently signed terminal A. Both orders returned NOERROR with AD cold and warm; six cold exchanges and zero warm exchanges were measured. The pre-fix SERVFAIL remains in the separately pinned archive. Original-server comparison and independent review remain open. |
| CNAME terminal denial | The signed alias in `corpus.example.` and complete terminal denial in `other.example.` returned authenticated NXDOMAIN, then remained warm without peer work. |
| Complete unsigned referral | The RFC 5155 B.3 closest-encloser proofs and unsigned delegation returned SERVFAIL with EDE 6 when supplied as a bare recursive-peer referral. The separate [iterative child-completion control](../insecure-child-control/README.md) returns the unsigned MX with AD clear and rejects three invalid checked profiles. The bare-referral disposition remains open. |
| Covering opt-out | Both independently queried names returned NXDOMAIN with AD clear. The new name reached the peer. Repeating that name used the ordinary response cache. No aggressive synthesis is claimed. |
| Same context and ordinary budgets | Each new question made ordinary peer work and authenticated its own denial. Repeating the exact name stayed warm within the configured cache budget. |
| Distinct views | The identical name was resolved independently in two client views using the same peer and signed data. Each cold read made six physical exchanges. The source view remained warm. Dynamic route replacement remains untested. |
| Changed trust | The identical name authenticated under the first root and failed with AD clear under a distinct root. The source context stayed warm. Both root digests are retained. This tests static distinct contexts, with same-context trust reconfiguration still open. |
| ECS isolation | The identical name used disjoint public client ranges. Each fetched six peer responses, including an independently validated chain. Leaf ECS was capped at /24. Chain requests had no ECS. Client replies echoed the current /32 source and /24 scope, and the original partition stayed warm. |
| Authority publication | A cached authenticated denial was superseded by a newly published local A. Both later reads returned the authoritative A with AD clear and no recursive work. The old cache entry remained charged but could not override current authority. |
| CD bypass | The unchecked read returned raw NXDOMAIN with AD clear. A checked read fetched and authenticated its own proof, then remained warm. |
| Entry/byte limits and partial admission | Complete authenticated denials still reached clients with a 1,024-byte response-cache limit. No answer-cache entry or byte charge remained. Repeats refetched. This does not test a separate aggressive store, per-zone budget or proof-store transaction. |
| Query work | A TCP peer supplied ten independently checked signatures on the selected proof. The first and new-name lookups performed ordinary validation. The large client response was truncated. A synthesis scan/hash budget is not implemented or tested. |
| NSEC3 iteration policy | A signed proof with 501 iterations returned SERVFAIL with AD clear and EDE 6. The repeat made no peer request. A charged response entry remained for this result. The later boundary sweep above covers both iteration thresholds. |
| Eviction and expiry | A one-entry cache admitted each independently queried name and refetched after the one-second proof TTL. New foreground work completed after expiry. Aggressive-store index and concurrent cleanup behavior remain untested. |
| Two new names | The primed proof did not synthesize answers for either new question. Each question made its own peer and validation work. |
| One caller cancels | Two callers shared a held leaf. The first reached its resolver deadline with SERVFAIL and EDE 0. Its waiter slot was released while one worker, one flight and the survivor remained. The survivor authenticated the released proof and its repeat was warm. |
| Expiry while held and publication transition | A proof live when selected expired before release. Local authority published after strict signature expiry. Both reads returned SERVFAIL with AD clear and EDE 6, refetched and retained no answer entry. Real time was used without changing the host clock. |
| Worker timeout and foreground recovery | The held worker exceeded its 250 ms budget. First and backoff replies returned SERVFAIL with EDE 22 and 13. After the failure interval, a new foreground lookup authenticated the denial. |
| Wire limit | A complete internal denial exceeded the client's 512-byte UDP budget. The reply was truncated to 50 bytes. TCP returned the complete 653-byte denial from cache with no peer work. The truncated reply retained AD, differing from the corpus's proposed conservative profile. |
| Client metadata and diagnostics | Changed ID and question case, DO-clear AD request and CD inspection used current caller metadata. The unrelated peer EDE and additional A record did not escape. |

The large signature-fanout replies also retained AD when truncated. The
checker reports that difference separately from the missing synthesis
budget. Truncated replies contained no partial proof RRsets and omitted
OPT, so DO was absent. These observations require standards and policy
review. They grant no approval for the proposed conservative profile.

The TCP test peer intentionally closes each stream after one response.
Its 15 attempted exchanges per process include reconnect attempts for
eight physical requests. Other profiles use UDP, where attempted and
physical exchange counts match. Counter checks preserve that distinction.

## Reproduction and exclusions

The report embeds the frozen stock build and full runtime snapshot at
`a0ed595b`. Its executable digest is recorded in the accompanying
[child-control verification record](../insecure-child-control/verification.json).
The interleaved local authority controls belong to this current executable;
the full [authority route handoff](../../s06/authority-handoff/README.md) retains
its earlier source identity and requires its own current-source rerun.
Only the development fixture-root feature was enabled. The Rust daemon
ran independently of the original server. A new Ed25519 chain was
generated and validated by dnspython in each process. Private keys and
raw DNS packets are absent from this archive.

```sh
python3 -B tools/reference/verify_denial_handoff.py
PYTHONPATH=tools/reference python3 -B -m unittest test_denial_handoff test_archive_qualification test_s05_followups
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn "$PY" -B -u tools/reference/capture_denial_handoff.py --binary "$BUILD/tdnsd" --output "$OUT"
```

Fresh capture needs a private new output directory, isolated loopback,
dnspython 2.9.2, cryptography 51.0.1 and a source-matched fixture-root
daemon. The offline checks use the Python standard library and the
committed report. They never generate expected replies from Rust output.

Excluded pilots stopped on a read-only dnspython payload property, a
repeated DS question without a separate parent control, an unserved
CNAME fallback and a missing primary field in a local manifest. A held
proof released at signature equality authenticated at TTL zero, matching
the existing fresh-response rule. The final strict-expiry trial waits
through the next second and independently brackets selection/publication.

The signature-fanout pilot exceeded the negotiated UDP response size.
It was excluded. The final schedule uses TCP upstream for that case and
enforces the UDP capacity for every other response. Earlier full passes
at `97d4ba83`, `729d8768` and `5471fc78` were superseded. The final pass challenges
the identical name across views, trust roots and ECS scopes, retains the
distinct-root witness and queries the local authority after every result. Only the two complete passes at the producing
commit above supply archived rows. The first interleaved-control attempt
at `943acac8` omitted six target-context authority probes. The completeness
check rejected that report. The corrected producer requires a control and
client identity for every result and covers those target contexts.

Next work is an independent original DNAME comparison, the remaining alias
variants, bare-referral disposition, adjudication of
truncated AD, the remaining boundary
and reconfiguration variations, original-server comparison and independent
review. The pending RFC 8198 store has its own acceptance requirements.

## Historical native resource schema 4 requalification

Both complete passes were captured again after runtime commit `b272ca45`.
The producer is `ddabd54e`; the frozen stock build is `10cb0fa1`.
That report superseded the earlier runtime observations, which remain
recoverable from Git history. Resource samples require schema 4 and retain
separate expiry-reclaim and live-entry FIFO eviction counters. Exact-key
expiry uses generic removal and is outside the expiry-reclaim counter; a
zero here does not mean no entries expired. The counter covers scoped
pruning and admission-pressure reclamation.
The one-entry eviction schedule observed FIFO counts 0, 1, 1 and 2;
its expiry-reclaim counter stayed zero. These expectations were fixed from
the implementation before replay. The recorded findings and scope gaps
remain open; requalification grants no new accepted corpus IDs.

A complete requalification attempt at `c6e0574f` was rejected because one
one-second proof had already expired when held. It supplies no accepted
rows. A three-second pilot was also excluded: its proposed caller budget
exceeded the native configuration limit. The corrected fixture rounds the
proof expiry to an integer 750–1,750 ms ahead of generation. It preserves
the 2,900 ms caller and 5,000 ms worker budgets. The producer rejects a
proof that has expired before selection, and strict expiry before
publication remains mandatory. Boundary tests exercise wall-clock rollover
and the maximum strict-expiry wait. Both complete schedules at `e36353e1`
passed on the full `68dc24e0` crate tree, with the original difference
categories and eight scope gaps unchanged. The stock build is `c6e0574f`.

## DNAME correction requalification

The two complete schedules at `6f3bb89a` use the unchanged corpus, fixture
producer and independent signature checks. Only the authenticated positive
DNAME outcome changed. The [pre-fix capture](../dname-resolution/before-handoff.json.gz)
at `94f86e40` remains separately pinned and validates in explicit historical
mode. Mutation tests reject a wrong derived target, overlong alias TTL, warm
peer work and historical data offered as a current result. That report
retains all three other behavior differences and eight scope gaps. No slice,
deviation or decision-coverage approval follows from this recapture.

## TTL, bounded SIEVE and filtering requalification

Both schedules were repeated at `84ffeb64` after the cached-TTL change,
at `88da9372` after the bounded SIEVE merge, and at `a0ed595b` after the
filtering and dispatcher changes from `ef475e9c`. Each used its own frozen
stock executable, fresh daemon processes and independent trust roots. The
latest report retains 52 processes, 142 resolver replies, 142 authority controls
and 442 physical exchanges, with the three differences and eight scope gaps.

The [positive DNAME report at `6f3bb89a`](../dname-resolution/after-handoff-6f3bb89a.json.gz)
and [TTL-era report at `84ffeb64`](84ffeb64-report.json.gz), together with
the [pre-filtering report at `88da9372`](88da9372-report.json.gz), remain separately
pinned. Explicit historical selectors check each against its own producer
and embedded build. Reports cannot select their own expectations or qualify
the current runtime using an older source identity.

The [independent child-completion control](../insecure-child-control/README.md)
uses the same current executable. Its eight fresh daemons verify 40 resolver
replies and 40 live authority controls with 104 physical exchanges. It fills
the previously missing completed-child observation while leaving bare-referral
disposition, accepted corpus IDs, independent review and acceptance open.

## Historical source-qualified candidate after earlier `dev` reconciliation
## Historical source-qualified candidate after earlier `dev` reconciliation

The source-qualified handoff captured at [`a270ccb1`](a270ccb1-report.json.gz)
repeats the 26 complementary Q040 cases in both orders from runtime source
`6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64`. At capture time, its runtime
fingerprint matched `dev` at `c0b4cef296d4ba9431d741958964502dee7b32b6`. The
stock daemon was rebuilt from that runtime source and matches the capture
producer. The main schedule used 52 fresh daemon processes and independently
generated trust roots, returned 142 resolver replies, made 442 physical
upstream exchanges, and paired every resolver result with a same-client live
local-authority reply. Fourteen iteration-boundary controls used 14 additional
processes and added 28 replies and 84 physical upstream exchanges.

At capture time, the checker reported three corpus differences and seven Q040
scope gaps and accepted no new corpus IDs. The source refresh repeated the
DS-cut results, including `child-apex-no-ds` and `mixed-parent-child`; the
[pinned-original comparison](DS-CUT-ORIGINAL-COMPARISON.md) records the frozen
and `a270ccb1` candidate identities. The earlier [`6e772bdb`](6e772bdb-report.json.gz)
and [`37f77426`](37f77426-report.json.gz) handoffs remain historical cohorts.

Since this capture, 25 runtime input paths have changed, so the handoff does
not qualify the current source. Current-source replay remains open. Independent
DNSSEC review, the other Q040 gaps and slice acceptance also remain open.
Aggressive RFC 8198 synthesis remains disabled.

The daemon captured at `a270ccb1` included the DNSCrypt ownership sample ahead
of the resource-budget frame. The Q040 observer retained that sample and
validated the existing frame order. The combined Q040 handoff, archive,
cross-slice and compatibility offline suites passed 57 tests after that replay.
