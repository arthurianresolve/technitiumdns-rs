# Original resolver DNSSEC validation

The later [dispatched UDP comparison](RESOLVER-CLIENTS.md) retains the diagnostics and CD behaviour lost at the raw adapter boundary. The original, unwrapped and wrapped results remain separate.

For `S05-FORWARD-002` (Q033), a pinned Technitium server accepted UDP requests
on loopback and used its actual conditional forwarder and DNSSEC validator.
Each trial started a new server and a new signed peer in a private, loopback-only
network namespace. The root forwarder zone fixed the route to `127.0.0.12:8854`.
Global validation stayed on while the forwarder record varied validation intent.
Prefetch, stale serving and blocking were disabled. The peer built a synthetic
Ed25519 chain for `.`, `com.`, `example.com.` and `lab.example.com.`. Each peer
generated fresh keys and published its root DS only to the fixture server's
private assembly directory. The server loaded that anchor through its public
loader. [Inputs](resolver-validation-inputs.json) · [Paired reference](resolver-validation-reference.json)

| Peer response and forwarded validation | Cold response | Warm response | Client sets CD on the warm cache | Cold peer queries |
| --- | --- | --- | --- | --- |
| Valid signature and matching DS, on | `NOERROR`, AD set, A and RRSIG, EDE 0 | Same answer and AD, no EDE | Same answer and AD, CD set | 8 |
| Altered leaf signature, on | `SERVFAIL`, AD clear, EDE 0 and 6 | Same failure and EDE | `NOERROR`, AD clear, A and RRSIG, EDE 0 and 6 | 8 |
| Parent signs a DS for a different key, on | `SERVFAIL`, AD clear, EDE 0 and 9 | Same failure and EDE | `NOERROR`, AD clear, A and RRSIG, EDE 0 and 9 | 8 |
| Signed denial of child DS, on | `NOERROR`, AD clear, A, EDE 0 | Same answer, no EDE | Same answer, AD clear, CD set | 7 |
| Altered leaf signature, off | `NOERROR`, AD clear, A, EDE 0 and 33 | Same answer, EDE 33 only | Same answer, EDE 33 only, CD set | 1 |

EDE 0 came from the peer. The original validator emitted EDE 6 for the bad
signature and EDE 9 for the DNSKEY that failed to match the DS. The original
server used EDE 33 (`NegativeTrustAnchor`) for its validation-disabled route.
When validation was enabled, the server's peer requests carried DO and CD.
The disabled route sent only the A question with both clear. The peer traced
the arrival of each query before answering and observed zero new queries for
the two warm phases within their 50 ms observation windows. The two bogus
trials therefore exercise both the cached failure and the unchecked cached
answer.

The capture verified four loaded assembly identities and digests, including
the .NET 6 asset from the pinned Bouncy Castle 2.7.0 package used by the .NET
10 server. A separate incorrect digest for that asset aborted before startup
with `Reference assembly digest mismatch: BouncyCastle.Cryptography`. The
capture excluded `Microsoft.Bcl.Cryptography`. Independent Python decoding
verified the packet headers, original question, answer address and types,
RRSIG covered type and algorithm, OPT and EDE. Raw packets, ephemeral anchors,
timings and DNSSEC signature bytes remain under `.reference/`.

The two sets of server processes `833390, 833441, 833493, 833545, 833600`
and `833656, 833709, 833763, 833818, 833869` agreed on 15 replies and all
peer observations. A clean rerun in processes `836694, 836968, 837082, 837137,
837190` and `837248, 837303, 837361, 837427, 837485` reproduced the normalized
report byte for byte. Both runs rejected a wire AD mutation, a changed EDE
observation, a removed delegation observation and a reused process.

## Bad-cache expiry control

The [failure-expiry inputs](resolver-validation-failure-expiry-inputs.json)
repeat the altered-signature and wrong-delegation-key cases with the default
cache settings. Each process asks cold and warm, then waits 11.25 seconds
before asking again. The pinned source initializes `FailureRecordTtl` to
10 seconds in `CacheZoneManager.cs`; this controlled schedule checks the
actual resolver path across that boundary. The [normalized reference](resolver-validation-failure-expiry-reference.json)
has SHA-256 `17b53d7177962a46cd33c14be5f219f7e04dab95a5b0d69b5457661d477fb608`.
The first paired run used processes `1812110`, `1812163`, `1812214` and
`1812276`; a second paired run used `1812448`, `1812503`, `1812582` and
`1812634`. Both normalized reports match byte for byte. The comparator
checks the exact client packets and typed reply fields, the positive peer
observer, loaded assembly identities, distinct processes and subsequent
peer questions. It rejected five mutations: changed EDE, removed or altered
peer observation, changed assembly digest and reused process. Raw packets
and ephemeral keys remain ignored under `.reference/`.
After the runner gained a pre-start delay bound, a third pair in processes
`1812886`, `1812938`, `1812990` and `1813046` matched the same report.
The original no-delay validation matrix also reproduced its frozen report
in ten fresh processes with the updated runner.

Both bogus warm replies made **zero** peer requests after the eight-query
cold chain. After the wait, the altered-signature trial sent one new A query
(nine cumulative peer requests) and the wrong-delegation-key trial sent A
then DNSKEY (ten cumulative requests). The client received SERVFAIL with
EDE 0 followed by EDE 6 or 9 on each phase. This measures the default
failure-cache transition for these two synthetic chains. Rust concurrent
sharing and expiry replay remain open.

## Project-owned validating warm cache

The first bounded cache for the production UDP validation boundary is in
[`dnssec/cache.rs`](../../crates/tdns-resolver/src/dnssec/cache.rs). It stores
locally checked positive A answers and classified bogus outcomes in a private
`Namespace`, bounds entries and estimated retained bytes, and expires bogus
outcomes after the pinned default ten-second failure TTL. It rebinds each
client ID and question, ages retained record TTLs, and removes the peer's
cold EDE 0 from positive warm answers. A secure answer is admitted only until
the selected verified RRSIG expires, and a warm hit rechecks that wall-clock
limit. The validating route is still not admitted to the daemon.

The [synthetic candidate observation](resolver-spike-production-cache.json)
was reproduced byte for byte in two independent loopback network namespaces.
The [comparison](resolver-production-cache-comparison.json) reads the frozen
original and candidate files separately: all 64 cold/warm reply fields match,
and seven of eight phase-specific peer counts match. Secure, altered-signature,
wrong-delegation-key and insecure warm phases each made **zero** additional
peer requests. The insecure cold validation path made eight peer requests,
while the original made seven. This is an open efficiency/trace gap, not an
approved improved-behavior deviation. The first trial does not establish
same-key concurrent sharing, view route selection or daemon integration.
Q033 and S05 remain open.

A separate [post-expiry candidate run](resolver-spike-production-cache-expiry.json)
repeated the two bogus chains twice in fresh network namespaces with the same
11.25-second wait as the pinned original. The
[comparison](resolver-production-cache-expiry-comparison.json) now matches all
48 client reply fields and all six peer-count fields. Both candidate warm
phases made zero new peer requests. After expiry, the candidate made one new A
query for an altered signature and A plus DNSKEY for the wrong delegation key,
matching the original. The earlier candidate observation made eight requests
for each chain; its failed comparison remains in Git history. The updated
comparator rejects that previous observation as a negative control. The correction
reuses only DS/DNSKEY packets whose RRsets and covering signatures were
locally proven secure, bounds that separate cache by entries and estimated
bytes, partitions it by `Namespace`, ages record TTLs, rebinds the query ID,
checks the new question, and refuses expired signatures. Recollection skips
live entries so it cannot restart their DNS TTL. The packet is validated again
on reuse.
The paired replay ran twice in independent namespaces; the candidate fixture
was updated only after both runs agreed. A new negative control initially
found that a secure RRset with an unproven signature could be admitted; the
guard now requires a secure covering signature and the corrected control
passes. This closes the measured post-expiry query-count gap for these two
synthetic chains. It does not yet prove daemon integration, arbitrary
delegations or a reviewed S05 acceptance.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver dnssec::cache
bash tools/resolver-spike/run.sh --production-cache
python3 -B tools/resolver-spike/check_production_cache.py
bash tools/resolver-spike/run.sh --production-cache-expiry
python3 -B tools/resolver-spike/check_production_cache.py --expiry
```

```sh
bash tools/reference/capture_resolver_validation.sh --failure-expiry
python3 -B tools/reference/verify_evidence.py
```

The standalone encrypted Hickory trial distinguishes secure from insecure
proof, but both bogus cases share a typed error and a repeat sends a new
upstream A query. The original returns distinct extended errors and serves
the repeat from its warm cache. Production resolver selection still needs a
reviewed disposition for those differences and the AD compatibility case.
This reference covers the original UDP forwarding path with an isolated trust
anchor. Same-transport encrypted reference and native authority integration
remain open under Q033. [Encrypted candidate trial](RESOLVER-SPIKE.md#signed-forwarding-and-validation-status) · [AD reply capture](RESOLVER-REPLY.md)

## Matched UDP forwarding adapter trial

The standalone Hickory forwarder now repeats the five scenarios over UDP at
the original peer endpoint `127.0.0.12:8854`. The candidate binds
`127.0.0.22`; the original used `127.0.0.1`. Both peers generate their own
fresh signing keys, so the comparison uses typed results and query traces,
not signature bytes. Each candidate cold, warm and separate bypass read ran
with the signed peer alive through a 50 ms quiet window. The peer checked its
listener, source, RD, DO, CD and absent public ECS. Two independent processes
produced the same [candidate observation](resolver-spike-forwarded-validation.json).
The [machine-readable comparison](resolver-forwarded-validation-gap.json)
recomputes from that observation and the pinned original report. Its inputs
are checked separately by the offline verifier.

| Scenario | Original peer requests, cold/warm/CD | Candidate peer requests, cold/warm/separate bypass | Material finding |
| --- | --- | --- | --- |
| Signed, validation on | 8/0/0 | 8/0/1 | A new bypass resolver fetched A and lost the cached RRSIG. |
| Altered signature, on | 8/0/0 | 8/1/1 | The candidate returned typed `DnssecBogus` without the original EDE 6 and repeated A after the failure. |
| Wrong delegation key, on | 8/0/0 | 8/1/1 | The same typed error omitted the original EDE 9 and repeated A. |
| Insecure delegation, on | 7/0/0 | 9/0/1 | The candidate fetched two additional validation records and the bypass read fetched A. |
| Altered signature, off | 1/0/0 | 1/0/0 | The candidate retained the answer but did not produce the original EDE 33. |

All validating candidate requests to the peer carried CD clear; the original
sent CD set. The candidate's resolver API has no client CD input, so the trial
used a separate nonvalidating adapter for its checking-disabled phase. This
is a capability experiment, not a candidate client reply. It does not show
how AD, CD, RCODE or EDE will be encoded for a Rust client. Hickory's
`DnssecBogus` error carries no failure reason at the resolver boundary;
the pinned caching client replaces a bogus proof with that unit error. This
explains why the adapter cannot directly select the original EDE 6 versus 9.
The [pinned cache conversion](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/resolver/src/caching_client.rs#L200-L226)
and [error variant](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/net/src/error.rs#L499-L505)
show the loss. Q033 and the S05 backend decision remain open.

## First production validation boundary

[`tdns-resolver::dnssec`](../../crates/tdns-resolver/src/dnssec.rs) now uses
Hickory 0.26.4's lower-level `DnssecDnsHandle` above a project-owned UDP
handle. It does not use Hickory's resolver cache. One absolute deadline and a
64-query cap cover the initial A lookup and its validation subqueries. The
handle uses `OutboundSources`, requires one correlated response, asks the
controlled peer for RD, DO and CD, and ignores the peer's AD assertion.
It requires at least one root trust anchor before any peer contact; a
named-only anchor set is outside this first adapter's supported policy.
The no-root regression observes the typed rejection and zero peer requests.
It retries a correlated truncated UDP response over TCP to the same peer
within the original deadline. A local loopback test sends an incomplete TC
reply, verifies the identical framed TCP query, and rejects upstream AD.
Bogus and indeterminate proof cannot leave this boundary as a positive A
answer. The route remains disabled in the daemon: this first adapter has no
failure cache or public ECS. The TCP fallback test is candidate-only; a pinned reference
observation for truncated validation subqueries is still missing.
The positive-answer boundary now retains all A records at the queried owner
when they have one uniform secure or insecure proof. It rejects mixed proof
and non-`NOERROR` responses; these are local structural tests, with no
multi-address original observation yet.

`S05-VAL-SIG-PROOF-001` now has a matched signed multi-signature capture.
Hickory 0.26.4 marks only the RRSIG selected for a successful RRset proof;
other returned RRSIGs can remain indeterminate. The adapter now accepts a
secure A RRset when at least one covering RRSIG has secure proof, even if an
extra signature remains unverified. It rejects a contradictory secure RRSIG
on a bogus A RRset before the no-EDNS CD path can return that A answer. The
synthetic boundary test sets these proof states explicitly; it does not claim
cryptographic verification. Before the
change, `cargo +1.99.1 test --locked --offline -p tdns-resolver
bogus_a_rejects_mixed_signature_proof_before_cd_answer` failed its
`InvalidResponse` assertion (exit 101). After the correction, the renamed
`s05_val_sig_proof_001_selected_signature_and_contradictory_cd_answer` test
passes, including rejection of a CD reply for the contradictory proof, and
the complete resolver crate suite passes. The original-server comparison and
candidate replay are recorded below. A contradictory Hickory-internal proof
has no equivalent original-server observation; the [deviation entry](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
remains pending independent review. The later paired EDNS diagnostics below
do not close Q033 or enable the daemon validation route.

The [dual-signature input](resolver-validation-dual-signature-inputs.json)
adds a second, distinct RRSIG over the same A RRset. The controlled peer
verifies both generated signatures with the child DNSKEY before serving
them. The pinned server returned A plus both RRSIGs, AD set, EDE 0 and eight
validation peer queries. Six independent .NET processes (`1781516`,
`1781568`, `1782194`, `1782244`, `1789200`, `1789251`) produced the same [normalized report](resolver-validation-dual-signature-reference.json),
SHA-256 `706438325790f72d5918e50d07c0ead797e57cc9355fffae6bbc20012c8b9d6e`.
The comparator checks exact client request and response bytes, two distinct
RRSIG payloads, the peer question sequence, loaded assembly SHA-256 and
process independence; six mutations were rejected. The first paired capture
exited at the not-yet-written comparator after preserving both raw runs.
The Rust adapter returns the same typed client fields and sends eight peer
queries in two isolated candidate processes. Its pre-coalescing trial in
`.reference/resolver-spike/run.08qZQ3/` returned the same answer but sent
15 peer requests; the corrected run under `run.pKc8hU/` sent eight. The
transaction-local coalescer keys the complete outbound query except its DNS
ID, rebinds each reply ID, shares only a successful peer response and keeps
the original deadline and 64-query cap. Unit tests cover one shared peer
request and a canceled leader that lets a waiting duplicate retry.

```sh
bash tools/reference/capture_resolver_validation.sh --dual-signature
bash tools/resolver-spike/run.sh --production-validation
cargo +1.99.1 test --locked --offline -p tdns-resolver
python3 -B tools/reference/verify_evidence.py
```
The adapter also constructs validation peer queries from the checked question
instead of forwarding client EDNS options. The separate [pinned input](resolver-validation-edns-inputs.json)
sent option 65001 with bytes `01 02 03` to the original server. Independent
server processes `1667451` and `1667503` returned a secure A and RRSIG with
AD set and emitted eight RD/DO/CD peer queries; the peer measured
`unknown_edns: false` on every query. Four comparator mutations were
rejected. The [normalized reference report](resolver-validation-edns-reference.json)
retains the input digest, loaded assembly identities, response fields and
typed peer observations. Raw packets remain under `.reference/`. The Rust
adapter's loopback test and isolated signed-peer trial also measured zero
forwarded unknown options. This is a match for the captured input, so the
potential deviation entry was removed.

The [synthetic candidate report](resolver-spike-production-validation.json)
reuses the signed peer topology and private root anchor from the independent
spike. Two fresh network-namespace processes produced identical normalized
SHA-256 `8d89279531796373fe62af2d284fe08b60705b319440ed7b4c032f7de35066fe`.
The [replay command](../../tools/resolver-spike/run.sh) rebuilds the adapter,
checks source digests and repeats both processes. The offline evidence checker
pins the report's 26 trials, typed outcomes, peer counts and flags.

| Scenario | Production adapter proof | Peer requests | Pinned original cold peer requests |
| --- | --- | ---: | ---: |
| Valid signature | secure | 8 | 8 |
| Altered signature | bogus | 8 | 8 |
| Wrong delegation key | bogus | 8 | 8 |
| Insecure delegation | insecure | 8 | 7 |
| Signed with unknown client EDNS option | secure; option absent on all peer queries | 8 | 8 |
| Signed with client DO clear | secure | 8 | 8 |
| Altered signature with client DO clear | bogus | 8 | 8 |
| Wrong delegation key with client DO clear | bogus | 8 | 8 |
| Insecure delegation with client DO clear | insecure | 8 | 7 |
| Signed without client EDNS | secure | 8 | 8 |
| Altered signature without client EDNS | bogus | 8 | 8 |
| Wrong delegation key without client EDNS | bogus | 8 | 8 |
| Insecure delegation without client EDNS | insecure | 8 | 7 |
| Signed with cold client CD set | secure | 8 | 8 |
| Altered signature with cold client CD set | bogus | 8 | 8 |
| Wrong delegation key with cold client CD set | bogus | 8 | 8 |
| Insecure delegation with cold client CD set | insecure | 8 | 7 |
| Signed without EDNS, with cold client CD set | secure | 8 | 8 |
| Altered signature without EDNS, with cold client CD set | bogus | 8 | 8 |
| Wrong delegation key without EDNS, with cold client CD set | bogus | 8 | 8 |
| Insecure delegation without EDNS, with cold client CD set | insecure | 8 | 7 |
| Signed with DO clear and cold client CD set | secure | 8 | 8 |
| Altered signature with DO clear and cold client CD set | bogus | 8 | 8 |
| Wrong delegation key with DO clear and cold client CD set | bogus | 8 | 8 |
| Insecure delegation with DO clear and cold client CD set | insecure | 8 | 7 |
| Signed A with two distinct RRSIGs | secure; A and both signatures returned | 8 | 8 |

For clients with or without EDNS, the adapter now rebinds the locally verified positive
reply to the client transaction. The wire crate accepts only project-owned
`Secure` or `Insecure` status, so it remains independent of Hickory's DNSSEC
crypto feature. The formatter sets AD from that status, retains validated
answer records and the peer's well-formed EDE, and discards unrelated peer
OPT options. For DO-clear clients it removes RRSIG and clears reply DO while
retaining secure AD. For clients without EDNS it also omits OPT and EDE.
The [four no-DO reference inputs](resolver-validation-no-do-inputs.json)
were run twice in independent original processes. The [normalized reference](resolver-validation-no-do-reference.json)
records exact client requests, typed replies, loaded assembly identities and
peer observations. Both runs agreed; mutations to AD, a peer observation and
client DO, plus process reuse, were rejected. Raw packets remain under
`.reference/`. The [four no-EDNS reference inputs](resolver-validation-no-edns-inputs.json)
were also run twice in independent processes. The [normalized no-EDNS reference](resolver-validation-no-edns-reference.json)
records four exact client requests and replies, assembly provenance and peer
observations; both runs agreed, and four comparator controls were rejected.
The [cold-CD inputs](resolver-validation-cold-cd-inputs.json) also ran twice in
fresh original processes. The [normalized cold-CD report](resolver-validation-cold-cd-reference.json)
shows eight peer validation queries for each signed chain and seven for the
insecure delegation. Cold CD therefore did not skip validation work. The
signed reply kept AD; both bogus replies returned A and RRSIG with AD clear,
CD set and distinct EDE 6 or 9. The insecure reply returned A without RRSIG.
The paired runs agreed, and four comparator controls were rejected. The
candidate matches all four cold-CD client replies, including the two bogus
answers with locally established EDE 6 and 9 reasons.
The [no-EDNS CD inputs](resolver-validation-no-edns-cd-inputs.json) ran twice
in independent original processes. The [normalized report](resolver-validation-no-edns-cd-reference.json)
shows that the original still completed validation work but returned A with
CD set and AD clear for both bogus chains, without OPT or EDE. This exposed
an incorrect Rust boundary: a no-EDNS bogus error was previously mapped to
SERVFAIL regardless of CD. The adapter now retains the structurally checked
bogus response and permits its A answer only for a no-EDNS client with CD set.
It removes RRSIG, leaves AD clear, and strips peer EDE with OPT. The paired original
runs agreed and rejected four comparator controls; the four candidate client
replies match their original counterparts. No prechange live Rust run covered
this combined mode; the old error mapper's missing CD condition establishes
the reproduction gap. The corrected two-process replay includes all four
combined-mode cases.
The [no-DO CD inputs](resolver-validation-no-do-cd-inputs.json) ran twice in
fresh original processes. The [normalized report](resolver-validation-no-do-cd-reference.json)
shows A and EDE 0 for all four chains. The two bogus replies add EDE 6 or 9,
keep CD set and AD clear, and omit RRSIG because DO is clear. Four comparator
controls were rejected. The candidate matches the signed and insecure
positive replies and both bogus answers. For the
three signed-chain cases, candidate and original peer question multisets
match, but query order differs. The insecure candidate asks for one extra
leaf NS, accounting for its remaining extra request after coalescing.
The candidate report now contains 20 answer replies and six SERVFAIL replies.
The two no-EDNS SERVFAIL replies preserve the client question and ID, clear
AD, and omit OPT, EDE and answers. The four EDNS SERVFAIL replies preserve
the client's DO flag and carry peer EDE 0 followed by locally classified
EDE 6 or 9. The four EDNS CD bogus answers retain A, include RRSIG only
when DO is set, and keep AD clear. A focused Rust regression rejects an
EDNS bogus reply when no validated reason is available.
The offline checker compares RCODE, AD, CD, DO, answer types, addresses,
RRSIG metadata and EDE to the corresponding pinned original cold replies;
all 26 matched. Warm replies, failure caching and daemon routing remain open.
These matched replies do not create
an improved-behavior compatibility deviation.
The original base capture was repeated in ten fresh .NET processes
(`1799494`, `1799545`, `1799599`, `1799651`, `1799702`, `1799757`,
`1799810`, `1799861`, `1799912`, `1799965`). Its comparator already checked
the response OPT DO bit against the raw wire; the refreshed
[normalized report](resolver-validation-reference.json) records that checked
bit as `dnssec_ok`. Removing this new field leaves every previous normalized
field unchanged. Four original comparator controls were rejected. The
[candidate replay](../../tools/resolver-spike/run.sh) then reproduced its
new report twice in isolated processes under `.reference/resolver-spike/run.Sh5YmD`
from clean commit `8758d6e5aaa4efd10aeb35fe5ce56a17815ba2a1`.
Both files matched byte for byte. The candidate report SHA-256 is pinned by
the offline verifier. The diagnostic probes and failed pre-correction
comparison remain ignored under `.reference/resolver-spike/`; the comparison
caught a SERVFAIL DO-bit mismatch, corrected by the DNSSEC failure reply.
MC/DC remains unmeasured for the new request-admission, proof/record-admission
and reply-formatting decisions. These focused tests and replay
observations provide functional evidence, not compiler-observed condition
pairs or release coverage credit.
During the positive-reply boundary change, candidate runs `run.RBTkPG` and
`run.5rP38k` under `.reference/resolver-spike/` failed on the altered-signature
case with `InvalidResponse`: an ancillary RRSIG proof label differed from the
bogus A proof. The current boundary requires a secure RRSIG witness exactly
when the A proof is secure, while allowing other unselected RRSIG proofs and
rejecting unrelated records from positive replies. Run
`run.6xCOFJ` reproduced the recorded outcomes in two isolated processes.

Every observed production-adapter peer query carried RD, DO and CD and no
public ECS. The loopback peer saw the kernel-selected `127.0.0.1` source;
the pinned original source was also loopback, while the older Hickory spike
bound `127.0.0.22`. The remaining extra insecure-delegation request is a
candidate difference, not an accepted compatibility deviation. This test
does not produce client DNS packets or warm/cache observations, so it cannot
close Q033 or S05. The bounded diagnostic path now distinguishes these two
captured bogus cases without another peer query: a secure DNSKEY RRset
supports EDE 6, while a secure DS RRset covering none of the observed DNSKEYs
supports EDE 9. An inconclusive proof remains unclassified and cannot emit
an EDNS bogus reply from this adapter.

The new production dependency is `hickory-net = 0.26.4` with the
`dnssec-aws-lc-rs` and Tokio features. Its published metadata reports
MIT OR Apache-2.0 and MSRV 1.88, beneath this workspace's 1.99.1 pin. A
local `cargo audit -n --stale --format json` run reported zero known
vulnerabilities and no warnings against the available advisory database;
database freshness was not established. The standalone spike adds only
development dependencies on the production Rust crates.

```sh
bash tools/reference/capture_resolver_validation.sh
bash tools/reference/capture_resolver_validation.sh --edns-isolation
bash tools/reference/capture_resolver_validation.sh --no-do
bash tools/reference/capture_resolver_validation.sh --no-edns
bash tools/reference/capture_resolver_validation.sh --cold-cd
bash tools/reference/capture_resolver_validation.sh --no-edns-cd
bash tools/reference/capture_resolver_validation.sh --no-do-cd
bash tools/resolver-spike/run.sh --forwarded-validation
bash tools/resolver-spike/run.sh --production-validation
python3 tools/reference/verify_evidence.py
```

Compare `resolver-validation-comparison.json` in the printed capture directory
with the submitted report. To reproduce the digest control, copy the input
JSON and replace `bouncy_castle_sha256` with 64 zeroes. Run the new runner with
that copy in an isolated network namespace using the same arguments as the
capture script. The digest check precedes server startup and emits no packet
observations on failure.
