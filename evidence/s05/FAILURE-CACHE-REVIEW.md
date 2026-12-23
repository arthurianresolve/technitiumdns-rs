# S05-FAILURE-001: native resolver failure cache candidate

Status: paired original and daemon observations for cold SERVFAIL, cold
timeout and EDNS-timeout recovery; S05 remains open. Response EDE differences
and the missing plain retry were corrected after failing tests. Integrated
review and release qualification remain open.

The source is [`native/pool.rs`](../../crates/tdns-resolver/src/pool.rs) and its
loopback and state tests in [`native/pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs).
The route key includes the resolver generation, question, route and checking
mode. A cold `Upstream`, typed peer SERVFAIL or timeout, or `Bogus` result is retained for the configured
`failure_secs` (1–300 seconds, default 10). A matching repeat returns the same
SERVFAIL category without starting upstream work. Local `Busy` and `Deadline`
outcomes are not retained. Existing fresh or eligible stale answers keep their
prior refresh and backoff behavior. Failure entries are bounded to the smaller
of 1,024 and the configured answer-entry limit, without evicting live answers.
Expiry permits a new worker; successful resolution removes any retained
failure for that key. DNSSEC checking and CD use distinct keys, so a checked
validation failure cannot suppress an unchecked query.

This behavior follows [RFC 9520 §3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2),
which requires bounded failure caching for 1–300 seconds and recommends an
operator-configurable minimum. The default is 10 seconds, matching the pinned
[`CacheZoneManager.FAILURE_RECORD_TTL`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L41).
The existing
[paired bad-cache expiry capture](resolver-validation-failure-expiry-reference.json)
observes a DNSSEC validation failure reused without upstream work, then
queried again after 11.25 seconds. That is related evidence. The matched cold
SERVFAIL capture below tests a different upstream failure class. The matched
cold timeout capture below establishes the original response, retry and state.
The broader failed-zone and
ancestor-query rules in RFC 9520 §3.3 are not established by this per-question
cache.

## Pinned cold SERVFAIL observation

The development-only `bash tools/reference/capture_resolver_reply.sh --failure`
runner starts the pinned original in an isolated network namespace with a
controlled loopback UDP peer. Its [input](resolver-failure-inputs.json) requests
the name `failed.lab.example.com` with EDNS 1232, first ID 54100, a one-second
client and forwarder budget, no stale service, a controlled upstream SERVFAIL,
and a later A response after 11.25 seconds. Two independent processes in
`.reference/resolver-failure-runs/run.V0v8BT` (PIDs 2359744 and 2359802)
and two more in `run.2iLQws` (PIDs 2359944 and 2360020) produced the same
[normalized report](resolver-failure-reference.json), SHA-256
`bf654e2a035db05f9a220373dfc8b284822264def1aabb196e6c64901adc8e8f`.
The input SHA-256 is
`102d06e1f84b39a418cd67dd54c46b3281177fe5c76b546d278909bf0d27424e`.
The report records original server and library assembly identities and loaded
SHA-256 digests, en-US culture, exact client replies, published failure state,
and controlled peer packets. Six comparator controls rejected altered wire
RCODE, removed recovery packet, changed cached EDE, changed peer port,
changed loaded assembly digest, and process reuse. A subsequent `--stale`
rerun retained the frozen stale report digest
`2e1afe25d93c28bd298d633574c58c41cd991dfc662ad9d2cb45d89cf6123362`.

The original returned SERVFAIL and EDE 22 (upstream SERVFAIL detail) plus EDE
13 (cached error detail) on the first and warm requests. The warm request made
zero additional peer requests in the 100 ms observation window. After 11.25
seconds it sent a second peer request and returned the controlled A record
`192.0.2.9` with TTL 60 and no EDE.

The Rust daemon test
`s05_failure_001_cold_servfail_matches_reference_peer_and_expiry` uses the
same name, IDs, peer response sequence, default ten-second failure lifetime,
11.25-second delay and 100 ms quiet window. The first run with an exact EDE
assertion failed: the Rust reply had `[]` where the frozen reference required
EDE 22 with the controlled peer address and EDE 13 with the question. Hickory
reports the upstream RCODE as `DnsError::ResponseCode(ServFail)`; the Rust
adapter had collapsed it into generic `Failure::Upstream`. The corrected
adapter retains a typed peer SERVFAIL through the failure cache and renders
both observed EDE options only for that category. The focused daemon test then
passed: SERVFAIL, EDE 22 and 13 on cold and warm replies, zero warm peer
packets, and positive post-expiry recovery. These checks cover the frozen input
fields; they do not prove all forwarding error categories or full S05 parity.

## Pinned cold timeout observation and candidate correction

The [timeout input](resolver-timeout-inputs.json) withholds every peer reply
for `timed-out.lab.example.com`, with an EDNS 1232 client, first ID 54200,
2,900 ms client timeout, 1,000 ms forwarder timeout and one configured retry.
It then asks again and, after 11.25 seconds, supplies A `192.0.2.19` TTL 60.
The [normalized original report](resolver-timeout-reference.json) records
SERVFAIL with EDE 22 text `Request timed out for timed-out.lab.example.com. A IN`
and EDE 13 text `timed-out.lab.example.com. A IN` on both cold and warm
replies. The original sent two peer packets for the cold lookup: one with
EDNS, then one without EDNS using the same peer DNS ID. It sent zero warm peer
packets in the measured 100 ms window, cached the failure with EDE 22 and 13,
and returned the controlled A after expiry without EDE.

Independent isolated pairs in ignored `.reference/resolver-timeout-runs/`
`run.uPeA0D` (PIDs 2371501 and 2371562) and `run.28lhYK` (PIDs 2371711
and 2371769) produced identical normalized SHA-256
`cc3c8e8bc65d10ca614d170566c6751e7350a0650b213303dec3b2323bd1cb88`.
The input SHA-256 is
`d172ebfbd3c98e6d57ac42e349890890dda9676a46bb04a42c07471f92072a0d`.
The comparator checks client and peer wire fields, retry EDNS shape, loaded
assembly digests, culture, configured budgets, cache state, peer silence and
process independence. Seven mutations were rejected, including a removed
plain retry, changed retry EDNS, extra warm peer packet and changed recovery
answer. Earlier 5,000 ms trials were retained locally in `run.4SHX3B` and
`run.si6tYu`; the final 2,900 ms input fits the daemon's configured
`client_ms` ceiling and still covers the original's roughly 2.08-second cold
result.

The first Rust daemon assertion on that input failed with no EDE. Distinct
`PeerTimeout` and `Deadline` outcomes now prevent a peer failure from being
reported as a client wait timeout. The backend reserves the smaller of 250 ms
and one quarter of `worker_ms` for adapter completion; before that correction
the underlying transport timeout and the outer worker deadline raced, and
the typed error was not stable. The daemon test now passes cold EDE 22 and 13,
warm cached EDE with zero peer packets, and positive post-expiry recovery.
In one observed candidate run before the fallback correction, the Rust peer
received one cold packet, while the pinned original sent an EDNS query then a
plain retry. The corrected behavior and its remaining transaction-ID difference
are recorded below.

The first attempt at the Rust daemon test requested `client_ms=5000` and
correctly failed configuration validation at the production 2,900 ms ceiling.
The corrected matched input uses 2,900 ms. Before the peer-budget correction,
the Rust timeout assertion failed with an empty EDE list; a subsequent run
showed that simply adding a `PeerTimeout` variant was insufficient because the
outer worker timer could win. The final implementation reserves adapter time
inside `worker_ms`. Its separate queued-worker regression confirms an outer
deadline can still expire without a peer packet or peer-specific diagnostic.

```sh
bash tools/reference/capture_resolver_reply.sh --timeout
python3 -B tools/reference/compare_resolver_timeout.py \
  .reference/resolver-timeout-runs/run.uPeA0D evidence/s05/resolver-timeout-inputs.json
python3 -B tools/reference/compare_resolver_timeout.py \
  .reference/resolver-timeout-runs/run.28lhYK evidence/s05/resolver-timeout-inputs.json
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --locked --offline -p tdnsd --features dnscrypt --test resolver_failure
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 -B tools/check_api_plan.py
```

The earlier reference pairs matched and rejected seven controls each. The
offline verifier passed 204 tests. The final Rust resolver library run passed
30 tests, the default and DNSCrypt daemon failure runs passed three each,
and the full workspace test command exited zero. Workspace Clippy and format
checks passed. The API checker reported 287 pairs and one fallback, without
optional upstream or client source comparisons. A fresh daemon build also
passed the four isolated signed-child probes (`signed`,
`wrong_delegation_key`, `validation_disabled_with_ds`, `altered_signature`).
The optional probe environment emitted DSA import deprecation warnings; the
synthetic probe itself used Ed25519. These checks do not constitute an S05 or
S06 reacceptance review.

## EDNS-timeout recovery

[`resolver-timeout-fallback-inputs.json`](resolver-timeout-fallback-inputs.json)
fixes one unsigned UDP A query with `client_timeout_ms=2900`, one-second
forwarder timeout and one retry. The controlled peer silently discards the
first EDNS query and answers the second plain query with `192.0.2.29` and TTL
60. The pinned original sent exactly those two questions with the same peer DNS
ID, returned A on the first client query, retained that A in cache, and
answered a new-ID warm client with zero new peer packets in 100 ms. The two
independent isolated pairs in ignored
`.reference/resolver-timeout-fallback-runs/run.DSLVXy` and `run.rPSv7t`
used four different .NET processes. Both pairs produced the same
[`normalized report`](resolver-timeout-fallback-reference.json), SHA-256
`2230ee9c92bc562054cecd1dbcc2aa3d409fcf641d00f66c6dba26fa24bda2f2`.
The input SHA-256 is
`532ea2fd955c9a4acf2d855f13594699699941f75c9bb8a7344e9329710eddd9`.
The comparator checks client and peer wire fields, culture, three loaded
assembly digests, process independence, configured budgets, cache state and
warm peer silence. It rejected seven mutations in each pair.

The first daemon regression failed at the second peer read: no plain question
arrived within three seconds. The failure is retained in ignored
`.reference/resolver-timeout-fallback-runs/candidate-before.log`.
The first corrected run then failed an exact peer-ID assertion: the two Rust
queries used IDs 54864 and 61773, while the pinned original reused one ID.
The assertion was removed because per-exchange randomization is intentional;
client IDs and the plain peer response correlation remain checked.
The corrected unsigned UDP backend reserves the peer budget inside the worker
deadline, splits it between an EDNS attempt and one plain attempt when at
least two seconds are available, and retries only after an EDNS timeout. The
historical daemon test received a plain second question, answered it and
observed a cold and warm A. A separate complete-outage test observes exactly two peer
queries, a typed timeout reply and zero warm peer work. Budgets shorter than
two seconds keep one attempt. Checked DNSSEC, iterative, child and encrypted
routes do not use the plain fallback. A checked UDP route control with the same
worker budget observed one DO-bearing EDNS question, no plain retry and a
SERVFAIL after the peer stayed silent.

The pinned original reuses its upstream DNS ID for the retry. Hickory chooses
an independently randomized ID for each Rust exchange; the candidate does not
force ID reuse. The client ID and plain peer response correlation are checked.
This wire-level difference is recorded in the
[compatibility register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
and awaits independent review. This correction does not itself reaccept S05.

The later [matched native first](resolver-timeout-fallback-native-candidate-a.json),
[independent repeat](resolver-timeout-fallback-native-candidate-b.json) and
[pair comparison](resolver-timeout-fallback-native-comparison.json) at source
`458cf4d` returned A `192.0.2.29` at TTL 60 on both cold and warm client
queries, matching the pinned original answers. The Rust peer received an EDNS
DO=1 query and a plain no-OPT retry for **each** client query, or `[2,2]`
peer work versus the original `[2,0]`. Nine controls rejected mutations to
the client answers, warm retry, peer DO bit, source or executable digest,
process identity, namespace invocation and frozen original digest. The two
fresh daemon processes used independent `unshare` invocations but their child
network namespace inode was recycled; distinct inode values are not claimed.
The candidate's direct cache state was not observed. The focused
[`tdnsd` regression](../../crates/tdnsd/tests/resolver_failure.rs) separately
substitutes A `192.0.2.30` on the second plain reply and observes that new
warm answer; that changed-peer result was not part of the matched capture.
Keep `S05-EDNS-PLAIN-UNCACHED` pending individual review and integrated S05
acceptance.

### Current source pair at `b646746`

The [current-source pair](resolver-timeout-fallback-native-current-b646746/comparison.json)
repeats the two frozen client phases at source
`b6467465afc5976727063d789da86dd8ec15ec1d`. Processes 2811142 and 2811226
used the same disposable child namespace inode after sequential namespace
recycling; each namespace was distinct from the host parent. Both retained the
original client A and repeated the EDNS DO=1 request plus plain retry on both
cold and warm client queries. The Rust peer counts remain `[2, 2]` versus the
original `[2, 0]`. All nine comparator controls passed. Direct cache state was
not observed, and this replay does not approve `S05-EDNS-PLAIN-UNCACHED` or
extend integrated S05 acceptance.

```sh
bash tools/reference/capture_resolver_reply.sh --timeout-fallback
python3 -B tools/reference/compare_resolver_timeout_fallback.py \
  .reference/resolver-timeout-fallback-runs/run.DSLVXy \
  evidence/s05/resolver-timeout-fallback-inputs.json
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
```

At the candidate under preparation, the two reference pairs matched and
rejected seven controls each. The default and DNSCrypt-enabled locked offline
workspace runs passed before the final validated-route control was added.
That control passed on the default build; all six failure-path daemon tests
then passed with DNSCrypt enabled. Strict workspace Clippy, formatting, the
offline evidence verifier and the API plan checker passed. The S05 integrated
review, independent deviation review, MC/DC and performance gates remain
open.

## First discrepancy and corrected observation

At `1181762236dcba50ec25dc28189655bd28d64e48`, after adding only the
`cold_failure_suppresses_repeat_peer_work_without_poisoning_another_name`
test, this command failed because the second same-name request sent another
packet to the controlled UDP peer:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver cold_failure_suppresses_repeat_peer_work -- --nocapture
```

The observed assertion was `timeout(Duration::from_millis(50), held(&socket)).await.is_err()`.
After the candidate change, the same command passed: one test passed, zero
failed. The full native pool group initially failed the existing worker-expiry
test because it expected an immediate retry. That test now checks the cached
failure, expires its deadline explicitly, then confirms fresh peer work and
successful recovery. Nine native pool tests passed after that correction.

The pool loopback test observes a controlled peer and a measured zero repeat
packet within 50 ms. It is not a pinned-reference comparison.

## Integrated daemon observation

[`resolver_failure.rs`](../../crates/tdnsd/tests/resolver_failure.rs) starts a
fresh daemon with `--resolver-config`, a synthetic UDP peer and an EDNS client.
With `worker_ms=250`, `client_ms=1000` and `failure_secs=1`, the first request
sent one peer question, received no peer response and returned SERVFAIL with
RD/RA. The original candidate had no EDE because the outer worker deadline
raced Hickory's transport timeout. The corrected candidate returns typed EDE
22 and 13. A new-ID repeat returned the same category with **zero**
additional peer packets in a bounded 100 ms window. A different name then
reached the peer and returned a controlled A answer, providing a positive
observer control. After 1,050 ms the failed name reached the peer again and
returned A; a warm repeat returned A with zero new peer packets. Every client
reply was checked for ID, question and source. The exact final test passed in
two separate `cargo test` invocations, each with a fresh daemon process.

The 250 ms no-response test establishes candidate daemon behavior with a
short operator lifetime; the matched original uses the 2,900 ms client budget
below. Before S05 reacceptance, review the recorded peer-ID difference,
test checked DNSSEC failure and stale recovery through the daemon, and review
any intentional difference. Production performance acceptance remains separate.

## Candidate checks

The following checks passed on the candidate based on `1181762`, using the
installed Rust 1.99.1 toolchain and the committed lockfile:

```sh
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --locked --offline -p tdns-resolver --features dnscrypt native::pool::tests
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
git diff --check
```

The default workspace test run finished with exit code 0; the DNSCrypt-enabled
pool group passed all nine tests. The one-line expiry-time correction followed
the workspace run and was covered by the subsequent feature-enabled pool run
and workspace Clippy. The API checker reported 287 pairs and one fallback;
its upstream and client source comparisons were skipped. The offline evidence
verifier passed 204 tests and explicitly does not prove a new independent
reference capture. Existing ignored specialist tests remain outside this run.

The later integrated daemon check passed twice with the default build and
once with DNSCrypt enabled:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
cargo +1.99.1 test --locked --offline -p tdnsd --features dnscrypt --test resolver_failure
```

The DNSCrypt-enabled invocation also passed once. Workspace all-targets
Clippy with `-D warnings`, formatting and `git diff --check` passed after the
daemon test was added.

## Peer SERVFAIL diagnostic correction

On the candidate based on `fb6873c`, the focused test first failed with an
empty Rust EDE list versus the original's ordered EDE 22 and 13. After retaining
`DnsError::ResponseCode(ServFail)` as a peer-specific failure and preserving it
through the bounded failure cache, these commands passed:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_failure
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --locked --offline -p tdnsd --features dnscrypt --test resolver_failure
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 fmt --all -- --check
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py
git diff --check
```

The focused default and DNSCrypt-enabled tests each passed two tests. The
workspace test command exited zero; its ignored specialist cases remain
outside this run. The offline evidence verifier passed 204 tests. The API
checker reported 287 pairs and one fallback, with upstream and client source
comparison unavailable without the optional inputs. This is a candidate
correction, not a renewed S05 acceptance review.

## Default lifetime correction

The first candidate set `failure_secs` to one second by default. Reviewing the
pinned `CacheZoneManager` and its paired bad-cache expiry observation showed a
10-second default. The candidate default was corrected to 10 seconds, while
the daemon recovery test requests one second explicitly to exercise operator
configuration. On the corrected candidate, all nine native pool tests and the
daemon test passed; workspace all-targets Clippy with `-D warnings`, formatting
and `git diff --check` passed. The separate matched cold-timeout capture above
was added later and retains its own independent observations.

## Proof-aware plain-retry cache candidate

Case `S05-FAILURE-001`, deviation `S05-EDNS-PLAIN-UNCACHED`. The frozen
original DO=0 client received A `192.0.2.29` at TTL 60 on cold and warm
queries, with peer counts `[2,0]`. Earlier Rust pairs at `458cf4d` and
`b646746` returned the same answer but made `[2,2]` peer requests: each
client query sent EDNS DO=1, timed out, then retried without OPT. The
The [later sequential DO pair](plain-retry-cache/README.md) supplies the
original DO=1 observation and direct Rust cache state.

The focused `s05_validation_003_no_edns_fallback_does_not_seed_shared_do_cache`
regression first failed on the warm DO=0 request (`peer_do` was `Some(true)`
instead of `None`). The candidate partitions a cache entry by the upstream
proof request: a successful plain retry is reusable by DO=0 clients, while a
DO=1 client still makes a signature-capable peer request. A later successful
EDNS DO=1 answer replaces the plain entry. The result uses the existing
bounded answer cache and its TTL, failure, stale and eviction rules; no
second cache was introduced. The focused regression, resolver library suite
and daemon failure tests pass on Rust 1.99.1 with `--locked --offline`. The
full workspace test and targeted strict Clippy checks also pass.

The [source-bound historical pair](resolver-timeout-fallback-native-current-8dd1782/comparison.json)
at `8dd178216562b97d34c88c1b9384135d21b7c407` used fresh daemon
processes 2925125 and 2925206. Both returned the frozen A and TTL on cold
and warm queries. Rust peer counts are now `[2,0]`, matching the original,
while its first upstream query retains DO=1 and the original's did not.
Nine comparator controls rejected altered answers, warm peer work, DO,
source and executable digests, process identity, namespace isolation and
frozen-reference identity. Each run used a new private namespace, though
the namespace inode was recycled after the first ended. The clean daemon
cache state was not directly observed. A separate [historical TTL-zero
denial pair](resolver-ecs-zero-denial-native-current-8dd1782/comparison.json)
passed twice with unchanged client and peer outcomes after the shared pool
change. Individual deviation review, broader current-source S05 integration
and acceptance remain open.

The [current sequential comparison](plain-retry-cache/README.md) uses four
original, four stock and four observer processes. The original also serves
DO=1 warm without peer work and clears response DO. Rust preserves DO and
refetches. Eight cache snapshots show a live signature-incomplete entry,
selected warm only by DO=0. Independent approval remains pending.

## Late plain retry after a complete answer

Case `S05-FAILURE-001`, pending deviation `S05-EDNS-PLAIN-LATE`. With one
cache slot, a plain retry arriving after a fresh signature-capable answer
previously replaced the complete entry. The focused
`s05_failure_001_late_plain_reply_preserves_fresh_signature_capable_cache`
regression failed before the correction because the complete entry was gone.
The candidate returns the late plain response to its waiting caller while
keeping the complete answer available to both DO=0 and DO=1 cache reads.
The pinned original has no concurrent completion-order observation;
independent review remains open.
The `8dd1782` source-bound pairs above predate this change. The offline
verifier checks them against their captured commits and does not claim that
they establish behavior on this candidate.

Two [historical timeout-fallback daemon runs](resolver-timeout-fallback-native-current-35982ed/comparison.json)
at `35982ed` again returned the original A/TTL and `[2,0]` peer work. Nine
mutation controls rejected altered reports. A separate [historical
TTL-zero denial pair](resolver-ecs-zero-denial-native-current-35982ed/comparison.json)
kept the prior typed client and peer outcomes and rejected nine controls.
These sequential schedules do not exercise late plain versus complete reply
ordering. The ignored `.reference/` captures retain raw traces; only the
synthetic reports are committed. Individual deviation review and integrated
S05 acceptance remain open.

The full-daemon
[`s05_failure_001_late_plain_reply_keeps_complete_cache_entry`](../../crates/tdnsd/tests/resolver_failure.rs)
regression holds the plain retry, completes a separate DO=1 lookup with A31,
then releases the plain A32. The waiting DO=0 caller receives A32; later DO=1
and DO=0 reads both receive A31 without another peer query. At `04d7bbb`
with only this test applied, the warm DO=1 read failed after the late plain
reply evicted the complete entry. On the corrected source it passed three
runs, including the full nine-test resolver failure file. This is a
candidate-only daemon regression; the pinned-original comparison and
independent adjudication remain open.

At `e2b7d5e`, the [current timeout-fallback pair](resolver-timeout-fallback-native-current-e2b7d5e/comparison.json)
again matched the original A/TTL and `[2,0]` peer work. The [current TTL-zero
denial pair](resolver-ecs-zero-denial-native-current-e2b7d5e/comparison.json)
retained the prior typed client and peer outcomes. Both source-bound pairs
passed their nine mutation controls. The late-ordering test above supplies
the distinct daemon race check; these pairs remain sequential.

## Pinned-original concurrent DO callers

The [source-bound concurrent capture](resolver-timeout-fallback-concurrent-reference.json)
uses case `S05-FAILURE-001` with the same question and view. In two isolated
original-server processes, a DO=0 caller triggered one silent EDNS request
and a plain retry. A DO=1 caller arrived while that retry was held. No
second peer request appeared in the 150 ms held window. Releasing plain A32
returned A32 at TTL 60 to both callers; subsequent DO=1 and DO=0 reads also
returned A32 without peer work. The direct original cache query found A at
TTL 60. Eight mutation controls rejected altered query DO, answer, peer
work, cache state, assembly identity and process identity. The capture
records both process IDs, raw-run digests and the pinned runner source; raw
traces remain ignored under `.reference/`.

After the DoT ECS capture changed the shared runner, two new original
processes reproduced all four replies, the cache lookup and the two peer
requests. The offline verifier checks the earlier source at its measured
revision and the new capture against the current harness.
[Refreshed concurrent capture](resolver-timeout-fallback-concurrent-e432bb2.json)

The [pinned resolver task key](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5937)
includes question and ECS, with no DO bit; this is consistent with the
observed coalescing. The Rust candidate creates separate DO=0 and DO=1
flights. Its daemon regression conditionally supplies A31 to the second
EDNS lookup, completes it first, then supplies plain A32; the waiting DO=0
caller receives A32 while both warm paths reuse A31. The original schedule
cannot exercise a late plain response after a distinct complete answer
under this same task key. The Rust ordering rule is a candidate-only
proof-preservation policy. Its different peer work and DO=1 answer still
require individual compatibility review and integrated S05 acceptance remain
open. Rerunning the older
timeout-fallback capture with the extended runner produced an identical
normalized trial, control list and loaded assembly identities.

| Observation | Pinned original | Rust daemon regression |
| --- | --- | --- |
| Peer work before release | EDNS then plain retry; no second request | EDNS then plain retry, plus separate DO=1 EDNS request |
| Waiting DO=0 / DO=1 replies | A32 / A32 | A32 / A31 |
| Warm DO=0 / DO=1 replies | A32 / A32; no peer work | A31 / A31; no peer work |
| Cache state | Direct original query found A32 at TTL 60 | Stock daemon: warm answers. Disposable instrumented daemon: complete entry retained after each publication, with no plain entry. |

### Direct candidate cache observation

The [source-bound synthetic report](resolver-plain-late-cache-current-c362780.json)
records two independent runs of the full-daemon race test at `c362780`.
The [development-only observer](../../tools/reference/observe_plain_cache.py)
added a read-only publication snapshot in a disposable source worktree; the
stock resolver source and ordinary daemon build were not modified. After the
complete A31 publication and again after the late plain A32 publication, the
one-slot cache contained one fresh, eligible, signature-capable entry with TTL
60. No plain entry was stored. Each snapshot charged the entry and total
cache bytes as 1,144, with zero retained failures; the in-flight count fell
from one to zero. The two daemon processes had distinct PIDs `3372669` and
`3372676` and identical normalized cache states. Six mutations to publisher
order, entry presence, plain admission, bytes, flights and process identity
were rejected. The offline evidence verifier pins the source and instrumented
overlay digests. Raw logs remain ignored under `.reference/`.

This establishes direct cache state for the instrumented one-entry schedule
at the recorded source. The stock daemon regression independently establishes
the client answers and absence of warm peer work. Broader cache sizes and
completion orders, the pinned original's coalesced versus Rust's split-flight
behavior, MC/DC, individual review and integrated S05 acceptance remain open.

## Failure after stale expiry during refresh

For Q027 (`S05-STALE-002` and `S05-FAILURE-001`), a synthetic UDP peer
primed an A record with TTL 1. The daemon allowed one further second of
stale service. A DO=1 lookup started a refresh inside that window and the
peer held its SERVFAIL until the window closed. At `155d0a7` the next
lookup immediately reached the peer despite the configured two-second
failure cache. On that same source the scoped state regression observed
no cached failure when it expected `PeerTimeout`.

At `4dfe4c3`, failure publication checks whether the selected answer is
still eligible. An eligible stale entry keeps its retry deadline. When
eligibility has expired, publication removes the entry and its indexes,
releases its byte charge and caches the failure under the caller’s key.
The [scoped state regression](../../crates/tdns-resolver/src/pool/tests.rs)
checks the typed failure, empty entry and index maps, and zero cache bytes.
Existing regressions cover eligible stale answers and disjoint ECS scopes.

In two isolated [daemon replays](../../tools/reference/replay_expired_stale_failure.py),
the prime, late failure, immediate repeat, recovery and warm read returned
RCODEs `[0,2,2,0,0]` with peer counts `[1,1,0,1,0]`. Both failure replies
carried EDE 22 and 13. After the failure interval expired, the peer returned
`192.0.2.9` and the warm lookup reused it. The Rust replay at that checkpoint used a 2,000 ms stale wait.

### Pinned original comparison

Two independent [pinned C# runs](resolver-expired-stale-failure-reference.json)
at harness revision `12d7368` exercised the same deadline order with a 1,800 ms
stale wait, the original's maximum. Both used a DO=1 client, a one-second
A TTL, a one-second stale window and a two-second failure TTL. A direct cache
query found stale A with EDE 3 while the peer held the refresh. The same query
missed before the peer released SERVFAIL. The first client was still waiting.

After failure, both fresh-only and stale-enabled cache queries returned
SERVFAIL with EDE 22 and 13. Direct enumeration found one `FailureCache`
entry with original TTL 2 and no expiry reset. The repeat reused the failure.
After expiry the next read fetched `192.0.2.9`, TTL 60, and the final warm
read returned it. Peer counts were `[1,1,0,1,0]`. Five mutated captures
were rejected, covering eligibility at release, publication type, an extra
peer request, a different warm A and a changed cached error code.

The [Rust replay](../../tools/reference/replay_expired_stale_failure.py) now
uses the [same settings](resolver-expired-stale-failure-inputs.json) and
checks the five client answers against the frozen original. Both preserve
the failed peer's diagnostics across the repeat. The original cleared DO
on upstream requests and client replies. Rust set DO on both. Rust at `40bd4cc`
added EDE 33 to the three positive client replies. The pinned original
calls 33 `NegativeTrustAnchor` and emits it for a conditional forwarding
exception to enabled validation. This trial disabled validation globally.
The [EDE correction](#negative-trust-anchor-disclosure) addresses those positive replies.
The [Rust publication capture](#rust-cache-publication-after-stale-expiry) subsequently
covered daemon enumeration for this schedule.

Reproduce the original with `bash tools/reference/capture_expired_stale_failure.sh`.
Raw packets and disposable configs stay under `.reference/`. The existing
eight stale schedules and cold-failure schedule reproduced their frozen
reports byte for byte after the shared C# harness change.


### Negative trust anchor disclosure

At `40bd4cc` the first positive reply in the expired-stale failure replay
carried EDE 33. Comparing it with the original's empty EDE list failed at
the prime. At `baad7c8` the same replay passes the prime, both failures and
both recovery reads. The resolver still echoes client DO and fetches with DO.

The pinned server attaches EDE 33 (`NegativeTrustAnchor`) after forwarding
through a zone that disables an otherwise enabled validation policy.
The Rust resolver now applies the diagnostic when a selected conditional
forwarder disables its view's default validation. It appends it to the
client's EDNS response after lookup, preserving the existing failure
diagnostics and keeping the exception out of cached data. A globally
nonvalidating forwarder or iterator supplies no local EDE 33.
[Original selection condition](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3889-L3900)

The [route regression](../../crates/tdns-resolver/src/native/do_tests.rs)
selects the same nonvalidating named forwarder in two configurations.
For DO-clear EDNS requests the validating view returned EDE 22, 13 and 33
on both the cold SERVFAIL and the cached repeat. With default validation
off, both replies carried only 22 and 13. Each configuration contacted the
peer once. The [signed-route matrix](../../tools/reference/replay_signed_routes.py)
checks default iteration and conditional forwarding over UDP, DoT and DoH,
including warm, CD and no-EDNS reads. Both isolated passes completed 33
route comparisons each, followed by signed stale and denial checks. The
[42 DNSSEC workloads](pq-dnssec-algorithms-baad7c8.json) and
[55 validation policy scenarios](pq-dnssec-policy-baad7c8.json) also passed
twice with the same outcomes as at `4dfe4c3`. The locked Rust 1.99.1
workspace suite passed 957 tests with 14 ignored. The offline evidence
verifier passed 255 tests. Independent review of signature visibility,
upstream DO and compiled decision coverage remains open.

### Rust cache publication after stale expiry

At `fc3cce9`, two stock and two instrumented Rust daemons matched the
original RCODEs, addresses, TTLs and EDE codes on all five queries to
the unscoped UDP forwarder. The peer saw
one request at prime, one during the failed refresh and one at recovery.
The cached SERVFAIL and the warm A read produced no peer request during
their observation windows. [Four daemon runs](resolver-expired-stale-cache-fc3cce9.json)

| Publication | Positive cache | Failure cache | In-flight work |
| --- | --- | --- | --- |
| Prime | One fresh TTL 1 entry, 1,204 charged bytes, no retry | Empty | 0 |
| Refresh failed after stale expiry | No entries, order keys or charged bytes | One caller-key `PeerServFail` for the controlled peer, 1,999 ms remaining of 2 s | 0 |
| Recovery | One fresh TTL 60 entry, 1,204 charged bytes, no retry | Empty, including its order index | 0 |

The offline controls reject a missing publication, a retained byte charge, a
missing failure-order key, an incorrect peer or expired deadline, an active
retry on the replacement, a snapshot from another PID and a changed wire TTL.
The stale-referral verifier also rejects a stock executable digest substituted
for the instrumented build in both reports and their summary.

Both observer processes reported exactly these three publications. The
complementary [eligible stale referral runs](resolver-stale-referral-cache-baad7c8.json)
retained one stale entry and an active retry. The upstream and response DO
difference, independent review and compiled decision coverage remain open.

Reproduce with `python3 -B tools/reference/observe_expired_stale_cache.py --capture`
from a clean tool and runtime revision. The capture uses Rust 1.99.1 and
loopback-only namespaces. It verifies the four live executable identities
and the original replies before publishing the summary. Replay the committed
record with `python3 -B tools/reference/verify_evidence.py`.

At runtime `23bea84`, a failed refresh during stale eligibility retained the
entry and its active retry. Fresh replacement cleared retry under both deadline
orders. When the failure arrived after stale expiry, the observer saw the
expired positive entry removed, a caller-key failure cached and fresh data
restored after expiry. Stock and instrumented daemon replies agreed in these
schedules. [Stale publication](resolver-stale-referral-cache-23bea84.json) ·
[Deadline ordering](resolver-stale-referral-recovery-23bea84.json) ·
[Expired entry](resolver-expired-stale-cache-23bea84.json)
