# NS-only referral during stale refresh

For `S05-STALE-002` (Q027), the pinned original cached empty NOERROR after an
NS-only refresh. Rust kept the stale A and applied failed-refresh backoff.
The [deviation](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
still needs independent review.

## Downstream cache after recovery

For `S05-STALE-002` and MI-031, distinguish a referral during refresh
from a successful answer that arrives after serving stale data. The
[scoped replay](../../tools/perf/q042/referral.py) used two disjoint
IPv4 /24 client scopes, primed with different addresses. Only the first
expired. The synthetic authority returned an NS-only response without
an address or covering SOA. The original returned empty NOERROR twice.
Rust returned the stale address with EDE 3 and suppressed further peer
queries during the ten-second retry interval. Both kept the second
scope warm. These are externally visible observations. Internal cache
publication remains a separate check.

A second Rust resolver cached the stale response during that interval.
After 10.1 seconds the first resolver obtained the replacement and served
it again without peer traffic. The downstream resolver behaved as follows
in two runs at each of [`fd337d68`](../s15/q042-fd337d68/summary.json),
[`4e603328`](../s15/q042-fd337d68/reload.json)
and [`a6f57f7d`](../s15/q042-fd337d68/refactor.json).

| Configured stale reply TTL | Next downstream address | Remaining TTL |
|---:|---|---:|
| 0 | New | 60 |
| 7 | New | 60 |
| 30 | Old | 19 |
| 86,400 | Old | 86,389 |

The downstream cache returned the old address without the original EDE.
The last row measures remaining lifetime at the observation point. It
does not represent a day-long run.

The [late-success control](../../tools/perf/q042/downstream.py) put the
same Rust caching client in front of each server. It withheld the fresh
answer until the stale reply had reached that client. Both servers then
returned the replacement directly. In [run A](../s15/q042-fd337d68/held-a.json)
and [run B](../s15/q042-fd337d68/held-b.json), the downstream client
still had the old address at 6 and 29 seconds for advertised TTLs 7 and
30 respectively. It returned the new address at the next sampled reads
near 7.3 and 30.3 seconds. Times are relative to completion of the
exchange, including two short quiet checks. The controlled authority
saw only the prime and refresh in each profile. The Rust TTL-zero
control returned the new address at its first downstream read. The
[earlier zero-TTL comparison](stale-ttl-d465cf5e/README.md) records
the different Technitium behavior when zero disables stale delivery.

**Operational guidance.** Use `limits.stale_reply_ttl = 0` when a
compliant downstream cache must recheck on its next request. This can
increase downstream requests during an outage. A short positive value
allows reuse and can delay visibility of a replacement. Size it from the
acceptable delay at clients. Changing `stale_retry_secs` alone cannot
invalidate answers already cached downstream. Neither default settings
nor the two pending deviations change with this evidence.

## Repeated native UDP observations

The [source check](../PLAN-HISTORY.md#q027-source-check) rejected the
`a60e9b9` pair after the resolver changed. The first two rows below
retain the earlier results. The last two captures, at `87a08498` and
`38098392`, repeated the schedule after descriptor reporting. Both
used identical runtime sources. Their stock hashes matched each other,
as did their observer hashes. Each capture used two stock daemons,
two cache observers and four further processes for recovery.

| Source | Stock replies | Instrumented replies | Cache state | Recovery |
| --- | --- | --- | --- | --- |
| `5cc9549` | [A](resolver-stale-referral-daemon-current-5cc9549-a.json), [B](resolver-stale-referral-daemon-current-5cc9549-b.json) | [A](resolver-stale-referral-cache-5cc9549-a.json), [B](resolver-stale-referral-cache-5cc9549-b.json) | [Publication and reads](resolver-stale-referral-cache-5cc9549.json) | [Both orders](resolver-stale-referral-recovery-5cc9549.json) |
| `83c70a1` | [A](resolver-stale-referral-daemon-current-83c70a1-a.json), [B](resolver-stale-referral-daemon-current-83c70a1-b.json) | [A](resolver-stale-referral-cache-83c70a1-a.json), [B](resolver-stale-referral-cache-83c70a1-b.json) | [Publication and reads](resolver-stale-referral-cache-83c70a1.json) | [Both orders](resolver-stale-referral-recovery-83c70a1.json) |
| `87a0849` | [A](resolver-stale-referral-daemon-current-87a0849-a.json), [B](resolver-stale-referral-daemon-current-87a0849-b.json) | [A](resolver-stale-referral-cache-87a0849-a.json), [B](resolver-stale-referral-cache-87a0849-b.json) | [Publication and reads](resolver-stale-referral-cache-87a0849.json) | [Both orders](resolver-stale-referral-recovery-87a0849.json) |
| `3809839` | [A](resolver-stale-referral-daemon-current-3809839-a.json), [B](resolver-stale-referral-daemon-current-3809839-b.json) | [A](resolver-stale-referral-cache-3809839-a.json), [B](resolver-stale-referral-cache-3809839-b.json) | [Publication and reads](resolver-stale-referral-cache-3809839.json) | [Both orders](resolver-stale-referral-recovery-3809839.json) |

1. The peer primed `192.0.2.1` with TTL 1. Its next reply contained only
   an NS referral. Both stale reads returned the original A with EDE 3
   and TTLs 10 then 9. Each run sent two peer queries in total, both
   before the first stale reply.
2. At both reads the observer selected the retained generation. The cache
   held one 1,150-byte entry with active retry, zero failures and zero
   requests in flight. All six stock and 13 observer mutation controls failed
   as expected.
3. With a 10-second retry interval, stale windows of 20 and 3 seconds
   exercised retry expiry first and stale expiry first. Both schedules
   replaced the answer with `192.0.2.9` at TTL 60 and cleared retry state.

The [verifier](../../tools/reference/verify_evidence.py) checks both captures
against the source tree. This resolves the stale source binding for unscoped
native UDP under the default reply policy. ECS, encrypted routes and other
Q027 scenarios have separate evidence requirements.

## Replay at `8c282fed`

The Q027 observer previously looked for `entry.hit()` after the resolver
started passing the configured limits to `entry.hit(limits)`. At `f7264e39`
the [overlay regression](../../tools/reference/test_observe_stale_referral_cache.py)
failed before recording either read. The corrected observer instruments
both read sites and still reconstructs the historical overlay from its
committed source. Missing, duplicate and outdated call sites fail the check.

[Stock A](resolver-stale-referral-daemon-current-8c282fe-a.json) and
[stock B](resolver-stale-referral-daemon-current-8c282fe-b.json) matched
[observer A](resolver-stale-referral-cache-8c282fe-a.json) and
[observer B](resolver-stale-referral-cache-8c282fe-b.json) in separate
loopback-only namespaces. With the default reply TTL policy, both stale
reads served `192.0.2.1` with EDE 3 and TTLs 10 then 9. There were two
peer requests in each run and none after the first stale reply. The
[read snapshots](resolver-stale-referral-cache-8c282fe.json) confirmed
the same cached generation, active retry and zero flights. Fresh replacement
[cleared retry](resolver-stale-referral-recovery-8c282fe.json) in both
deadline orders. The pinned original returned empty NOERROR. Other routes
and independent adjudication remain open.

## Pinned original observation

The [synthetic input](resolver-stale-referral-inputs.json) primes
`referral.lab.example.com` with A `192.0.2.1`, TTL 1. Once its fresh cache
entry expires, a loopback-only forwarder answers the refresh with NOERROR,
zero answers, and one `lab.example.com` NS `ns.lab.example.com`, TTL 20. The
original cache was read through `CacheZoneManager.Query` before and after the
refresh. Client and peer packets were retained only under ignored
`.reference/resolver-stale-referral-runs/` directories; the committed
[normalized comparison](resolver-stale-referral-reference.json) contains
the typed outcomes and provenance.

| Observation | Result in each of four independent .NET processes |
| --- | --- |
| Before refresh | Old A was eligible as stale, advertised TTL 30, EDE 3. |
| Refresh peer reply | NS-only NOERROR, no A and no covering SOA. |
| First client after refresh | Empty NOERROR, no authority records, within 3, 6, 3 and 3 ms respectively; each was before the 600 ms stale wait. |
| Direct cache after first client | Empty NOERROR, no records or EDE. |
| Next client | Empty NOERROR within 0 ms; direct cache still empty. |
| Peer work | Exactly two requests total: prime and refresh. No request after the first client through a 1,500 ms worker window and a later 50 ms quiet window. |

The absence of a third peer query and the direct cache observation support
that the next empty result was served from the replacement cache state. The
harness did not observe a private cache mutation call, so that last causal
step is an inference from the public behavior.

The captures used the isolated .NET SDK 10.0.405, runtime 10.0.16, `en-US`
culture, TechnitiumLibrary revision
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, and DnsServer revision
`9c16176002f17d88a255180d2668169411dc39e7`. The comparator checks the
actual loaded SHA-256 digests of `DnsServerCore`, `TechnitiumLibrary.Net`, and
`DnsServerCore.ApplicationCommon` against the pinned S00/S04 manifests. The
normalized report also records source hashes and the built runner digest.
Two complete captures used processes 3736067/3736156 and 3736326/3736378;
their normalized reports were byte-identical with SHA-256
`393fdd379f006f54505d3c95c57479753ee9bdee3e1f8da5a6a2dfb3a8cdc380`.

The [comparator](../../tools/reference/compare_resolver_stale_referral.py)
checks exact client and peer packet bytes, transaction IDs, record section,
TTL, source, direct cache snapshots, timing class, peer counts, and assembly
provenance. Eight cause-specific negative controls were rejected: changed
client outcome, retained stale A, missing peer query, altered NS target,
delayed first reply, extra quiet-window peer work, changed assembly digest,
and reused process identity. The offline unit check also rejects changed
normalized observations and source provenance.

## Rust behavior and open review

The existing
[`s05_stale_002_referral_does_not_erase_old_stale_generation`](../../crates/tdns-resolver/tests/stale_forwarding.rs)
regression exercises an NS-only refresh and requires the old stale A to remain
available to the first and next client. The
[`definitive_unsigned_refresh`](../../crates/tdns-wire/src/datagram.rs)
predicate requires an answer for the requested name or a covering SOA for
NOERROR. The referral supplies neither, so the Rust policy treats it as an
incomplete refresh. This preserves a previously usable answer instead of
replacing it with an empty result that suppresses new peer work. The Rust
regression in [`stale_forwarding.rs`](../../crates/tdns-resolver/tests/stale_forwarding.rs)
uses the frozen name, client IDs, prime and referral TTLs, stale window,
refresh wait, retry delay and client timeout. The [historical matched daemon replay](resolver-stale-referral-daemon-candidate-a.json)
and its [independent repeat](resolver-stale-referral-daemon-candidate-b.json)
now use the frozen name, IDs, peer packets and timer settings from the original
input. Both were captured in fresh loopback-only namespaces at committed
source `9e0d1ad5205b238bc13815f50e3696d72749ed04` after a clean-target,
locked, offline Rust 1.99.1 build. The daemon SHA-256 was
`9adf4b988fc9dee99b52a7e5b225a264b37a815cf320d7ff8f58080cb5306b74`
before and after both runs. Distinct daemon processes `3925688` and `3926067`
produced the same typed result:

| Observation | Pinned original | Matched Rust daemon |
| --- | --- | --- |
| First client after the NS-only refresh | Empty NOERROR before the 600 ms stale wait | Old A `192.0.2.1`, TTL 10, EDE 3, before the wait |
| Next client after the 1,500 ms worker window | Empty NOERROR | Same old A, TTL 9, EDE 3 |
| Peer work | Two requests total; none after the first client | Two requests total; none after the first client or in the 50 ms quiet window |
| Direct cache after referral | Empty NOERROR observed | Not observed through the daemon probe; the separate Rust resolver regression asserts one retained entry |

The candidate replay preserves exact synthetic client and peer wire packets
under ignored `.reference/native-stale-referral-runs/` directories and commits
only typed normalized results. Its offline comparator checked source blobs,
the frozen input and original reference digests, the executable digest,
process independence and five mutation controls. The matched wire result
establishes the answer difference and matching peer silence, while direct Rust
cache metadata remains a separate observation gap. Independent review of the
intentional difference and current integrated S05/S06 acceptance remain open.

The [current-source first report](resolver-stale-referral-daemon-current-a.json)
and [independent repeat](resolver-stale-referral-daemon-current-b.json) reran
the same frozen packets and timers in fresh loopback-only namespaces at
committed source `f8901a267d31b5fc065a9ce611231cf9f5087f5d`. A clean,
locked, offline Rust 1.99.1 build with `CARGO_PROFILE_DEV_DEBUG=0` and
`CARGO_INCREMENTAL=0` produced executable SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`.
Distinct daemon PIDs `297837` and `297922` produced report SHA-256 digests
`e6df609f042c70f6fc594aa40193e46e953755226ecc477f563215350352a571`
and `46f72ee24bc10851a53c99b9b9522749423fda42ce1446b47293a4540a4ad4a0`.
The typed results match the historical pair exactly: first and next clients
received the old A with EDE 3 at TTL 10 and 9; there were two peer queries
total and none after the first client. The current comparator checks six
mutations, including an actual reused-PID rejection. Direct Rust daemon cache
metadata remains unobserved, and independent adjudication is still pending.
The preceding source-bound pair remains available as the
[first pre-EDE-policy report](resolver-stale-referral-daemon-pre-ede-policy-a.json)
and [independent repeat](resolver-stale-referral-daemon-pre-ede-policy-b.json).
The immediately preceding [first report](resolver-stale-referral-daemon-current-pre-positive-ede-a.json)
and [repeat](resolver-stale-referral-daemon-current-pre-positive-ede-b.json)
at `0124c25` also agree.
The earlier [pre-UDP pair](resolver-stale-referral-daemon-pre-udp-a.json)
and [repeat](resolver-stale-referral-daemon-pre-udp-b.json) also remain.

At `e61150dc453e47297a1c69d4e19dc266496de7fa`, the [historical source-bound report](resolver-stale-referral-daemon-current-e61150d-a.json)
and [independent repeat](resolver-stale-referral-daemon-current-e61150d-b.json)
again returned the stale A with EDE 3 at TTL 10 and 9. Both fresh isolated
processes made two peer requests and none after the first client. The daemon
binary digest is `75c0fba7d6c274f0b0a053634a6afeac2d491d45b697f280b93f05adc8d3e417`;
the six comparator controls, including process reuse, were rejected. These
reports refresh client and peer observations. The separate [disposable cache
observer pair](resolver-stale-referral-cache-e61150d.json) instrumented only a
detached source worktree at the same commit. In both fresh daemon processes,
the prime publication contained one fresh, stale-eligible A entry, no failure
or active flight, and 1,134 accounted bytes. After the NS-only referral, the
same one-entry cache remained stale-eligible with retry set and active; failure
and flight counts stayed zero, and cache accounting was unchanged. The two
instrumented wire results exactly match the stock daemon reports. Six observer
controls, including changed wire data and process reuse, were rejected. This
directly observes the unscoped UDP case at publication; other transport, ECS,
and post-read cache-state coverage remains open. Independent adjudication and
integrated S05/S06 acceptance remain pending.

The observer uses [capture_stale_referral_cache.sh](../../tools/reference/capture_stale_referral_cache.sh)
to build a detached source overlay and retain only normalized snapshots. Its
source overlay digest, Rust 1.99.1 runtime snapshot, daemon digest, stock report
digests, process IDs and observer-source hashes are in the committed report.
`verify_evidence.py` checks the report offline, including the exact instrumented
source overlay and equality of the instrumented and stock wire outcomes.

## Current stock and cache publication at `356b477`

The earlier observer wrapper at `15e598a` built two instrumented processes
but paired them with stock reports hardcoded to `e61150d`. Both new snapshots
matched, then verification failed with `stale-referral observer report paths differ`.
The failed run and build logs remain under ignored
`.reference/stale-referral-cache-observer/capture.v6aDvT/`.

The corrected wrapper builds stock and instrumented daemons from the same
committed source, `356b477be49343d5bd2ba6062142427b013a3546`. The
[stock pair](resolver-stale-referral-daemon-current-356b477-a.json) and
[repeat](resolver-stale-referral-daemon-current-356b477-b.json) used PIDs
4188685 and 4188775. The [observer pair](resolver-stale-referral-cache-356b477-a.json)
and [repeat](resolver-stale-referral-cache-356b477-b.json) used distinct PIDs
4189043 and 4189133. The [source-bound cache record](resolver-stale-referral-cache-356b477.json)
contains six rejected controls and the stock and instrumented binary digests.

Both stock and instrumented runs returned the old A with EDE 3 at TTL 10 and
9, made two peer requests total and none after the first client. Each observer
recorded one fresh, stale-eligible A at prime publication, then the same
one-entry stale cache with an active retry after the NS-only referral; bytes
remained 1,134 and failures and flights stayed zero. The normalized snapshots
equal the historical `e61150d` observations. This confirms the publication
state for the unscoped UDP schedule at that runtime source. Post-read state,
other routes and independent adjudication remain open.

The original observer measured daemon `e61150d` and committed its capture tools
at `0438c84`. The offline verifier checks those tool blobs and reconstructs the
instrumented daemon source using the recorded probe. The `356b477` run has
both daemon and capture tools at one revision.

### Retry expiry and recovery

A [Rust daemon regression](../../tools/reference/replay_stale_referral_recovery.py)
extends the frozen schedule with a peer that recovers and returns
`192.0.2.9`, TTL 60. The stock and instrumented `356b477` binaries each passed
both deadline orders. With a 20-second stale window and a 10-second retry
interval, the first lookup after retry expiry reached the peer. With a
3-second stale window the resolver fetched a replacement while the original
10-second retry interval was still running. In both cases the client received
the old A and EDE 3 during backoff, then the new A without EDE on recovery
and on the following warm lookup. The warm lookup caused no peer query.

Each instrumented process recorded three publications. The replacement left
one fresh TTL-60 entry with no retry deadline, failure or active lookup.
These are candidate recovery checks. The pinned original capture ends before
either deadline expires.

## Stock and cache publication at `4dfe4c3`

Two [stock daemon runs](resolver-stale-referral-daemon-current-4dfe4c3-a.json)
and two [instrumented runs](resolver-stale-referral-cache-4dfe4c3.json)
repeated the unscoped referral schedule. Both observers recorded the same
1,134-byte stale A with active retry and zero failures or flights. Both stock
and instrumented binaries recovered when either the retry deadline or the
stale deadline expired first. The separate [late-failure replay](FAILURE-CACHE-REVIEW.md#failure-after-stale-expiry-during-refresh)
covers eligibility expiring *before* failure publication.

At `baad7c8` the [stock and instrumented repeats](resolver-stale-referral-cache-baad7c8.json)
again retained one 1,134-byte eligible A with active retry and zero failures
or flights. The capture also exercised recovery under both deadline orders.

## Offline recovery check at `9f3b9e2`

The recovery checker previously accepted a trial with its five client replies
removed and another with the retry interval set to zero. The corrected checker
validates each client ID, response, TTL range, EDE, phase and configured
deadline. Monotonic send and receive times bound each publication and show
that the recovery query finished before the second deadline. The replay
used capture tools at `05b172e`. It links the four process IDs and executable digests to the stock
and observer binaries from the [publication capture](resolver-stale-referral-cache-9f3b9e2.json).
The [recovery record](resolver-stale-referral-recovery-9f3b9e2.json) includes
the observations needed for offline verification.

With the retry deadline first (10 s retry, 20 s stale window) and with the
stale deadline first (10 s retry, 3 s stale window), the client received the
stale A during backoff, then the replacement A at recovery and on the warm read.
Each observer recorded the original 1,134-byte entry with active retry after
the referral. Replacement published a single fresh TTL-60 entry with retry
cleared, zero failure entries and zero flights. The frozen original schedule
ends before recovery. Its empty response to the referral remains a pending
compatibility decision.

At `023c40b`, [stock and instrumented repeats](resolver-stale-referral-cache-023c40b.json)
retained the same 1,134-byte stale A and active retry after the referral.
[Recovery under both deadline orders](resolver-stale-referral-recovery-023c40b.json)
cleared the retry on replacement. In the [separate late-failure schedule](resolver-expired-stale-cache-023c40b.json),
stale eligibility expired before failure publication. The observer saw the
expired entry removed, the caller’s failure cached, and fresh recovery.

## Offline recovery checks

The verifier previously accepted a scoped key substituted in both the fresh
and stale snapshots, a fresh replacement with the wrong validation or stale
policy, and a referral timestamp before prime expiry. It now checks the
unscoped signature-capable entry, compares the full replacement metadata
to the prime entry with its updated TTL, and requires the referral request
to start at least one prime TTL after the prime response. The stock and
instrumented `023c40b` binaries passed both deadline orders again. Two further
runs per variant confirmed that a failure published after eligibility expired
removed the stale entry and that fresh recovery cleared the failure.
The recovery verifier also compares prime and active-retry cache snapshots to the independent publication runs. A regression changes the byte charge consistently through every recovery phase. The old check accepted it, and the corrected check rejects it.
[Recovery controls](../../tools/reference/test_recovery_evidence.py) ·
[Cache-key controls](../../tools/reference/test_observe_stale_referral_cache.py)

At `72ac421`, stock and observer runs again retained the stale A with an
active retry after the referral and cleared it on fresh replacement under both
deadline orders. The late-failure pair removed the expired entry and cleared
the cached failure on recovery. [Deadline-order rerun](resolver-stale-referral-recovery-72ac421.json) · [Failure publications](resolver-expired-stale-cache-72ac421.json)

The standalone recovery checker accepted a substituted stock executable in
both roles when both input records named it as the observer. The publication
checker also accepted a nonhexadecimal observer log digest of the right
length. Both substitutions now fail regression checks. Recovery capture
validates its publication and linked stock reports before using their digests.

A repeat with the recorded `23bea84` stock and instrumented executables ran
both deadline orders. In each observer trial the referral retained one
1,134-byte eligible stale entry with active retry. Fresh replacement published
one TTL-60 entry, cleared retry, and left zero failures and zero flights. The
five client replies per trial matched the existing recovery checks.
[Source-bound recovery record](resolver-stale-referral-recovery-23bea84.json)

## Reproduce

Run from the repository root with the pinned isolated reference build present:

```sh
git fetch origin
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/dev)"
bash tools/reference/capture_resolver_reply.sh --stale-referral
bash tools/reference/capture_resolver_reply.sh --stale-referral
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_compare_resolver_stale_referral.py
```

Each capture starts two separate network-isolated .NET processes. Compare the
`comparison.json` outputs byte for byte. The original broad stale capture was
rerun after adding this mode: its eight trials matched, its four controls
were rejected, and its normalized report still matched the committed
`resolver-stale-reference.json` byte for byte.

For a fresh Rust stock-daemon comparison, run the capture wrapper. It builds
the current source, compares its two runs and prints the ignored run directory.

```sh
bash tools/reference/capture_native_stale_referral.sh
```

To verify the published stock and instrumented records offline, run
`python3 -B tools/reference/verify_evidence.py`. A new source-bound capture
with cache snapshots and both deadline orders uses
`bash tools/reference/capture_stale_referral_cache.sh` at a clean source revision.

## Historical source-bound rerun at `f2ed959`

After the resolver's ECS lookup path changed, the stock stale-referral pair,
disposable cache observer and both deadline-order recovery schedules were
repeated from source `f2ed9595af75661e1fc5ba13a1f5e5571cb94247`. The fresh
stock daemons returned the stale A with EDE 3 at TTL 10 and 9, made two peer
requests total and none after the first client. The observer saw one
1,134-byte stale-eligible entry with active retry and zero failures or
flights; fresh replacement cleared retry under both 20-second stale and
3-second stale windows. Six observer controls and the recovery controls were
rejected. The original empty-NOERROR versus Rust stale-A difference and the
broader Q027 matrix remain open. See [the paired reports](resolver-stale-referral-daemon-current-f2ed959-a.json),
[cache publication](resolver-stale-referral-cache-f2ed959.json), and
[deadline recovery](resolver-stale-referral-recovery-f2ed959.json).

## Current source-bound rerun at `bd90384`

After the resolver's ECS lookup path changed, the stock stale-referral pair,
disposable cache observer and both deadline-order recovery schedules were
repeated from source `bd90384c67a7d1ea20a9395957404769b5c24bae`. The fresh
stock daemons (`3118876`, `3118967`) returned the stale A with EDE 3 at TTL 10
and 9, made two peer requests total and none after the first client. Both
source-bound reports used daemon SHA-256
`fef45d2564e493d8d4cfb8f15155f7937f4c8ec107b8a9f808a125ed5e45aa32` and
rejected six controls each. Two disposable observer runs saw one 1,134-byte
stale-eligible entry with active retry and zero failures or flights; fresh
replacement cleared retry under both 20-second stale and 3-second stale
windows. Six observer controls were rejected. The original empty-NOERROR
versus Rust stale-A difference and the broader Q027 matrix remain open. See
the [paired daemon reports](resolver-stale-referral-daemon-current-bd90384-a.json),
[cache publication record](resolver-stale-referral-cache-bd90384.json), and
[deadline recovery record](resolver-stale-referral-recovery-bd90384.json).

## Source-bound rerun at `738fbd1`

The exact-input resolver regression now uses the pinned synthetic name, IDs,
prime/referral TTLs, stale window, retry delay, refresh wait and client timeout.
At source `738fbd11582e4b3c862d131093222a7a6089d740`, two fresh stock-daemon
runs returned the stale A with EDE 3 at TTL 10 and 9, with two total peer
requests and none after the first client. Two disposable observer runs each
recorded the stale-eligible entry with active retry and zero failures or
flights; both deadline-order recovery schedules cleared retry on replacement.
The paired daemon reports used distinct PIDs `3299777` and `3299868` and daemon
SHA-256 `fef45d2564e493d8d4cfb8f15155f7937f4c8ec107b8a9f808a125ed5e45aa32`.
The observer runs used PIDs `3300143` and `3300235`; six observer controls
were rejected. The pinned empty-NOERROR versus Rust stale-A difference and the
broader Q027 matrix remain open. See the [paired daemon reports](resolver-stale-referral-daemon-current-738fbd1-a.json),
[cache publication record](resolver-stale-referral-cache-738fbd1.json), and
[deadline recovery record](resolver-stale-referral-recovery-738fbd1.json).

## Current source-bound rerun at `380dab5`

At source `380dab56066197fecb248bf0220d46370a676234`, both stock daemons returned stale A with EDE 3
at TTLs 10 and 9. Each run made two peer requests, with zero requests after the
first client. Two fresh observer runs recorded active retry with zero failures
or flights. The recovery schedules cleared retry on replacement under both
deadline orders. The earlier typed results and six rejected observer controls
were reproduced. The pinned empty-NOERROR difference remains pending review.

[Stock A](resolver-stale-referral-daemon-current-380dab5-a.json) ·
[Stock B](resolver-stale-referral-daemon-current-380dab5-b.json) ·
[Cache publication](resolver-stale-referral-cache-380dab5.json) ·
[Deadline recovery](resolver-stale-referral-recovery-380dab5.json)


## Current-source daemon and cache replay at `29400f9`

After the authority operator CLI changed the daemon entry point, the stock
stale-referral replay ran again at source `29400f9` in two fresh loopback-only
network namespaces. The [first report](resolver-stale-referral-daemon-current-29400f9-a.json)
and [independent repeat](resolver-stale-referral-daemon-current-29400f9-b.json)
matched the typed client and peer outcomes, and rejected all six mutation
controls, including process reuse.

The [disposable cache observer](resolver-stale-referral-cache-29400f9.json)
rebuilt an instrumented resolver overlay from the same commit. In both runs,
the prime produced one fresh stale-eligible entry with no retry. The NS-only
refresh left one entry with retry active and no failure entry or in-flight
work. The [recovery record](resolver-stale-referral-recovery-29400f9.json)
verified replacement after both deadline orders. Stock and instrumented wire
results matched, and all six observer controls were rejected. This refresh
keeps the existing pending Q027 compatibility disposition and does not close
the broader integrated S05 gate.

## Current-source replay and cache observation at `5bec46c`

The current Rust daemon replay ran in two fresh loopback-only namespaces at
`5bec46ceb2e35edb9fee62ab3c6efcb0c61d9b1d`. Both matched the earlier client
and peer observations: after the NS-only referral, Rust returned the stale A
with EDE 3 at TTL 10, then TTL 9; the original returned empty NOERROR on both
reads. Both made two total peer requests and none after the first stale reply.
See [source-bound stock A](resolver-stale-referral-daemon-current-5bec46c-a.json)
and [stock B](resolver-stale-referral-daemon-current-5bec46c-b.json).

A disposable instrumented daemon built from the same current runtime source
observed one 1,134-byte stale-eligible entry with active retry after the
referral, zero failures and zero flights. Its wire results matched the stock
pair. The [observer record](resolver-stale-referral-cache-5bec46c.json) also
binds both stock and instrumented executables, source hashes and independent
processes, and rejects six mutation controls. Both retry-deadline orders
replaced the old answer and cleared retry state in the
[source-bound recovery record](resolver-stale-referral-recovery-5bec46c.json).

This confirms the intentional difference and current cache state. The old A
remains available while refresh retries are backed off, which preserves
availability for this case. Independent compatibility adjudication remains
open; this evidence does not grant Q027 or S05 acceptance.

## Current-source daemon and cache replay at `ea72324`

The stock daemon pair and disposable cache observer were rebuilt at
`ea7232428fe1ec03b3d99473c319450a1e7f2a23`. Both source-bound stock runs
repeated the stale A with EDE 3, TTL 10 then 9, two peer requests total and
zero additional work after the first stale reply. Both instrumented runs
observed one 1,134-byte stale-eligible entry after the NS-only referral, with
retry set and active, zero failures and zero flights. Instrumented wire
results matched both stock reports. The recovery replay confirmed replacement
clears the retry state under both deadline orders, and the observer rejected
all six mutation controls.

[Stock A](resolver-stale-referral-daemon-current-ea72324-a.json) ·
[Stock B](resolver-stale-referral-daemon-current-ea72324-b.json) ·
[Cache publication](resolver-stale-referral-cache-ea72324.json) ·
[Deadline recovery](resolver-stale-referral-recovery-ea72324.json)

The pinned original still returns empty NOERROR where Rust retains and serves
the stale A. Independent adjudication of that difference and broader Q027
review remain open.

## Cache state during stale reads at `a5b48f8`

Case `S05-STALE-002` / Q027. The disposable observer at source
`a5b48f8e81469dcbe20862f03e27231b8639e88d` records cache state after selecting
the stale answer following the failed refresh and again during the next
retry-cache read. Each snapshot is taken under the cache mutex after creating
the selected hit and before returning it to the response renderer. Pointer
identity confirms that the selected answer is the retained cache object.

The [source-bound observer record](resolver-stale-referral-cache-a5b48f8.json)
uses schema 2 to bind these read snapshots to the publication snapshots,
process IDs, observed client TTLs, exact source overlay and executable hashes.
It preserves verification of the older schema-1 publication records. The
[capture wrapper](../../tools/reference/capture_stale_referral_cache.sh)
built stock and instrumented daemons on Rust 1.99.1, locked and offline, then
ran them in separate loopback-only namespaces.

| Observation | Result in both instrumented processes |
| --- | --- |
| Selected answer after refresh failure | Retained stale A; client TTL 10; selected object matches the cache |
| Next cached read | Same retained stale A; client TTL 9; selected object matches the cache |
| Cache state at both selections | One 1,134-byte stale-eligible entry; retry set and active; zero failures and flights |
| Stock comparison | Equal typed client replies, two total peer requests and zero peer work after the first stale reply |
| Mutation controls | All 13 rejected, including missing/reordered reads, changed retained state, inactive retry, extra flight, different selected generation/PID and changed client TTL |

Stock processes `1288664` and `1288757` used executable SHA-256
`377f52082c5c0ec9f745515921310255543fbc8dd79963bd030d77458cb4ca59`.
Instrumented processes `1288999` and `1289090` used executable SHA-256
`e568e59f494838de0c51c13352466afe70be942cd0d18d7d9368fba39c79daa9`.
The [deadline recovery replay](resolver-stale-referral-recovery-a5b48f8.json)
also passed with two stock and two instrumented processes: both retry-first
and stale-first expiry schedules published the fresh TTL-60 replacement and
cleared retry state.

`python3 -Bu tools/reference/verify_evidence.py` passed with 349 comparator
tests, including the new source-bound read record and historical observer
records. The focused observer suite passed 11 tests; the compatibility
register suite passed three tests and now rejects artifact paths misplaced
in prose columns.

These observations cover the previously unobserved next-read state in the
unscoped native UDP referral schedule. ECS, encrypted routes and other stale
scenarios retain their separate evidence requirements. The pinned original's
empty-NOERROR versus Rust's stale-A difference still needs independent
adjudication; Q027 and S05 remain open. Raw logs and binaries are retained
under ignored `.reference/stale-referral-cache-observer/capture.4Qsxqd/`.
