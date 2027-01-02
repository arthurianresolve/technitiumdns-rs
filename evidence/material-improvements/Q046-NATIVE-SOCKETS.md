# Q046 native socket ownership

**Status as of 2027-01-02:** S01 is accepted for its original scope under the
[scoped acceptance record](../s01/ACCEPTANCE.md). Q046 remains an open
resource-report extension. The Q046 captures below retain their individual
scope and review status; this S01 decision grants no Q046 approval or MC/DC
credit.

MI-073 / S01-RESOURCE-001. The [selected schema-7 comparison](candidate-resource-comparison.json)
covers native UDP and TCP owners, managed reservations, two Hickory cache-owner
classes, and direct explicit-peer sockets. The [source policy](../../tools/reference/q046_source_scope.py)
binds both observations to the runtime and observer inputs. The
[offline verifier](../../tools/reference/verify_q046_current.py) checks the
comparison rules against retained original observations.

When DNSCrypt is enabled, the daemon also emits a separate
[`dnscrypt_state_ownership version=2` record](../../crates/tdns-dnscrypt/src/server.rs).
It reports active decrypted-reply owners, retained certificate entries, and
logical payload bytes for certificate entries, shared-key objects, and
replay-set/FIFO values. Shared-key bytes remain counted while an active reply
retains an evicted or rotated key. The report excludes spare collection
capacity, allocator metadata, `Arc` headers, and request/reply buffers.
`dnscrypt_socket_owners=0` describes the protocol server object, which owns no
listener socket; this monitor does not attribute daemon transport sockets.
The default-feature schema-7 pair and the feature-enabled lifecycle pair have
separate scopes. Broader residency and pressure qualification remain open.

<!-- replay status -->

- Selected [Q046 configured routes](candidate-resource-comparison.json) from `49bf250a`.
- Selected [Q046 DNSCrypt](dnscrypt-ownership-current/manifest.json) from `dd88e4da`.
- The [current shutdown map](q046-native-quiescence-shutdown-live.json) and
  [raw-profile replay](q046-native-quiescence-shutdown-replay.json) bind to
  `dd88e4da`; the [forwarder shutdown pair](q046-native-quiescence-forwarder-shutdown-current.json)
  and its replay are also current-source at that commit.
- The [integrated native-condition profile](q046-native-quiescence-integrated.json) was replayed from a clean snapshot at `4db76ecb`; its registered inputs were unchanged.
- The [replay at `c0a58dcd`](replay-c0a58dcd.json) passed for its then-registered
  DNSCrypt inputs. It predates the selected pair at `dd88e4da` and does not
  qualify that pair.
- The [replay at `6379fd28`](replay-q046-dnscrypt-6379fd28.json) passed with
  `requalification_required`; the registry baseline now points to `6379fd28`.
- The [replay at `bd5b4aa6`](replay-q046-dnscrypt-bd5b4aa6.json) passed with
  `unchanged_inputs` against the updated baseline.
- The [current DNSCrypt replay at `69db1787`](replay-q046-dnscrypt-69db1787.json)
  passed with `unchanged_inputs`. The quiescence campaign replay is linked at
  [its current record](replay-q046-quiescence-release-current.json).

<!-- end replay status -->

<a name="current-schema-7-pair"></a>
## Current schema-7 pair at `49bf250a`

The two isolated candidate captures bind to source
`49bf250a2eb1d0e3a545c9cffe56583a85de79c5`. Both use Rust 1.99.1,
`x86_64-unknown-linux-gnu`, the default feature set and daemon SHA-256
`39a49b782f4513179339f55971d63c7a591abc8f0fd0f1fe392331e23e139a68`.
Their distinct network namespaces and process IDs are retained in the reports.
Each capture passed the isolated current-source lifecycle test, including the
10-second iterative deadline and held-flight rejoin.
The earlier hosted workflow artifact `18378975695` at `e0ab8770` is historical;
its archive SHA-256 was
`3cfb31b1cfb209df82e8122884f13515ec167c564547e7f845eb36b323ab99a4`.

The pair maps all 13 original configured-route fields and records 26
candidate-only fields. It checked 42 samples in each capture and rejected all
67 candidate plus 14 original negative controls against both retained original
cohorts. The source-bound verifier regenerates both comparisons from the same
two candidate reports and checks the exact seven-file original observer
inventory. The original does not expose equivalent native socket-owner or
Hickory cache gauges, so those observations remain candidate-only. Independent
review is pending; this evidence does not close Q046 or S01.

Committed candidate A and candidate B SHA-256 values are
`9055dcf46302609b2d0cf98bad38cee7706f98afe0e67e80e1ccc49048f51f55` and
`b819a82ab6b4278f95bf8dec16907ced5fa27910c8a7f9307749fb846cf78f00`. The
baseline comparison SHA-256 is
`ac88704fa583f86ef03eb3e6de06934ea86892aa6ebbbf510ace875cbb24747c`; the
supplemental-original comparison SHA-256 is
`e73ac43744eadb48d86e8b61db922238c251da1aecb9d4cf446a9a9a6a5a1e7e`.

The previous configured-route pair at `b28217e9` and DNSCrypt lifecycle pair
at `eed03bdb` are historical after the native failure-cache source update.
The prior route pair at `553787de` is preserved in the
[`553787de` archive](q046-configured-553787de/README.md). Earlier pairs remain
in the [`044c1f6a` archive](q046-configured-044c1f6a/README.md) and
[`98f5bf63` archive](q046-configured-98f5bf63/README.md).

## Supplemental original resource repeat

The [supplemental original repeat](original-resource-reporting/q046-repeat-20270101/README.md)
adds two fresh pinned-original processes. The selected Rust reports at
`49bf250a` replay against this cohort as well as the earlier pinned-original
baseline, mapping the same 13 original fields. Both comparisons use the same
candidate report pair. Independent review, unmeasured resource owners,
structural coverage and S01 acceptance remain open.

## DNSCrypt lifecycle evidence

The feature-enabled DNSCrypt lifecycle was recaptured from `dd88e4da` in two
isolated daemon processes. Its 14 lifecycle samples, four peer requests, four
client replies, and 24 listener observations pass the candidate and
current-source verifiers. The previously selected pair at `8faca37c` is
preserved in the [historical archive](dnscrypt-ownership-8faca37c/README.md).
The [campaign replay at `69db1787`](replay-q046-dnscrypt-69db1787.json) passed
with `unchanged_inputs` for this `dd88e4da` capture. These runs cover the
registered campaign only, not the full registry.

The pinned-original DNSCrypt gap has a source audit in
[`dnscrypt-original-support-gap.md`](dnscrypt-original-support-gap.md): the
pinned DnsServer and TechnitiumLibrary trees contain no DNSCrypt references,
and the library transport enum has no DNSCrypt variant. Original DNSCrypt
counters and equivalent listener ownership are absent from this reference
implementation, not measured zero. Rust DNSCrypt lifecycle observations remain
candidate-only. Independent review and S01 acceptance remain open.

Native failure-cache ownership now has a charged-byte budget derived from the
configured answer-cache byte budget and capped at 1 MiB. The native resource
record reports retained charge and FIFO pressure separately from answer-cache
bytes. These are estimated retained key and metadata charges, not RSS. The
current configured-route pair includes this bounded accounting.

The [registered replay at `0ff90db5`](replay-q046-dnscrypt-0ff90db5.json)
passed for an earlier selected pair. The schema-3 capture at `dd88e4da` passes
its current-source verifier, but it has not yet been registered in the
campaign baseline. The [replay at `bd5b4aa6`](replay-q046-dnscrypt-bd5b4aa6.json)
belongs to the prior selected pair and does not qualify this capture.

## Historical configured-route pair at `b28217e9`

The two isolated configured-route runs at `b28217e9` bind to daemon source
`b28217e97e80087245a6e4859298edaa04632723`. The current-source verifier
reproduces 13 original field mappings, 25 candidate-only fields, and all 63
candidate plus 14 original rejection controls. The separate
[feature-enabled lifecycle pair](dnscrypt-ownership-current/manifest.json)
binds its daemon and compiled observer to `1b5115e8`, records 14 lifecycle
samples, four peer requests, four client replies and 24 listener observations
across two daemons. Schema 3 binds the observer source and capture helpers and
retains clean and compiler logs by digest. The pinned original has no DNSCrypt
support, so these DNSCrypt-specific observations remain candidate-only; see
the [source-level gap](dnscrypt-original-support-gap.md). Independent review
and S01 acceptance remain open.

The v7 native resource report adds failure-cache byte limits, reserved charge,
expiry records, and FIFO evictions. Current-source verification requires
native report v7 and all 26 candidate-only mappings; the selected v6 native
reports remain replayable only as historical evidence. The comparator rejects
nonzero FIFO evictions for this zero-failure schedule.

The published replay at `d5534219` used the earlier
[configured-route comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/d5534219/evidence/material-improvements/candidate-resource-comparison.json)
and [DNSCrypt pair](dnscrypt-ownership-b142287c/manifest.json) from `b142287c`.

The earlier [DNSCrypt captures](dnscrypt-ownership-ea0c373b/manifest.json)
and configured-route observations at `ea0c373b` predate the
[native persistent-cache report](../s05/MI-039-PERSISTENT-CACHE.md).
The later captures do not establish coverage of its opt-in budget.
The [QUIC tests](Q046-QUIC-SOCKETS.md) cover specific socket lifetimes.
The original DoH resource counterpart, signed load, full heap and buffer
residency, broader QUIC ownership, structural coverage, independent review and
S01 acceptance remain open.

The earlier [configured-route](q046-configured-d032896c/README.md) and
[DNSCrypt](dnscrypt-ownership-v2/README.md) pairs retain their `d032896c`
producer. The [concurrent pair at `988875aa`](q046-configured-988875aa/README.md)
uses an older capture recipe.

## Archived schema-7 pair at `bb7b3d53`

The [candidate A](q046-bb7b3d53/candidate-resource-report-a.json) and
[candidate B](q046-bb7b3d53/candidate-resource-report-b.json) reports and
[comparison](q046-bb7b3d53/candidate-resource-comparison.json) preserve the pair at
`bb7b3d53292ae6d0cf2fddf07da2c3806aeb24c3` without changing their bytes. Both
isolated captures used Rust 1.99.1 on Linux x86-64 and checked the same schema-7
resource lifecycle. The pair is historical because `dev` advanced to
`988875aa`, which changed captured runtime and lockfile inputs. The [replacement pair](q046-configured-988875aa/README.md) records that transition.

## Archived schema-7 pair at `23cf44db`

The [further schema-7 pair](q046-23cf44db/README.md) preserves two fresh
captures at `23cf44dbb7ccd10f9e5a229abd04176d043955c4`: 42 checkpoints per
capture, 13 original mappings, 25 candidate-only fields, and 63 candidate plus
14 original controls. It remains separate from the `bb7b3d53` pair and the
later `988875aa` requalification.

## Archived schema-7 pair at `dab34453`

The [candidate A](q046-dab34453/candidate-resource-report-a.json) and
[candidate B](q046-dab34453/candidate-resource-report-b.json) captures bind to
`dab34453151951db6821a44be699f7799969733f`. Both used Rust 1.99.1 on Linux
x86-64 in separate network namespaces and checked 42 lifecycle checkpoints.
The comparator matched 13 original fields, recorded 25 candidate-only owner
fields and rejected 63 candidate controls and 14 original controls. Both
iterative releases landed at the 3,200 ms target.

The MI-028 hybrid cache changed the explicit forwarder's admission and warm
lookup paths. The previous pair at `f65296ac` no longer passed the source
check. The new comparison differs only in the candidate source, daemon digest
and capture identities. The original reports and mapping verdicts are unchanged.

The explicit-peer UDP route measured one directly owned UDP socket while the
request was held, then zero after peer release and shutdown. Its explicit DoT
route reported zero direct UDP/TCP owners because its connection is accounted
by the managed pool. A separate [TCP-fallback regression](../../crates/tdns-resolver/tests/tcp_fallback.rs)
observes the direct TCP stream during fallback and confirms it drains after
the response. The pending-bind unit regression checks that UDP creation is
visible to a busy sampler and that cancellation releases its count.

These are candidate-only ownership observations. The original resource report
has no equivalent explicit-peer socket gauge, so the pair makes no socket
parity claim and does not infer a process-wide descriptor total. The pair
requalifies Q046 only. Signed-cache residency under load, DNSCrypt and QUIC
ownership, raw LLVM profile replay, independent review, measured decision
coverage and S01 acceptance remain open.

## Schema-6 ownership at `6b5c4855`

The [candidate A](q046-schema-6-6b5c4855/candidate-resource-report-a.json) and
[candidate B](q046-schema-6-6b5c4855/candidate-resource-report-b.json) captures used Rust 1.99.1 on
Linux x86-64 in separate network namespaces. Both use the merged resolver at
`6b5c4855229d685cae36439d2586706fa4797f4f`. Each covers 42 checkpoints.
The observed iterative release times were 3,202 ms and 3,200 ms.
The comparator separates 13 original field mappings from 24 candidate-only
cache gauges. It rejects 59 candidate controls and 14 original controls.
The immutable [schema-six comparison](q046-schema-6-6b5c4855/candidate-resource-comparison.json)
remains archived with these captures.

| Running fixture | Recursors | Ordinary Resolvers | Observation |
|---|---:|---:|---|
| UDP and deadline rejoin | 0 | 2 | Normal and plain fallback clients |
| Managed DoT | 0 | 1 | No extra client for the managed connection |
| Explicit UDP and DoT | 0 | 0 | The native backend is absent |
| Iterative | 1 | 0 | Five name-server pools and one cached connection, each within a limit of 64 |

All reported owners and capacities returned to zero at shutdown. The unsigned
schedule disables DNSSEC and configures zero Hickory response-cache capacity.
Its zeroes do not establish residency under signed load. The
[locked resolver tests](../../crates/tdns-resolver/src/backend.rs)
exercise enabled validation, ordinary response-cache limits, checked and
unchecked clients, ECS variants and a busy registry. The
[MTL cache test](../../vendor/hickory-proto/src/dnssec/mtl.rs) samples a
resident authenticated ladder and verifies that lock contention reports
unavailable. The authority handoff collector also ran the shared-flight
lifecycle with reporting off and on. Full campaign requalification,
independent review, measured decision coverage and S01 acceptance remain open.

### When a pair needs recapture

At `48206b56` the first schema-6 trial measured 3,200 ms from the start
of the iterative request to the release. The second measured 3,203 ms.
Both reached the required hold and every other stable field agreed. Exact
elapsed-time equality rejected the pair. The
[comparator](../../tools/reference/compare_q046_resource_reporting.py)
at `6bce81df` checks each duration separately against the 3,200 ms target and
allows less than one 100 ms join interval of scheduling delay. Both measured
durations remain in the reports. The [boundary checks](../../tools/reference/test_compare_q046_resource_reporting.py)
accept 3,200 and 3,299 ms and reject 3,199 and 3,300 ms. The two 10,000 ms
deadlines, wire replies, peer work and ownership samples still have to match.

Offline replay accepted those original trial timings. The subsequent merge
changed shared-flight ownership and cache accounting, and the source checker
rejected reuse at `crates/tdns-resolver/src/forwarder_resources.rs`. The
published pair comes from a fresh run on the merged runtime. The
[schema-5 pair at `0679be00`](q046-schema-5-0679be00/candidate-resource-comparison.json)
and the [prior pair at `6786ae5a`](q046-schema-5-6786ae5a/candidate-resource-comparison.json)
remain historical.

## Shared cache replies at `7581a177`

The historical pair used two isolated
Rust 1.99.1 processes at `7581a1773fc849d702dc0bd6fc48d4a17cf4511c`.
The original inputs and observations are unchanged. Both trials matched the
configured and iterative lifecycles across 13 field mappings. The verifier
rejected all 43 candidate and 14 original controls. All 25 Q046 tests passed.

The explicit-peer forwarder retains an immutable reply behind an `Arc`.
Fresh and stale hits copy that handle while holding the cache lock and rebind
the reply to each request after unlocking. The byte estimate includes the
handle and two reference counters once per resident entry. For example, the
single cached reply after peer release in the disconnect schedule rose from
1,031 to 1,055 reserved bytes on x86-64. A tight budget can admit fewer
entries. [S05-CACHE-ADMISSION-001](../../crates/tdns-resolver/tests/negative_cache.rs)
checks exact fit, a one-byte shortfall and repeated NXDOMAIN hits with new IDs.
The reservation describes cache residency. An active reader can hold an
evicted reply until rebinding finishes.

The source check batches the same literal inputs and validates every scoped
owner. On the 82 inputs at `6f9bd889` against `7581a177`, counting Git calls
through `subprocess.run` gave 167 with the checker from `70b70444` and five
with the current checker. Both accepted the same inputs. This measurement
covers verifier work only. Performance qualification and independent review
remain open.

## Doc-comment recapture at `827fec39`

The historical reports on `70b70444` bind two fresh
isolated captures to `827fec39d026a7be7ed336c30ed696280ba1818c` on Rust 1.99.1.
That commit changes only Rust doc comments. The retained verifier passed at
upstream `265e4aea`, then rejected the doc-comment tree because the literal
source bytes in `crates/tdns-authority/src/lib.rs` changed. No source guard or
expectation was relaxed.

Both lifecycle captures passed. The verifier retains 13 mapped fields, 42
native-owner checkpoints, 43 candidate and 14 original negative controls;
all 24 Q046 regression tests passed. The [verification record](q046-check-827fec39.json)
records the rejection and corrected run. The [previous pair](q046-2254d3c6/README.md)
retains its original producer identity and bytes. Historical sections below
retain their recorded revision scope.

This refresh qualifies only the existing Q046 comparison. Campaign baselines,
original observations, independent review and S01 acceptance remain unchanged.

## Stable-source fingerprinting

The `827fec39` pair was recaptured because the prior source projection compared
Rust owner files byte-for-byte, so doc-comment edits looked like runtime
changes. The Q046 projection now removes Rust comments, including doc comments,
and normalizes whitespace while preserving literal contents and token
separation. The two shared route files additionally omit only their tagged,
unmeasured regions. Non-Rust inputs remain byte-exact.

The current checker also avoids re-projecting unchanged source: it reads the
current manifest in one Git batch, requests capture-revision blobs only for
changed capture inputs, and skips Rust projection when capture, `HEAD`, and
worktree bytes agree. A cached observer profile is shared when a changed owner
needs projection. The historical ECS threshold exception is pinned to its
reviewed owner and capture recipe with the 16-entry promotion threshold; other edits to
that file do not inherit the exception. Regression tests verify the fast path,
single projection of a changed owner, rejection of relevant edits, and that
unrelated health and S05 cap changes do not stale a committed Q046 pair. Checker
changes require replaying the verifier but do not by themselves change runtime
observations. Runtime or observer changes that remain in scope continue to
require requalification.

## Recapture after live DoH lifecycle regressions

A historical pair of fresh isolated captures at `a8413e1b216d5e7ceaaeaad50c0ed4e04705b25d`
qualify the tree containing the [live DoH pool regressions](../s05/DOH-CONNECTION-PROFILE.md#live-cancellation-and-peer-idle-close).
The source change first caused the retained current-source verifier to reject
its older binding. Running `capture_q046_candidate_resource.sh` twice in new
network namespaces restored the current-source comparison without changing
the original observations or assertions. Both captures retain 13 original
field mappings and 42 owner checkpoints, with 43 candidate and 14 original
controls rejected. All 19 comparator and both current-source verifier tests
pass. The historical paired reports in commit `78fcf87e` name this exact committed source. The current publications below bind to `2254d3c6` under the merged source-scope checker.

The same candidate passed all 1,209 default workspace tests with zero failures
and 16 ignored checks, the locked offline workspace build, all-target Clippy
with warnings denied, and formatting. Rust 1.99.1, debug information zero and
incremental compilation disabled were used. This repeat preserves the existing
Q046 scope: bootstrap work, warm-read work, original production defaults,
unmeasured owners, MC/DC, independent review and acceptance remain open.

## Operator-visible behavior

With `--resource-report`, running and shutdown reports include:

```text
native_socket_ownership version=1 sampling=best_effort scope=native_non_pool_udp_tcp udp_sockets=0 tcp_streams=0 tcp_connecting=0 quiescent=true other_transports=unavailable
```

`udp_sockets` counts bound sockets retained by the native runtime or its
direct UDP forwarder. `tcp_streams` counts established streams, including
default Hickory TCP, DoT and DoH/2 connections and UDP-to-TCP fallback.
`tcp_connecting` counts polled, unfinished connection attempts. It is not a
physical descriptor count. Unpolled attempts contribute nothing.

The counters follow the IO owner's lifetime. Cloned runtimes share counters;
cloned references to one socket count once. Write-side TCP shutdown retains
the stream count until the stream is dropped. A monitor retains only the
three counters, not a connection pool, socket or runtime task handle. The IO
owner is dropped before its accounting lease. Cancelled or failed attempts
release their attempt count.

The version-6 native budget record keeps its managed-pool
scope. Managed encrypted-pool reservations are not counted again in the new
record. Daemon shutdown samples both scopes within the existing 100 ms settling
window. Absent native mode reports `native_socket_ownership unavailable=true`.
The sampler stores no names, addresses, client labels or credentials.

These are independently sampled ownership gauges, not new configured limits
or process-wide FD totals. DNSCrypt and QUIC ownership, unmanaged explicit-peer
transport ownership and internal Hickory cache residency remain outside this
native socket record's scope. DNSCrypt state and logical payload bytes are
reported separately by its feature-gated monitor; listener sockets remain
daemon-owned and unattributed there.
`other_transports=unavailable` must not be interpreted as zero.

## Implementation and regression evidence

The [runtime adapter](../../crates/tdns-resolver/src/native_sockets.rs) delegates
IO, source binding, timers and task spawning to the existing Tokio provider.
The [direct UDP transport](../../crates/tdns-resolver/src/backend/udp.rs) uses
the same counters and releases UDP ownership before a correlated TC reply
starts TCP fallback. The existing `futures-util` dependency explicitly enables
its IO trait feature; no dependency version or lockfile changed.

Locked offline Rust 1.99.1 checks used default features, debug information and
incremental compilation disabled, two Cargo jobs and a private build overlay:

| Check | Observed result |
|---|---|
| Resolver library | 161 passed, zero failed, one existing ignored profiling test (`profile_native_cache_admission`). Includes held/cancelled UDP, TCP fallback, socket aliases, pending/failed connects and write shutdown. |
| Daemon unit tests | All 26 passed, including existing authority, lifecycle and resource-report checks. |
| Connection-pool integration | All eight passed. The new default-pool test covers DoT and DoH/2 reuse, one accepted connection, retained stream ownership and zero ownership plus peer EOF at shutdown. Managed-pool tests still pass. |
| Default workspace build | Passed with `cargo +1.99.1 build --workspace --locked --offline` and the recorded profile. |
| Default workspace/all-target Clippy | Passed with `-D warnings`. |
| DNSCrypt-enabled workspace/all-target Clippy | Passed with `-D warnings`. |
| DNSCrypt-enabled socket unit tests | All four passed. This checks feature compatibility, not DNSCrypt socket attribution. |
| MI-067 / MI-070 / MI-071 | [6 reload](../s05/forwarding-reload-current-efee20a1.json), [14 health](../s05/adaptive-health-regressions-efee20a1.json), and [1 distinct-EDNS](../s05/resolver-multi-target-option-sharing-candidate-current-efee20a1.json) regressions passed on the same Rust tree. |

The first new TC fixture used a relative name. Its wire-decoded response had
an absolute name, so the existing correlation check rejected it and the test
timed out. Fixture assertions identified that mismatch. Using an explicitly
absolute fixture name corrected the test; no correlation rule was weakened.
That failing development fixture was not committed as a product baseline.
Initial sparse-checkout Clippy attempts also lacked committed TTL fixtures;
the fixtures were restored from Git before the successful checks.

Two fresh isolated Q046 captures retain all 13 original configured-route
mappings and check native socket ownership across all 42 checkpoints. The
historical schema-4 comparison rejected 43 candidate
and 14 original controls. A held native UDP flight owns one socket; release,
warm reuse and shutdown leave none. Managed native DoT contributes zero to
this separate scope. Inactive native mode stays unavailable. The new gauges
are candidate-only observations: the pinned original does not expose an
equivalent native socket-ownership sample.

## Native UDP-to-TCP timeout and cancellation regressions

The focused [`S01-RESOURCE-001` regressions](../../crates/tdns-resolver/src/backend/udp.rs#L338)
hold a truncated UDP reply's TCP retry through native request-budget expiry
and explicit future cancellation. Both check the owner transition from one
UDP socket to one TCP stream, zero remaining owners, and peer-observed EOF
after the terminal event. The four isolated quiescence truth-vector cases and
the Rust-only retry runs passed with:

```sh
cargo +1.99.1 test -p tdns-resolver --lib \
  s01_resource_001_native_tc_retry_timeout_releases_tcp_ownership \
  --locked --offline
cargo +1.99.1 test -p tdns-resolver --lib \
  s01_resource_001_cancelled_native_tc_retry_releases_tcp_ownership \
  --locked --offline
cargo +1.99.1 test -p tdns-resolver --lib \
  s01_resource_001_native_quiescence_ --locked --offline
cargo +1.99.1 test -p tdns-resolver --lib --locked --offline
```

The two retry-focused runs each reported one passed test; the quiescence-vector
run passed four tests. The complete resolver library run passed 169 tests with
one existing ignored profiling test. The Q046 boundary regression suite passed
all seven tests, and
`verify_q046_current.py` retained 13 field mappings, two captures, 43 rejected
candidate controls and 14 rejected original controls. No candidate recapture
was needed: the added code is test-only and the production runtime projection
remained identical.

At `26a2b3ee`, the projection excluded the inline unit tests in
`crates/tdns-resolver/src/backend/udp.rs`. The [current boundary](#current-source-input-boundary)
applies that rule to the other reviewed runtime modules as well.
This regression is candidate-only evidence: it does not establish
original-server parity. Together with the existing direct-UDP and pending-connect
tests, cancellation now has candidate regressions at all three transport phases.
Unmeasured owners, compiled MC/DC, independent review, and S01 acceptance remain
open.

Four separately invocable tests pass `(udp, tcp, connecting)` owner counts
`(0, 0, 0)` to `true`, then `(1, 0, 0)`, `(0, 1, 0)`, and `(0, 0, 1)` to
`false` through the same `NativeSocketSnapshot::quiescent` body. This is
candidate functional evidence, not compiled-condition coverage. An initial
nightly condition-instrumented attempt used the nearly full `/tmp` tmpfs and
failed while compiling `quinn-proto` with `No space left on device`. It
produced no coverage report or compiled occurrence IDs. The optional
instrumented run remains to be retried with build and temporary files on the
workspace filesystem. The [decision-scope entry](../../technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv)
therefore remains open for all compiled occurrences and reviewed pairs.

## Release quiescence conditions at `1e97e134`

The [release capture](q046-native-quiescence-release.json) uses the
default-feature Linux x86_64 `tdnsd` binary at
`1e97e134e7cd55457e67c5b39ca0b12026befa50`. It maps the three ordered
conditions in `NativeSocketSnapshot::quiescent` at
`crates/tdns-resolver/src/native_sockets.rs:40` to one compiled occurrence:
`_RNvMNtCsdIJKoI42nIE_13tdns_resolver14native_socketsNtB2_20NativeSocketSnapshot9quiescent`.

Four separately profiled observations recorded the zero vector and one
nonzero owner at a time: `S01-RESOURCE-001-Q046-QUIESCENCE-ZERO`,
`S01-RESOURCE-001-Q046-QUIESCENCE-UDP_OWNER`,
`S01-RESOURCE-001-Q046-QUIESCENCE-TCP_STREAM`, and
`S01-RESOURCE-001-Q046-QUIESCENCE-TCP_CONNECTING`. These vectors are
candidate unique-cause-compatible pairs for the three conditions. LLVM emitted
zero native MC/DC records, and the pairs have not received independent review,
so they earn no accepted coverage credit.

The capture also lists the shutdown branch occurrences compiled from
`crates/tdnsd/src/main.rs`. That evidence covers this one release configuration
only; several shutdown conditions have only a false observation, and one has
no evaluation. No shutdown pair is accepted. Other targets, feature sets,
unmeasured transports and internal cache residency remain outside the claim.

Replay the normalized record against the same instrumented binary and its
local raw profiles with:

```sh
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary "$Q046_INSTRUMENTED_BINARY" \
  --profile-dir "$Q046_PROFILE_DIR" \
  --replay evidence/material-improvements/q046-native-quiescence-release.json
```

Raw profiles and binaries stay outside Git. The report retains their hashes,
the instrumented executable digest, source snapshot and compiled occurrence
mapping.

## Offline compiled-map record check at `46410c87`

The [offline verifier](../../tools/reference/verify_q046_quiescence_record.py)
checks the retained record's source snapshot, producer hash, source digests,
owner samples, condition locations and counts, shutdown mapping, candidate
pairs and pending-review limits. Its eight mutation controls reject altered
provenance, case identity, sample consistency, counts, condition inventory,
pair targets, shutdown mapping and unsupported coverage claims. The full
offline evidence gate invokes this check.

This establishes internal consistency and applicability of the committed
record. Raw-profile replay was not performed because the instrumented binary
and `.profraw` files are not retained. The candidate pairs remain unreviewed
and receive no MC/DC credit; shutdown outcomes and other compiled
configurations remain incomplete.

## Archived release map at `b98191ba`

The [capture](q046-native-quiescence-release-b98191ba.json)
repeats the four owner-state profiles against runtime commit
`b98191ba72bf2453b83151f00a2beba480e647f9`. The compiled
`NativeSocketSnapshot::quiescent` occurrence is mapped at
`crates/tdns-resolver/src/native_sockets.rs:41`; the three zero-to-single-owner
vectors still change one ordered condition at a time. The executable digest is
`50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5`.

The producer replay passed with the matching instrumented binary and four raw
profiles in ignored `.reference/q046-current-b98191ba` storage. Those files
remain outside Git. The [replay manifest](q046-native-quiescence-replay-b98191ba.json)
binds all four profile hashes, regenerated LLVM export hashes, report digest,
collector and executable. The repository verifier checks this record against
its capture source and the archived `1e97e134` record separately. Runtime-source
freshness is now false for `b98191ba`; this is not current-source qualification.
LLVM emitted zero native MC/DC records, and no independent review has accepted
the candidate pairs.

Replay the current record with the matching ignored binary and profiles:

```sh
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary .reference/q046-current-b98191ba/tdnsd \
  --profile-dir .reference/q046-current-b98191ba/profiles \
  --replay evidence/material-improvements/q046-native-quiescence-release-b98191ba.json
```

The same profiles map five shutdown source occurrences in `tdnsd::run`, but
the available observations are false-only and the deadline comparison is not
evaluated. This map refreshes the recorded source and occurrence; it does not
close the daemon-wide coverage gap, add coverage credit, refresh the schema-7
resource comparison, or accept S01.

## Live shutdown drain

The [historical shutdown map](q046-native-quiescence-shutdown-live-504c6fe1.json)
and [its replay manifest](q046-native-quiescence-shutdown-replay-504c6fe1.json)
capture source commit `504c6fe11e6fabbdf046a91eec3d0bac64819ce5`. It observes a
native TCP connection attempt before SIGTERM and a true live-deadline outcome.
That historical map records active-resource true and false outcomes, but its
upstream-socket and forwarder-monitor conditions are false-only. It does not
cover the later post-join settling pass and is not evidence for the current
source.

The [current-source shutdown map](q046-native-quiescence-shutdown-live.json)
and [raw-profile replay](q046-native-quiescence-shutdown-replay.json) bind to
source commit `dd88e4da3365e397f325056a4d05a59e3b4caacb` and one optimized,
Rust 1.99.1, daemon-only condition-instrumented binary. The probe observes
`tcp_connecting=1` before SIGTERM and zero native owners in the final report.

LLVM maps six condition sites in `settle_monitored_resources`. The general
resolver-work and upstream-socket checks each record `1 true / 2 false`; the
combined native-work term records `1 / 2`. The forwarder term is false-only in
this native-socket probe (`0 / 2`), and the settling deadline records `1 / 0`.
The upstream-socket true outcome is observed while the connection attempt is
active. These are branch observations; they do not earn MC/DC credit or
establish an overall coverage percentage.

The build receipt binds the release binary to the source, lockfile, compiler,
command, target, and compiler artifacts. Its package-scoped `cargo rustc` build targeting `tdnsd` maps daemon calls but does not instrument the
`tdns-resolver` dependency's three conditions inside
`NativeSocketSnapshot::quiescent`. A current export has no compiled branches
for those conditions; that is missing instrumentation, not a measured zero
outcome. The [native method source-scope record](q046-native-quiescence-native-scope.json)
is historical evidence from capture `2de1382` through candidate `1af5c938`.
It maps four owner profiles to one compiled `NativeSocketSnapshot::quiescent`
occurrence with the expected short-circuit counts. Its original instrumented
binary is no longer retained, and the capture omitted its Cargo flag
environment, so it does not qualify the current integrated daemon. The three
historical source-scoped candidate pairs remain unreviewed and receive no
MC/DC credit.

The current [integrated condition record](q046-native-quiescence-integrated.json)
was recaptured at `18816809` from a default-feature Linux x86-64 optimized
daemon build with schema-v2 LLVM condition instrumentation applied to every
compiled Rust crate. Five isolated profiles (four owner states and one held
TCP-connect shutdown probe) map to one `NativeSocketSnapshot::quiescent`
occurrence. Three candidate pairs vary one owner field while the other two
remain zero. The build record binds the exact Cargo command, Rust and Cargo
versions, `RUSTFLAGS`, `CARGO_TARGET_DIR`, effective `TMPDIR`, lockfile, binary
digest and build source root. Raw profiles and instrumented binary remain
under ignored `.reference/`. The current-source raw-profile replay passed and
rejected all nine negative controls. The verifier binds the condition-mapper
digest to the capture commit and compares each recorded compiled-function
count with the mapped LLVM count. LLVM emitted zero MC/DC records, so the three
pairs remain unreviewed candidates without coverage credit. The previous `0b2292b4`
record is [archived](q046-native-quiescence-integrated-0b2292b4.md). The clean
snapshot replay at `e525d833` passed against the previous verifier inputs. The
audited-input replay at `03c358bb` passed with `inputs=requalification_required`;
its [replay record](replay-q046-native-snapshot-03c358bb.json) identifies the
changed capture and verifier inputs. The campaign baseline advanced to
`03c358bb`. The clean snapshot replay at `17e4b2ae` and the later replay at
`445ea220` passed with `unchanged_inputs`; their [records](replay-q046-native-snapshot-17e4b2ae.json)
and [confirmation](replay-q046-native-snapshot-445ea220.json) report no
changed, uncommitted or missing inputs. After the current-source refresh, the
clean snapshot replay at `49a22dd5` passed with
`inputs=requalification_required`; its [record](replay-q046-native-snapshot-49a22dd5.json)
identifies the changed daemon source and integrated profile. The campaign
baseline has advanced to `49a22dd5`. The clean snapshot replay at `aad915c0`
passed with `unchanged_inputs`; its [confirmation record](replay-q046-native-snapshot-aad915c0.json)
reports no changed, uncommitted or missing inputs. Earlier path-mapping failures remain
preserved in the [first](replay-q046-native-snapshot-406853dd.json),
[second](replay-q046-native-snapshot-912ee5c3.json) and
[third](replay-q046-native-snapshot-462cbe79.json) records. Other resource
owners, configurations, independent review and S01 acceptance remain open.
## Explicit-forwarder shutdown and deadline expiry

The [current supplemental release capture](q046-native-quiescence-forwarder-shutdown-current.json)
and [raw-profile replay](q046-native-quiescence-forwarder-shutdown-current-replay.json)
use two separate daemon processes with the same isolated explicit UDP-forwarder
configuration. With no request, the compiled forwarder condition is false in
both settling passes. With one synthetic query held by a loopback peer, it is
true for 73,644 evaluations of the same compiled occurrence. The held request
also records 73,642 true and two false deadline outcomes. The final forwarder
sample remains non-quiescent after the bounded wait, so this capture records
active work at shutdown without claiming that the work drained.

The idle and held cases form a candidate branch pair for the forwarder
condition. The deadline capture supplies its false outcome while forwarder
work is active. Both remain pending independent review and receive no MC/DC
credit. The report and replay use source commit
`dd88e4da3365e397f325056a4d05a59e3b4caacb`, the same optimized binary, and
distinct daemon processes. The [offline Q046 verifier](../../tools/reference/verify_q046_quiescence_record.py)
checks provenance and evidence limits; raw-profile replay regenerates LLVM
exports from ignored profiles.

```sh
outer_namespace=$(readlink /proc/self/ns/net)
unshare -Urn python3 -B tools/decision-coverage/q046_forwarder_shutdown.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-forwarder-shutdown-dd88e4da/profiles \
  --output evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-current.json \
  --build-receipt .reference/q046-shutdown-live-dd88e4da/build-receipt.json \
  --outer-namespace "$outer_namespace"
python3 -B tools/decision-coverage/q046_forwarder_shutdown.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-forwarder-shutdown-dd88e4da/profiles \
  --output evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-current-replay.json \
  --replay evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-current.json
```

The prior configured-route pair at `7a4cb808` and DNSCrypt pair at `9849ac02`
are historical because `crates/tdnsd/src/main.rs` changed in shutdown-drain
commits `504c6fe1` and `43505a77`. At that stage, the route pair was refreshed
at `b28217e9` and the DNSCrypt pair at `eed03bdb`; both passed their
then-current source verifiers. The later selected pairs are listed at the top
of this record. These refreshes do not requalify the separate native-socket condition map,
complete critical decision coverage, or close independent review and S01
acceptance.

Existing shutdown regressions separately exercise native DoT and DoH/2 stream
ownership, managed DoT/DoH/2/DoQ pool shutdown, and an unfinished shared
forwarder worker. They remain functional lifecycle checks; they do not earn
MC/DC credit for this daemon-only compiled map.

To reproduce the build, capture and actual raw-profile replay on a clean
committed runtime, use an isolated target directory with sufficient storage:

```sh
export CARGO_TARGET_DIR="$XDG_RUNTIME_DIR/q046-shutdown-live-target"
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-shutdown-live-final/profiles \
  --build-shutdown \
  --build-receipt .reference/q046-shutdown-live-final/build-receipt.json
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-shutdown-live-final/profiles \
  --shutdown-capture --build-receipt .reference/q046-shutdown-live-final/build-receipt.json \
  --output evidence/material-improvements/q046-native-quiescence-shutdown-live.json
python3 -B tools/decision-coverage/q046_native_quiescence_release.py \
  --binary "$CARGO_TARGET_DIR/release/tdnsd" \
  --profile-dir .reference/q046-shutdown-live-final/profiles \
  --shutdown-replay evidence/material-improvements/q046-native-quiescence-shutdown-live.json \
  --output evidence/material-improvements/q046-native-quiescence-shutdown-replay.json
```

## Current-source input boundary

The [source scope](../../tools/reference/q046_source_scope.py) separates
inputs used to collect observations from inputs used to replay them.

**Capture inputs** must match the capture commit and the working tree. They
include the build manifests, lockfile, toolchain, Q046's report owners and
exercised routes, the Hickory UDP, Recursor, ordinary Resolver, RRset and MTL cache owners, the capture
script, the Q046 integration test and its peer. The [Rust observer](../../crates/tdnsd/tests/q046_resource_comparison.rs)
embeds `original-resource-input.json` and records its SHA-256 in each report,
so changing this fixture requires a fresh pair.

**Replay inputs** must match `HEAD` byte for byte. They include
`committed_sources.py`, `compare_policy_lists.py`, `q046_source_scope.py`,
`rust_source_projection.py`, `verify_q046_current.py`, both resource
comparators (`compare_original_resource_reporting.py` and
`compare_q046_resource_reporting.py`) and the original
[`observations.json`](original-resource-reporting/observations.json) and
[`comparison.json`](original-resource-reporting/comparison.json). Changes to
these files require offline replay. The verifier applies the current source
policy, rebuilds the comparison with rejection controls and checks the result
and both candidate reports against the retained files. Reuse requires a
successful replay.

The recorded `candidate_source_commit` is capture provenance, not a whole-tree
freshness digest. The verifier compares only the listed files and their
explicit projections. In particular, S05 cache and multi-target cap regressions
in `crates/tdns-resolver/src/pool/tests.rs` and
`crates/tdns-resolver/tests/multi_target.rs` are outside the Q046 workload and
do not reopen its pair; `crates/tdns-resolver/src/pool.rs` remains in scope as
the measured resource owner.

The schema-7 capture at `4bd0c3b0` builds `tdnsd` with its default features.
The checker pins the daemon manifest and capture script before omitting
directly DNSCrypt-gated functions, `Listener` methods and simple bindings in
the reviewed `run` contexts. A different build recipe keeps those items in
scope.

The [observer’s `Daemon::sample`](../../crates/tdnsd/tests/q046_resource_comparison.rs)
discards `dnscrypt_state_ownership unavailable=true reason=feature_disabled`
before comparison. The checker recognizes that exact helper and both calls
together, with the reviewed observer, running and shutdown arguments, and
the shutdown stderr lock held across the two writes. The
[regressions](../../tools/reference/test_verify_q046_current.py) check that
the comparator rejects an unexpected captured record and that a change to
the filter, helper, lock or measured fields still invalidates reuse. The pair
does not measure DNSCrypt ownership or qualify the extra diagnostic.

Adding a separate top-level `#[cfg(test)] mod cap_checks { ... }` or
`#[cfg(test)] mod cap_checks;` to a runtime owner also preserves the pair.
The scope checker recognizes these additions at the start of the file or
after a complete item ending in `;` or `}`. It checks balanced delimiters and
keeps the existing inventory of required modules in order. A module inside
a macro, after an outer attribute, or behind a gate that can select production
code stays in the fingerprint. The Q046 integration test and its peer are
capture inputs even when their code uses `#[cfg(test)]`.

Two S05 edits independently caused false recapture requests on `19930949`.
Adding a standalone counter saturation test to `counters.rs` and changing
the native expiry scan from 16 to 32 candidates in `pool.rs` each made
`verify_q046_current.py` reject the corresponding worktree input.
The [source regressions](../../tools/reference/test_verify_q046_current.py)
exercise both edits before and after a Git commit.

The checker now omits additional top-level `#[test] fn name() { ... }`
items in runtime owners, optionally preceded by `#[cfg(test)]`. The same
syntax in observers, macros or nested modules remains visible. Existing
reviewed items still require their original gates and contexts.

On `5dc8f5d0`, adding a private counter fixture and an asynchronous unit test
to `counters.rs` triggered a false recapture request. Both functions start
with `#[cfg(test)]`. The [capture command](../../tools/reference/capture_q046_candidate_resource.sh)
builds the resolver as a library for the Q046 integration test, so Rust
excludes those functions. The [scope checker](../../tools/reference/q046_source_scope.py)
recognizes only directly gated, private, top-level functions with no
arguments and either no return annotation or a single named return type.
It permits `async fn` and `#[tokio::test] async fn` after the gate.
The [regressions](../../tools/reference/test_verify_q046_current.py) check
working-tree and committed additions. A Tokio attribute alone, an alternate
gate, a changed counter or a missing required module still prevents reuse.

For `S01-RESOURCE-001`, the native observer configures four cache entries
and the comparator checks that limit on each sample. In
[`State::make_room`](../../crates/tdns-resolver/src/pool.rs), the expiry
scan clamps its upper bound to the current queue length before inspecting
entries. A decimal bound of at least four therefore covers the same entries
in this schedule. Only that literal is normalized, with the reviewed
observer profile, method, loop and clamp present. A smaller bound, an
unrecognized profile or a change to the eviction logic, counters or resource
report still invalidates reuse. Q046 does not qualify S05 eviction behavior
under larger-cache pressure. The retained pair keeps its original source
commit and review status.

The [native pool](../../crates/tdns-resolver/src/pool.rs) also clamps the
failure cache limit in `State::remember_failure` and `ResourceMonitor::snapshot`.
Both `bb7b3d53` captures report four entries as the limit. Changing both
upper bounds from 1,024 to 2,048 previously reopened the pair at `6e772bdb`.
The [regression](../../tools/reference/test_verify_q046_current.py) allows
matching decimal bounds of at least four only with the reviewed observer,
default build recipe and projected pool implementation. A one-sided edit,
a smaller bound or a change to eviction or reporting still requires replay
against fresh captures.

For the explicit forwarder, the [Q046 observer](../../crates/tdnsd/tests/q046_resource_comparison.rs)
sets a four-entry cache limit and the comparator checks it in the reports.
The [MI-028 cache](../../crates/tdns-cache/src/lib.rs) promotes a scope vector
when insertion reaches the threshold. A threshold of four can therefore
affect this profile. Values above four keep admission, lookup and removal on
the linear path. The [scope check](../../tools/reference/q046_source_scope.py)
normalizes only that integer and requires the reviewed default build recipe,
observer and projected cache implementation from `96fc4a13` with its original
threshold of 16. The change from the earlier linear implementation still
requires a fresh pair because it changed the executed admission and lookup
code. The [regression](../../tools/reference/test_verify_q046_current.py)
checks thresholds zero through five and 32, profile changes and runtime edits.

The recorded Q046 schedule uses one configured target and does not enable
adaptive target health. Accordingly, unrelated health and multi-target tests
are outside this resource-counter comparison. The Rust projection removes
comments and normalizes whitespace. In the two shared route files it also
omits the tagged multi-target cap and error-only rejection regions after
checking the marker names and counts.

The current implementation emits `hickory_cache_ownership version=2` for
iterative Recursors and ordinary Hickory Resolvers. It reports approximate
positive and validated response-cache entries, RRset validation-cache entries,
MTL ladder entries and charged bytes, name-server pools and cached connections.
Busy owner registries and cache locks report `unavailable`. Counts and charged
bytes describe residency, not RSS, sockets, or distinct upstream endpoints.
The original resource report exposes no matching internal cache gauges, so
these remain candidate-only observations.

### Unsigned daemon schedule at `dab34453`

For `S01-RESOURCE-001`, the [scope checker](../../tools/reference/q046_source_scope.py)
requires the reviewed default build recipe, the normalized [observer](../../crates/tdnsd/tests/q046_resource_comparison.rs#L112-L194)
and the captured file hashes in `_UNSIGNED_ROUTES`. These pins establish which
code the observer can call. The checker still compares every current capture
input with the recorded source and the working tree.

- The observer starts every daemon with `--admin-listen`. The [CLI dispatch](../../crates/tdnsd/src/main.rs#L500-L540)
  calls `authority_command` only for an initial `authority` argument. The
  offline preview and approval body cannot run. Dispatch, argument parsing,
  shared error helpers and startup remain in scope.
- Explicit UDP uses `--upstream-udp`. Explicit DoT sets `dnssecValidation` to
  false. The [config importer](../../crates/tdns-config/src/forwarding.rs#L246)
  and [policy builder](../../crates/tdns-policy/src/forwarding/config.rs#L46)
  carry this flag into the selected target. Both [route setup](../../crates/tdnsd/src/forwarding.rs#L97)
  and [peer selection](../../crates/tdnsd/src/dns.rs#L485-L500) reject validating
  targets. The [base forwarder](../../crates/tdnsd/src/dns.rs#L691-L719) uses
  [direct UDP or TLS peers](../../crates/tdns-resolver/src/lib.rs#L964-L1004).
  TLS certificate verification remains active.
- Native UDP, DoT and iterative targets all set `validate` to false.
  [View setup](../../crates/tdns-resolver/src/config.rs#L363-L377) builds the
  default backend. [Native lookup](../../crates/tdns-resolver/src/native.rs#L175-L195)
  selects that index in the [backend pool](../../crates/tdns-resolver/src/pool.rs#L1113-L1161).
  The [backend](../../crates/tdns-resolver/src/backend.rs#L758-L895) passes
  `ValidationDisabled` to the [Recursor](../../vendor/hickory-resolver/src/recursor/mod.rs#L234-L239)
  or sets the [Resolver](../../vendor/hickory-resolver/src/resolver.rs#L646-L655)
  to use the retry client. Neither path constructs the validating handle
  that [calls the proof routines](../../vendor/hickory-net/src/dnssec/mod.rs#L1665).

The checker requires one top-level command, six methods on
`DnssecDnsHandle<H>` and eight top-level proof helpers, each exactly once in
its original context. It omits only their bodies, preserving signatures,
balanced delimiters and surrounding code. Bodies with attributes, item
declarations or macro invocations outside the reviewed local-expression
allowlist stay in scope. Cache constructors, occupancy and ladder snapshots,
socket owners and report writers stay bound. A different capture profile
keeps all 15 bodies.

The [regressions](../../tools/reference/test_verify_q046_current.py) mutate
each body, reject missing, duplicate and misplaced definitions, allow a
same-name helper inside an excluded test-only module, and check working-tree
and committed edits. They also reject unknown or qualified macros and changes
to the observer, validator selection or measured owners. Signed validation
and authority evidence keep their own replay requirements.

At candidate `7f64fe9ea9c743bb520e600302d27940f790458f`, the source-policy
suite passed all 28 tests and the current pair replay passed with 13 mapped
fields, two captures, 63 rejected candidate controls and 14 rejected original
controls. The [retained run record](q046-unsigned-scope-7f64fe9e/README.md)
binds both outputs to this candidate. This validates reuse of the unsigned
resource schedule; it does not close the independent review or S01 obligations.

## Historical schema-5 Hickory capture at `6786ae5a`

<a name="hickory-cache-capture-at-6786ae5a"></a>

The [schema-5 Q046 pair](q046-schema-5-6786ae5a/candidate-resource-comparison.json) retains two
Rust 1.99.1 Linux namespace captures. Its record measured Recursor response
caches, name-server pool and connection-cache occupancy. It did not capture
RRset validation-cache or MTL ladder residency, or ordinary Resolver owners.
Do not treat its schema-five report as evidence for those later fields.

That cache record is candidate-only; Technitium exposes no matching internal
cache gauge. Authenticated DS/DNSKEY reuse remains separately charged in the
native resource record. DNSCrypt, QUIC and other transport residency remain
unmeasured. Independent review, raw LLVM profile replay, the remaining
owner/condition inventory and S01 acceptance remain open.

The [Q046 capture](../../tools/reference/capture_q046_candidate_resource.sh)
builds the daemon and its dependencies without `cfg(test)`. Its
[hosted capture workflow](../../.github/workflows/q046-resource-capture.yml)
runs the same paired schedule in isolated Linux network namespaces, replays
the current-source verifier and uploads the capture reports, input manifest,
checksums and logs. Review the artifact's source and output digests before
committing refreshed candidate reports.
[inventory](../../tools/reference/q046_source_scope.py) covers 66 test-only
items in 48 runtime files. The checker omits the bodies of 44 inline modules,
eight helpers, two standalone `#[test]` functions and the block that flushes
pending tasks in Hickory's `ResponseCache::entry_count`. It also omits the
names inside one test-only Tokio time import and the wiring of ten external
unit test modules. Changing a test path or the reviewed Clippy allowance
therefore preserves the fingerprint.

The checker requires the reviewed gates, names, order and enclosing blocks.
It preserves the declarations of inline items and the surrounding production
code. Ten Hickory modules and three helpers use `cfg(all(test, ...))`, which
requires the test harness. The five `cfg(any(test, feature = "tokio"))`
items in Hickory's runtime can compile in production and remain in scope,
as does the `cfg(not(test))` import of the standard clock. Missing, duplicate
or malformed boundaries fail verification.
The integration test and its peer run during capture, so changes to their
executable code still require recapture. The [S04 policy checker](../../tools/reference/verify_policy_decisions.py)
shares only the [Rust lexer](../../tools/reference/rust_source_projection.py)
and whitespace normalization. It checks executable tokens inside those modules.

At `26a2b3ee`, adding an inline unit test to either shared S05 route file or
`native_sockets.rs` incorrectly invalidated the pair. All 21 additional
test-only edits to the real owner sources changed the `3bec03e0` fingerprint.
None changed the revised fingerprint. The
[scope regressions](../../tools/reference/test_verify_q046_current.py)
exercise all 61 items, production edits on both sides of a test item and a
worktree revert that masks a committed owner change. All 38 Q046 tests and
three S04 source checks passed. The verifier reused both `7581a177`
captures, retaining 13 field mappings and rejecting all 43
candidate and 14 original controls. Independent review and S01 remain open.

The cache-scan boundary tests at `5ca9deca` and multi-target cap regressions at
`69e3c9d2` changed only the two excluded test files. The Q046 pair still passes
its scoped verifier on `aae20e43`. The
[`test_unrelated_health_and_cap_edits_do_not_stale_after_commit` regression](../../tools/reference/test_verify_q046_current.py)
advances a fixture's full Git tree after cap-only edits before checking that
the captured Q046 inputs remain fresh.

This boundary describes the one-target resource observations in Q046. It does
not qualify multi-target behavior, close the remaining ownership gaps, or
replace independent review.

## Historical capture at `2254d3c6`

<a name="current-capture-at-2254d3c6"></a>

This schema-4 pair binds two isolated Rust 1.99.1 captures to
`2254d3c60c6ce16c9a50c41b43dafe9b88799bd3`. Both candidate runs used daemon
SHA-256 `7c55588f87c1efba1f49219a4d0ce1aef570d50c23d7454c3dae9e4ed7abcd31`
and distinct network namespaces `net:[4026532768]` and `net:[4026532658]`.
The iterative lifecycle retains the 10,000 ms resolver and listener deadlines,
holds the terminal flight for 3,200 ms, and matches the original rejoin wire.

The scoped [current-source verifier](../../tools/reference/verify_q046_current.py)
passes with 13 mapped fields, 42 native-owner checkpoints, 43 candidate and
14 original negative controls rejected. The paired capture script ran the
Q046 lifecycle test twice; the verifier and comparator regression suite passed
all 24 tests. Independent review remains pending. Original production defaults,
equivalent original socket-owner gauges, the remaining transport/cache owners,
decision coverage and S01 acceptance remain open.

## Historical capture at `fe9cc279`

<a name="current-capture-at-fe9cc279"></a>

The schema-4 pair contains two isolated captures at
`fe9cc279f83ccf99614829983c29434b2e86c685`, using Rust 1.99.1 and separate
network namespaces. The [Q046 verifier](../../tools/reference/verify_q046_current.py)
passes against the committed pair: all 13 mapped fields match, 42 native-owner
checkpoints are checked, and 43 candidate plus 14 original negative controls
are rejected.

Both captures measured one native UDP socket while a flight was held, zero
after release, one after rejoin and zero after shutdown. Native DoT, TCP
streams and pending TCP connects measured zero in the exercised schedules.
Other transports remain explicitly unavailable. The original does not expose
equivalent owner telemetry, so this evidence supports the Rust ownership
observation only; it does not establish parity or physical descriptor totals.
The full registry freshness check still marks 28 of 29 campaigns for
requalification and one unchanged. No full current-source campaign replay is
recorded.

## Previous capture at `9b8eed2e`

The previous schema-4 pair was
recaptured after the MI-067 mask-safety correction and remote/dev evidence
reconciliation. Both isolated Rust 1.99.1 captures bind to
`9b8eed2ef896d4eb7ba1dcda2b283bb16185418d`; both used daemon SHA-256
`02e4d9873a15ba0a75d76d7567c40722da3bf8a8a1041ad2f5981abd99692a2f`.
The iterative lifecycle sets the resolver client and DNS listener deadlines
to the pinned original's observed 10,000 ms window, holds the terminal flight
for 3,200 ms, matches the original rejoin wire, and observes no post-release
or warm-hit peer work.

The pair had 13 mapped fields, 42 native-owner checkpoints, and 43 candidate
plus 14 original negative controls rejected. Its source binding is superseded
by the scoped current pair at `2254d3c6`; the bootstrap and warm-read limits
recorded here remain open.

## Historical capture at `6cc28344`

<a name="current-capture-at-6cc28344"></a>

The historical schema-4 pair was
replayed after the shared-waiter response-margin change. Both fresh
captures use Rust 1.99.1 in separate network namespaces and bind to
`6cc283447127ea5260a43e8682a8f5dde43d3a25`. The iterative lifecycle sets both
the resolver client limit and DNS listener request timeout to 10,000 ms,
matching the pinned original's recorded client window. It holds the terminal
flight for 3,200 ms before release, receives the same UDP reply as the
original, and performs no post-release or warm-hit peer work.

The candidate defaults are `client_ms=10,000`, `worker_ms=12,000`, and a
10,000 ms DNS listener request timeout. The original listener and resolver
defaults were not captured, so this does not establish production
default-value parity.

The [current-source verifier](../../tools/reference/verify_q046_current.py)
passes with 13 mapped fields, 42 native-owner checkpoints, 43 candidate
negative controls and 14 original negative controls. The five candidate
bootstrap queries differ from the original's one and remain candidate-only;
the warm iterative read also remains candidate-only. The report therefore
closes the timeout qualification gap without claiming equivalent bootstrap
work or completing Q046 ownership.

The focused Q046 lifecycle and resolver limit tests passed. At reconciled
merge `c804cb28`, the locked Rust 1.99.1 workspace suite also passed with
`python3 -B tools/run_workspace_tests.py --workspace --no-fail-fast` (exit
code 0). This superseded the earlier link failure caused by the shared
filesystem having only 583 MiB free; clearing generated Cargo artifacts
recovered 37.3 GiB.

The later MI-067 mask-safety correction changes `crates/tdns-resolver` and
`crates/tdnsd`, so this pair is valid only for its recorded `6cc28344` source.
The scoped current pair at `2254d3c6` supersedes its source binding.

## Open qualification

### Hosted suite follow-up

The [runtime job at `3d4a32fd`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52451926974/job/162259885552)
passed the locked workspace build and all-target Clippy, then failed three
`transport_counters` tests. Their sequential report readers still expected
`forwarder_resource_budget` immediately after `native_resource_budget`.
The daemon correctly emitted the new `native_socket_ownership` record there.
The affected cases were the absent-native report, native shared-work report
and native plain-retry-miss report. The integration binary finished with
four passes and three failures; later workflow steps were skipped.

The corrected [readers](../../crates/tdnsd/tests/transport_counters.rs)
consume and validate that record. They require the exact unavailable marker
without native mode. The one-worker UDP fixture permits at most one socket,
requires zero TCP streams and pending TCP connections, checks the reported
quiescence against UDP ownership, and requires zero UDP sockets at shutdown.
All seven integration tests passed with locked offline Rust 1.99.1, two
build jobs, incremental compilation disabled and dev debug information zero.
The corrected test source SHA-256 is
`ff6dff82441929ece14dd5e68ffad99841fb09dd69497f698e85c646ee0f1a09`.
This focused correction does not establish a successful full workspace run.
Targeted Clippy also passed with warnings denied. Two fresh Q046 captures at
`fe9cc279` passed in separate network namespaces, retained all 13 original
field mappings across 42 checkpoints per capture, and rejected all 43
candidate and 14 original controls. The current-source verifier reproduced
the committed comparison. The daemon executable digest remained unchanged
because the correction only changed integration tests.

The separate [resolver trial at `3d4a32fd`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52451927050)
passed every step, including default, encrypted and validation profiles,
signed and PQ daemon replays, source binding and unsolicited iterative ECS
rejection. The DoT reuse, route fairness/health and scoped-denial workflows
also passed. The integrated evidence job rejected the older forwarder
runtime snapshot. The [DNSCrypt refresh](../dnscrypt/SOURCE-REFRESH-4C12875B.md)
subsequently reproduced both release reports with current inputs.

The [next hosted runtime job at `fe9cc279`](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52453155604/job/162263878427)
passed the complete locked default-feature workspace suite: 1,202 tests
passed, zero failed and 16 remained ignored across 98 test groups, including
doctests. It also passed the workspace build, all-target Clippy,
administration deadlines, configuration headers and feed-status restart
checks. The later destination-counter step rejected a stale standalone
lockfile before compilation. Its [lock reconciliation and two isolated
handler-counter replays](CI-VERIFY-FE9CC279.md) passed locally; subsequent
workflow steps still need to run.

The implementation does not close Q046 or S01. Original iterative timeout
parity, the remaining unmeasured owners, later workflow checks, performance
qualification and independent review remain open. The earlier local full
workspace attempt exhausted build storage; the hosted suite above supplies
default-feature workspace test evidence at `fe9cc279`.

The three conditions in `NativeSocketSnapshot::quiescent` and their added
shutdown use need mapping to actual compiled occurrences in each declared
configuration. Their functional truth cases are not measured or independently
accepted MC/DC pairs. The S01 resource decision area retains that obligation.
Existing campaign and structural reports keep their recorded source scope;
this runtime change requires affected campaigns to be requalified.

## Deadline-fixture reconciliation at `c2b04fd5`

Two new isolated Rust 1.99.1 captures follow the explicit fixture deadlines
merged at `c2c355bd`. The current-source verifier passes with 13 mapped
fields, 43 candidate and 14 original rejection controls. All 19 comparator
regressions pass. The [deadline follow-up](DEADLINE-DEFAULTS-F78DAC80.md)
records configured-window compatibility and the original worker-lifetime
and exact-expiry evidence gaps. Native ownership remains candidate-only;
independent review, broader owner accounting and S01 acceptance stay open.
