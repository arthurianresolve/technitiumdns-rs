# Q046 ownership follow-up

## Configured routes and DNSCrypt after ordered persistence at `d032896c`

The [new configured-route pair](q046-configured-d032896c/README.md) matches
13 original fields and checks 25 candidate-only mappings across 84 samples in
twelve observed daemon processes. It rejects 63 candidate controls and retains
14 original controls. The original expectations remain unchanged. The new
persistence source file is now bound by the guard; a diagnostic proves the old
missing input would have missed the ordered-route implementation change.

The first refresh at `c4799e07` and the former `bb7b3d53` registration remain
frozen separately. Historical equivalence tests use their reviewed `dab34453`
source and recipe, while a new test confirms the modern recipe cannot activate
those old exceptions. The strict current verifier passes with exact fresh inputs.
The [DNSCrypt pair](dnscrypt-ownership-v2/README.md) was also rebuilt and repeated
on `d032896c`; its prior `f61434e2` artifacts retain archive scope. Q046 advances
to revision 29 and remains open for other ownership/residency scopes, structural
coverage, original counterparts where unavailable and independent review.

## DNSCrypt payload and listener observations at `f61434e2`

The [new DNSCrypt lifecycle pair](dnscrypt-ownership-v2/README.md) records
fourteen samples from two fresh daemons in independent loopback-only namespaces.
It follows certificate replacement while an encrypted reply remains held,
distinguishes evicted shared-key payload from cache indexes, then verifies reply
completion and shutdown. Process-owned kernel inodes attribute both listener
sockets at every running checkpoint. The pre-persistence pair at `f743a539`
retains its own recorded scope. The strict current verifier and its rejection
tests preserve both pairs without a source waiver.

These are candidate-only observations. Original DNSCrypt counter counterparts,
broader transport and heap residency, MC/DC and independent review remain open.
The separate configured-route comparison rejects the MI-039 `Cargo.lock` change
and requires new observations; the DNSCrypt pair does not replace that scope.
Q046 advances to revision 28 and remains open.

## Body-repair source requalification and further pair at `23cf44db`

The [new pair](q046-23cf44db/README.md) repeats all 42 samples per capture with
13 original mappings, 25 candidate-only fields, 63 candidate and 14 original
controls. The previous manifest-source refusal remains recorded. A concurrent
`dev` update supplied the current `bb7b3d53` pair; that registration is retained,
while the additional source-bound pair and former `dab34453` pair remain
separate. Current-source verification passes. All four fresh captures agree on
the documented lifecycle/owner projection, excluding their source/executable
identities and retaining existing bounds for variable observations. Independent
review, other ownership scopes, decision coverage and S01 acceptance remain open.

## Candidate refresh after DoH body diagnostics at `d6285f09`

The new resolver/backend error classification made the retained `7581a177`
pair stale. Its three reports are [archived](q046-before-d6285f09/README.md).
Two fresh locked offline Rust 1.99.1 captures match the retained original
observations across all 13 mapped fields, including configured UDP/DoT,
iterative rejoin, silent warm reads and same-stream DoT reuse. The comparator
rejects 43 candidate and 14 original controls. [Qualification](../s05/doh-body-diagnostics-d6285f09.json)
retains the initial freshness rejection and corrected run. Q046 revision 23,
independent owner-accounting review, remaining owners, MC/DC and S01 acceptance
remain open. This rerun does not add original DoH resource counterparts.

The [native socket ownership extension](Q046-NATIVE-SOCKETS.md) records the
current schema-4 pair at `2254d3c6`: 13 original field mappings, 42 native-owner
checkpoints, 43 candidate and 14 original controls. Its verifier passes at
`5013cc87`. Both iterative resolver
and DNS listener deadlines match the pinned original's 10,000 ms window; the
held flight is released after 3,200 ms and the rejoin reply matches. Candidate
bootstrap work and warm-read observations remain separate from original
parity. Remaining transports, internal Hickory caches, MC/DC and independent
review remain open.


The [warning-free iterative replay](Q046-WARNING-FREE-REPLAY.md) records the
earlier pair at `47a34919`: 13 field mappings, 34 candidate rejection controls
and 14 original controls. The [descriptor and namespace correction](Q046-DESCRIPTOR-AVAILABILITY.md)
retains its earlier `c43e137d` scope. Earlier observations below retain their
recorded revisions. Independent review remains open.

## Iterative path qualification at `dc200fcf`

The [schema-3 comparison at this revision](https://github.com/arthurianresolve/technitiumdns-rs/blob/98056dac386e20ba43defad6cbceec1c1f5bf080/evidence/material-improvements/candidate-resource-comparison.json) added an
isolated native iterative replay to the existing configured UDP, DoT and
deadline schedules. Two fresh network namespaces ran the same locked Rust
1.99.1 candidate at `dc200fcf8a95aafeb5919ddf83030ae47a3c6277`. Each candidate
followed the exact minimized NS sequence `com.`, `example.com.`,
`fixture.example.com.`, `resource.fixture.example.com.` and
`native.resource.fixture.example.com.` before holding the terminal A exchange.
Both captures matched the original iterative rejoin wire, retained the flight
while the two TCP clients had disconnected, served the UDP rejoin from the
held answer, and had no additional peer requests after release or on the
candidate-only warm hit. The warm reply carried TTL 59. All 31 candidate and
14 pinned-original negative controls were rejected.

This replay does not establish full iterative parity. The pinned original used
a 10,000 ms client deadline; current native configuration caps the candidate
at 2,900 ms. The candidate's five minimized NS requests and six total pre-
release peer requests are reported as its own observations, not compared as
equal query counts to the original's bootstrap and A requests. The original
iterative schedule did not measure a warm read. The candidate's sampled
waiters remain at two after TCP disconnect and rise to three on UDP rejoin;
this candidate-only ownership is visible in the report. Independent review,
unmeasured Hickory/default-pool owners, decision coverage and S01 acceptance
remain open.

The [VM108 mixed-TTL cache replay](../s15/vm108-cache-a7330b6f/README.md)
remains S15/Q042 pressure evidence. It measured zero candidate hot refetches
but also higher CPU and observed memory high-water values in the paired runs.
That workload does not use this iterative schedule or attribute Q046's
unmeasured upstream owners.

## Archived configured-route replay at `6aea7979`

The [new comparison](candidate-resource-comparison.json) binds two locked,
offline Rust 1.99.1 release runs to `6aea79796499bc476b9d195facf7ccd84a0ea36c`.
Both used daemon SHA-256
`09d9f2770fbd7286e88285682a5c93c7ba6e779e3c3ecc8111b1c73d0335a01b`.
The configured UDP, DoT and deadline schedules matched all 13 mapped
fields from the retained original. All 27 candidate and 14 original
controls were rejected. Independent review, iterative parity, attribution
of unmeasured owners, decision coverage and S01 acceptance remain open.

The [descriptor reporter](../../crates/tdnsd/src/main.rs#L1165-L1187)
emits `unavailable` for both counts and `sampler_fd_included` when
sampling fails. A successful Linux sample includes the sampler's directory
descriptor. The [two Rust tests](../../crates/tdnsd/src/main.rs#L1495-L1523)
passed for the output format and open socket count. These samples are
process-wide and fall outside the paired fields.

## Archived candidate replay at `30c89937`

Two locked Rust 1.99.1 test runs repeated configured UDP and DoT routes,
deadline rejoin, retained work, warm replies and same-stream reuse. The
[archived comparison](q046-30c89937/candidate-resource-comparison.json) binds both captures to
`30c89937d84561ac3f144023f2e3df837ae177a6` and the test daemon SHA-256
`7cfbf76a0abb6ad23ffaf4d22259e0d5de44722da520c99182c027ee93149cc0`.
All 13 mapped fields matched the retained original observations. The
comparator rejected 27 candidate and 14 original controls. Best-effort
process descriptor totals remain outside the paired fields and do not
attribute ownership or establish a budget. Independent review, iterative
parity, unmeasured resource owners, decision coverage and S01 acceptance
remain open.

The shared `/dev/shm` filesystem filled during the first default-linker build.
Both recorded runs then used the same locked test profile with debug symbols
and incremental compilation disabled, and `lld` selected for linking. The
profile remained unoptimized; the report daemon digest binds the resulting
executable.

## Archived candidate replay at `a286832d`

The [archived pair](q046-a286832d/README.md) preserves the prior two captures
and comparison for `a286832d02ca7eb02c30614787ef08220d3d475e`.

## Archived candidate replay at `e0250dfb`

The [admission documentation replay](q046-e0250dfb/candidate-resource-comparison.json)
also matched the 13 mapped fields in two locked test runs and rejected
the same 41 controls. The original measurements came from `68857437`.

## Archived candidate replay at `0d270f58`

The [descriptor reporting comparison](q046-0d270f58/candidate-resource-comparison.json)
records the first pair with process-wide descriptor samples.

Two locked Rust 1.99.1 candidate captures at
`0d270f580b3018455ae187adf1b17adbcb03e486` matched all 13 mapped fields
against the retained pinned-original observations. The runs covered native
and explicit UDP and DoT routes, deadline rejoin, retained work, warm replies
and same-stream DoT reuse. The test daemon SHA-256 was
`75c4aa9e4e6d4292d2a0afd18df6726563231e9f63d7b8c7fa7ff9601c2ba342`. The
comparator rejected 27 candidate and 14 original controls. Linux reports add
best-effort process FD/socket totals, include the sampler's `/proc/self/fd` directory FD in `open_fds`, and do not
attribute ownership or establish a budget; these totals are outside the
paired field map. Independent review, remaining resource owners, decision
coverage and S01 acceptance remain open.

## Archived candidate replay at `e3326582`

After the [UDP admission correction](../s15/UDP-ADMISSION-RECHECK.md),
two locked offline Rust 1.99.1 release captures at
`e33265826e5b08bd3291e92888f517bb3dde659f` matched all 13 mapped
fields in the [paired comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/b2bc163b/evidence/material-improvements/candidate-resource-comparison.json).
The native and explicit UDP/DoT checks covered deadline rejoin, retained
work, warm replies and same-stream reuse. The test daemon SHA-256 was
`9cf1307e34018658025b395f2d2bda3fef442d7ec951c78b36fe574d9df778e5`.
The offline verifier rejected 25 candidate and 14 original controls.
Independent review, owner accounting, decision coverage and S01 acceptance
remain open.

## Archived candidate replay at `1029825c`

The [two captures](q046-1029825c/candidate-resource-comparison.json) matched all 13
mapped fields against the retained original observations at `68857437`.
The locked Rust 1.99.1 daemon digest was
`a9fee2e9ef1cd34e05144aba95ccd0ee84882b8f8057cc3bc68a1edba58c6296`.
The [verifier](../../tools/reference/verify_q046_current.py) rejected 25
candidate and 14 original controls. This covers configured UDP, DoT and
deadline rejoin. Iterative parity, unmeasured resource owners and independent
review remain open.

## Archived candidate replay at `9600a22b`

After the forwarding reload refactor, two locked Rust 1.99.1
[captures](q046-9600a22b/candidate-resource-comparison.json) at
`9600a22b0ae1bb5d2d43c798d2ed5d74d901dac8` matched all 13 mapped
fields against the retained original observations. The tests covered native
and explicit UDP and DoT routes, including deadline rejoin, retained work,
warm replies and same-stream reuse. The daemon SHA-256 was
`dd89893699ef585f8f67075ea3628a3d36e4469394af4b6ef392cbcb64c550ee`.
The [offline verifier](../../tools/reference/verify_q046_current.py)
rejected 25 candidate and 14 original controls. Independent review, owner
accounting, decision coverage and S01 acceptance remain open.

## Archived candidate replay at `b40fd156`

The [candidate captures](q046-b40fd156/candidate-resource-comparison.json) bind two fresh
Rust runs to `b40fd156a2a64632cd6f793bed7991d082a54844`. The locked Rust
1.99.1 Q046 lifecycle regression passed twice across native and explicit
UDP/DoT routes and the deadline rejoin schedule. Both captures matched the
retained pinned-original observations on all 13 mapped fields. The comparator
rejected 25 candidate and 14 original-observation controls. The captured
daemon digest is `f4ee2b53fc2d431e161a1b08ba3fe257f9cb3e5146e0580722f39bee994e540b`.

This source also fixes native pool shutdown after a poisoned flight registry:
`Pool::drop` recovers the registry and aborts its recorded workers instead of
panicking again. The Q046 regression
[`q046_pool_drop_aborts_flights_after_state_poison`](../../crates/tdns-resolver/src/pool/tests.rs)
poisons the registry, drops the pool and verifies the worker is cancelled.
The focused test and the full resolver library unit suite passed with Rust
1.99.1. No pinned-original observation covers a poisoned Rust mutex; this is a
project-owned shutdown reliability check, not a compatibility claim.

The original captures remain bound to observer checkout
`6885743720174d169420d662dce85334cba6ae47` and the pinned Technitium server
and library builds below. This refresh requalifies configured routes on the
committed Rust candidate; it does not measure iterative parity or performance.
The offline [Q046 verifier](../../tools/reference/verify_q046_current.py)
rebuilds the comparison from committed candidate reports, checks original
observations and controls, and requires unchanged Q046 source inputs after the
recorded candidate commit. Independent review, unmeasured upstream owners,
condition-level coverage and S01 acceptance remain open.

## Archived candidate replay at `cfc275a1`

The [archived capture pair](q046-cfc275a1/README.md) records two reports from
`cfc275a1b9774c0da878093c3d6d6a13b3068235`. It matched the same 13 mapped
fields and rejected 25 candidate and 14 original-observation controls. Its
daemon digest was `f4ee2b53fc2d431e161a1b08ba3fe257f9cb3e5146e0580722f39bee994e540b`.
The `b40fd156` pair followed this run. This archive keeps the superseded report
digests and capture provenance without adding review or acceptance status.

## Archived candidate replay at `8bba0df4`

The [archived capture pair](q046-8bba0df4/README.md) records the superseded
candidate run at `8bba0df4541e20617d1c130a2b6d35b3242fc034`. It matched the
same 13 mapped fields and rejected the same 25 candidate and 14 original
controls. Its daemon digest was
`881bccdd6f3f6ef2cfe170b82126de63cae028c4818c4c9f8245866f63919c6c`. The
later `b40fd156` pair superseded this run. This archive preserves the older
capture provenance and grants no additional review or acceptance status.

## Previous candidate replay at `5e35e376`

The [candidate captures](candidate-resource-comparison.json) bind two fresh
Rust runs to `5e35e376adf8f07450b3757667c6e6db45c0e329`. The exact locked
Rust 1.99.1 Q046 lifecycle test passed twice, covering native and explicit
UDP/DoT routes and the deadline rejoin schedule. Both captures matched the
retained pinned-original observations on all 13 mapped fields. The comparator
rejected 25 candidate and 14 original-observation controls. The daemon digest
is `b9c34b4b59f559462c68cfabd63fa976b195fde58e630382373d82cb2aded7c9`.

The original captures remain bound to observer checkout
`6885743720174d169420d662dce85334cba6ae47` and the pinned Technitium server
and library builds below. This refresh requalifies the configured routes on
the committed Rust candidate; it does not measure iterative parity or performance.
The offline [Q046 verifier](../../tools/reference/verify_q046_current.py)
rebuilds the comparison from these committed candidate reports, checks the
original observations and controls, and requires unchanged Q046 source inputs
after the recorded candidate commit. Independent review, unmeasured upstream
owners, condition-level coverage and S01 acceptance remain open.

## Previous candidate replay at `e982e839`

The paired [candidate captures](candidate-resource-comparison.json) bind to
`e982e839e4d1c0cd008fa0c67187482d8cf921aa`. Two fresh Rust processes used the
same daemon digest and locked workspace inputs. Each sampled 35 checkpoints
across native UDP/DoT, explicit-peer UDP/DoT and the deadline rejoin schedule.
Both runs matched the retained pinned-original observations on mapped reply,
peer-work, DoT-reuse and lifecycle fields. The comparator rejected 25 candidate
mutations and 14 original-observation mutations. This refresh supersedes the
candidate pair previously captured at `0b2a9628`.

The retained original captures still identify their observer checkout as
`6885743720174d169420d662dce85334cba6ae47` and the same pinned Technitium
server and library revisions below. That source identity describes the
development-only original observer and is separate from the current Rust
candidate revision. The comparator now requires a valid, identical source
commit across the two Rust captures while preserving both identities in the
comparison report. Three focused tests cover distinct original/candidate
revisions, candidate-pair mismatch and malformed candidate revisions.

At prior candidate `89345a58`, the runtime trees, workspace and lock files,
toolchain configuration, Q046 test and capture/comparison tools were
unchanged from capture producer `0b2a9628`. The later evidence commit
`2f9f0f7f` changes none of those inputs. The adaptive evidence verifier is
separate tooling. That pair was current for that runtime while retaining its
actual producer commit and daemon digest. The later pair below supersedes it
and does not close independent review, unmeasured-owner, coverage or acceptance
work.

On `89345a58`, the exact locked Q046 lifecycle regression passed again with
Rust 1.99.1 and offline dependencies. It exercised the native and explicit
UDP/DoT routes and deadline rejoin schedule in 20.93 seconds. The command was
:

```sh
CARGO_INCREMENTAL=0 cargo +1.99.1 test --locked --offline -p tdnsd \
  --test q046_resource_comparison \
  q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule \
  -- --exact --test-threads=1
```

This confirmed the runtime path at `89345a58`; the later captured pair below
supersedes those reports.

## Candidate runtime regression at `80a051d2`

After the S06 authority and ingress changes, the same locked Q046 lifecycle
regression passed on `80a051d2` with Rust 1.99.1 in 22.16 seconds:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd \
  --test q046_resource_comparison \
  q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule \
  -- --exact --test-threads=1
```

This focused run passed before the full capture below. An initial detached
worktree checkout failed because of insufficient filesystem space. The main
worktree's tracked Q046 inputs were then confirmed clean, and the project
capture script completed both fresh candidate runs and the original/candidate
control checks at `e982e839`.

## Previous pair capture at `e982e839`

The capture was reproduced with:

```sh
CARGO_NET_OFFLINE=true tools/reference/capture_q046_candidate_resource.sh
```

The comparator reported the configured UDP/DoT rejoin, warm replies,
same-stream DoT reuse and deadline outcomes matched in both trials, with 13
field mappings and 25 candidate plus 14 pinned-original controls rejected.
The reports bind Rust 1.99.1, Linux x86-64, daemon SHA-256
`d42231a84ab33c5b1c8e70a3b5da35182d625eb53a7c56fc488a3a478cb22c1c`, and
lockfile SHA-256 `779bcb0d1930b4ca1b4b22a321019c7febaada6fb35b3d797e8ec7f47c47d64a`.
The original iterative retry observation remains scoped to the pinned original
and does not establish parity for the Rust built-in retry path.

## Physical quiescence counter blocks

The earlier [48-process S03 attribution report](../s03/current-refresh-26504c2d/quiescence-copies.json)
keeps the native and explicit-forwarder physical counter vectors separate for
the optimized image it records. In that build, records `14198` and `20728`
were independently attributed to the explicit and native reporting paths. No
counters were merged or transferred. The report remains bound to its recorded
build and source; re-run the 48-process attribution against the latest
instrumented executable before assigning current-runtime per-copy evidence or
MC/DC credit. The duplicate records themselves do not indicate a production
code defect; they are separately emitted compiled copies.

This replay supports the configured UDP/DoT schedules only. Independent review,
the corrected iterative-repeat disposition, unavailable Hickory/default pool
owners, structural decision coverage and S01 acceptance remain open.

For `S01-RESOURCE-001`, [two Rust captures](candidate-resource-comparison.json)
and [two pinned originals](original-resource-reporting/README.md) at
`6885743720174d169420d662dce85334cba6ae47` cover 13 field mappings.
Both Rust paths use configured upstreams. The original built-in iterative
schedule has its own [retry accounting](original-resource-reporting/README.md#why-the-native-repeat-observation-changed).

Each Rust trial recorded 35 checkpoints and each original trial recorded 28.
All 20 available native samples per Rust trial reported zero plain retry
signature misses and zero plain retry TTL misses. These routes had no plain
retry. The [separate retry tests](../s05/retry-and-soa/README.md#plain-retry-misses)
exercise nonzero counts. The explicit routes report native state as unavailable.
The [earlier comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/6cfa1a150e7674e9427295615eada8ab8d42652c/evidence/material-improvements/candidate-resource-comparison.json)
retains its own capture identities.

## Disconnect and rejoin

Each [daemon test](../../crates/tdnsd/tests/q046_resource_comparison.rs)
starts a new daemon with a [controlled peer](../../crates/tdnsd/tests/support/q046_peer.rs).
The native resolver and explicit forwarder each ran the same UDP and DoT
schedules as the corresponding original configured server. Rejoin and warm replies on all four Rust routes
matched the corresponding original replies byte for byte. Each used one upstream query and zero additional queries on
release and warm lookup.

| Checkpoint | Original established TCP clients | Rust resolver waiters | Shared flights on each side |
|---|---:|---:|---:|
| Two TCP callers | 2 | 2 | 1 |
| First close, 100 ms later | 1 | 2 | 1 |
| Both closed, 1,750 ms later | 0 | 0 | 1 |
| UDP rejoin | 0 | 1 | 1 |
| Answer released | 0 | 0 | 0 |

The original observer counted established connections. Rust ingress can wait for
a handler after TCP closure. The Rust client deadlines are 1,200 ms and
both expired before the third caller joined. The flight and worker remained
owned even when there were no waiters. The observation establishes retention
and rejoin without implying immediate cancellation or identical waiter counts.

In the separate deadline schedule, both servers returned SERVFAIL and EDE 0
to the first caller, then identical survivor and rejoin replies from one
exchange. Rust's waiter sequence was 2, 1, 2, 0, 0 through shutdown. Only
Rust repeated this schedule warm. The original used iterative UDP and Rust
used configured UDP for this schedule.

## DoT scope

A warm cache hit alone cannot establish connection reuse. After sampling
the idle connection, both servers answered a second unique question over
the existing authenticated stream, with one accept and two peer questions.
The checker verifies the second reply wire. Rust rejects reconnects and
verifies peer closure on shutdown. Global and per-upstream reservations and
claims stayed at one while held and idle and fell to zero at shutdown. The
upstream registration can outlive a claim. Rust reported quiescence only
after release of managed ownership.

An early Rust DoT pilot returned SERVFAIL because the harness coupled TLS
trust to DNSSEC validation of an unsigned synthetic zone. Both fixtures
now disable DNSSEC for this schedule while retaining TLS trust and hostname
checks. The match covers this held request, reuse and response schedule.
The original forced idle maintenance and Rust shutdown checks exercise
different cleanup mechanisms. Retirement timing, process socket totals and
full iterative parity remain outside this comparison.

## Cached reply TTLs

In the pre-fix pilot, the original returned 59 and both Rust paths returned
60 after the 500 ms quiet window and a sample. Rust subtracted whole elapsed
seconds. The pinned [record getter](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecord.cs#L681-L698)
rounds remaining seconds to nearest with ties to even. The [wire helper](../../crates/tdns-wire/src/ttl.rs)
now applies that rule per record in native and explicit forwarding, including
cached validation results. At exactly 500 ms, 59.5 rounds to 60 and 58.5 to
58. Just beyond that boundary, 59.5 has fallen below the midpoint and rounds
to 59. Cache expiration, refresh, stale TTLs and signature deadlines remain
independent of this presentation rule.

Both paired runs returned TTL 60 on release and 59 warm. The comparator
rejects the previous 60-second warm result. [Boundary tests](../../crates/tdns-wire/tests/ttl.rs)
cover ties, neighboring instants, expiry and overflow. [Rebinding tests](../../crates/tdns-wire/tests/datagram.rs)
cover a live A or SOA that advertises zero before expiry. The change addresses
wire compatibility. These observations measure no latency or throughput gain.

## Ownership-site coverage

| Ownership check | Regression |
|---|---|
| Native shared flight through all-caller disconnect, rejoin, deadline expiry, release and shutdown | [`q046_resource_comparison.rs`](../../crates/tdnsd/tests/q046_resource_comparison.rs) |
| Explicit-peer shared work, caller disconnect/rejoin, cache reuse, serving reports and shutdown | [`transport_counters.rs`](../../crates/tdnsd/tests/transport_counters.rs) |
| Native answer/cache/failure state and explicit answer cache, failure cache, single-flight and multi-flight locks independently report unavailable without blocking; recovery restores quiescence | [`pool/tests.rs`](../../crates/tdns-resolver/src/pool/tests.rs), [`forwarder_resources.rs`](../../crates/tdns-resolver/src/forwarder_resources.rs) |
| Endpoint capacity with aggregate headroom; separate endpoint and aggregate saturation; cancelled waiters; aliases and cloned permits counted once | [`connection_pool/tests.rs`](../../crates/tdns-transport/src/connection_pool/tests.rs) |
| Busy or poisoned client admission and connection registries | [`admission/tests.rs`](../../crates/tdns-transport/src/admission/tests.rs), [`connection_pool/tests.rs`](../../crates/tdns-transport/src/connection_pool/tests.rs) |
| Explicit peer clones share sampled work; monitors do not retain encrypted pools; sampling preserves warm reuse | [`forwarder_resources.rs`](../../crates/tdns-resolver/src/forwarder_resources.rs), [`connection_pool.rs`](../../crates/tdnsd/tests/connection_pool.rs) |
| Idle managed DoT/DoH/DoQ ownership and QUIC draining ownership at shutdown | [`connection_pool.rs`](../../crates/tdnsd/tests/connection_pool.rs) |

The two compiled `ConnectionBudgetSnapshot::quiescent` copies are separately
attributed to explicit-forwarder and native-resolver reporting in the
[physical-copy record](../s03/current-refresh-68dc24e0/QUIESCENCE-COPIES.md).
They represent independent owners and must not be merged. This attribution
earns no accepted MC/DC pairs; it does not cover false predicate combinations.

The report keeps client admission separate, labels missing or busy samples as
unavailable, and identifies RSS as sampled with an unconfigured budget. The
native socket counters cover default Hickory TCP, DoT and DoH/2 stream
ownership only in the linked schedules. Internal Hickory cache residency,
unexercised default-pool lifetimes, other upstream socket owners and
process-wide physical socket totals remain unmeasured.

## Native shared-flight deviation disposition

The [disposition record](S01-RESOURCE-NATIVE-REPEAT-DISPOSITION.md) supersedes
only the proposed post-release extra-work exception. Both retained original
observations report no extra peer queries after release; the two current
candidate captures also report zero post-release queries. The candidate uses
five iterative bootstrap queries and a separate warm-read schedule, so its
total request counts and warm behavior do not establish original parity.
Independent review withdrew the extra-work exception while leaving Q046's
owner-coverage, deadline, transport, performance and MC/DC gaps open.

## Reproduction

From the clean producer revision, collect the reference first and the
candidate second. The fixture, observer, lockfile, binary and capture digests
are recorded in the reports. Both commands replace the local evidence files.

```sh
tools/reference/capture_original_resource_reporting.sh
tools/reference/capture_q046_candidate_resource.sh
```

For offline replay from the repository root, use the published reports.
The comparator validates both original trials, repeats the original controls
and compares each Rust run with its corresponding original.

```sh
base=evidence/material-improvements
out=$(mktemp -d)
python3 -B tools/reference/compare_q046_resource_reporting.py \
  "$base/candidate-resource-report-a.json" "$base/candidate-resource-report-b.json" \
  --original "$base/original-resource-reporting/observations.json" \
  --original-comparison "$base/original-resource-reporting/comparison.json" \
  --output-dir "$out" --controls
cmp "$base/candidate-resource-comparison.json" "$out/candidate-resource-comparison.json"
```

Each current candidate run samples 42 checkpoints and the replay rejects 43
candidate mutations and 14 original mutations. The [checkpoint](REQUALIFICATION-CHECKPOINT.md)
records the workspace checks. Independent review, unmeasured owners,
condition-level coverage and S01 acceptance remain open.
