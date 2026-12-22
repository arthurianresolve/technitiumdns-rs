# S04 functional acceptance addendum, revision 2

Codex reviewed the affected S04 assertions on 16 December 2026. This
implementation-side review retains the [original functional acceptance](EXIT.md)
for its recorded scope. It updates the H3 fixture identity and the Q022
retention checks. The original build, captures, differences and other
handoff items remain in their respective records. Release MC/DC is unmeasured.

## Fixture identity

The list below covers 22 inputs and 22 reference files in each revision.
Compute the digest from the repository root at each commit.

| Revision | SHA-256 of the filename and digest list |
| --- | --- |
| [Original S04 build](https://github.com/arthurianresolve/technitiumdns-rs/commit/f60080917b448574f5c9caf12f73466edf219f69) | `33e4c16e8859bfc3d0878c7fb6c9eae5ec27f5c4afb2f6a64a6c32857f29177e` |
| [H3 controls](https://github.com/arthurianresolve/technitiumdns-rs/commit/cebcee25ac0728d1fe7b155cd9b875971adacc14) and this replay | `6e37faa67f8f2174fae2be01981f7d2c852f86a83652a58e362c716317fcca1c` |

```sh
(export LC_ALL=C; sha256sum evidence/s04/*-inputs.json evidence/s04/*-reference.json | sha256sum)
```

Only the AdGuard scheme [input](forwarding-adguard-schemes-inputs.json) and
[reference](forwarding-adguard-schemes-reference.json) changed. The input pins
nine H3 endpoints. All 43 observations, their provenance and impact agree
across revisions. The report changes the input digest and adds a rejected
authority substitution. The [paired recapture](ADGUARD-UPSTREAM.md#endpoint-scheme-matrix)
records the path and authority controls. The three reviewed loop exclusions
still apply. This verifies route intent only. Q033 remains open for resolver
integration. [Offline verification](../../tools/reference/verify_evidence.py)
now checks the aggregate digest after the individual comparisons.

## Q022 retention

Q022 revision 3 retains the [revision 2 decision](LIST-REFRESH.md#q022-review)
for active rules, persisted files, recovery and wire results. The
[reference](list-refresh-reference.json) covers 42 states and 57 HTTP exchanges
for `S04-LISTS-001`. [Parser coverage](LIST-PARSING.md) remains separate for
`S04-LISTS-002`.

| Event | Original | Reviewed Rust behaviour |
| --- | --- | --- |
| Empty or wholly invalid HTTP 200 on B | Replace the file and validator. Drop B's rules through restart. | Keep B's last valid digest, validator and three markers through restart. Publish A's update. |
| Cached HTTP 503 or 304 on B | Keep B's file and attribution. | Match the original. |
| B absent on restart after a failed download | Core made zero requests in the observed window. Advanced Blocking retried B. | Retry B once in both modes. Keep A active. |

On [8381b57](https://github.com/arthurianresolve/technitiumdns-rs/commit/8381b573282c656b827461874dee64addc9d7bb2)
the offline verifier accepted a disposable reference that retained B after an
empty update. It also accepted a lost B attribution with the total block
unchanged. The [regressions](../../tools/reference/test_compare_policy_refresh.py)
now reject both. The [shared Rust fixture](../../tools/reference/refresh_fixture.rs)
checks B's recorded replacement digest, time and membership before applying
the reviewed Rust values. Changes to the overlap with A remain observable.
Reopen on drift in either outcome, including a return to parity.

## Q022-CHECK-TIME

**Open, unverified.** The S04 feed maintainer owns this assertion under
`S04-LISTS-001`. The reference records an aggregate Core check time, file
modification times and HTTP exchanges. The Rust cache unit test observes a
clock supplied by the test. Neither live run reports a per-feed check clock.
This assertion earns no comparison credit.

A new [paired timing capture](CHECK-TIME.md) brackets each original feed's
HTTP check activity and the restart quiet window. It adds per-feed external
event times and confirms the frozen refresh baseline. It does not expose an
internal per-feed check clock, so the assertion remains open.

At the pinned revision, Core has a single `BlockListLastUpdatedOn` value.
Advanced Blocking also keeps one `_blockListUrlLastUpdatedOn` value, while
its list instances expose `LastModified`, which is a file or HTTP validator
time. These source fields do not provide a per-feed check clock. This source
inspection does not replace new reference observations of each feed's check
activity and its timing. [Core aggregate field](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L1108-L1116) · [Advanced aggregate field](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L72-L102) · [Advanced list mtime](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1325-L1327)

For closure, obtain direct per-feed check clocks before refresh, after
publication or failure, and after restart on both backends. Distinguish
an unavailable clock from an observed absence after restart. Repeat with
independent reference processes, document the clock precision and reject a
shifted timestamp outside that bound. If a backend exposes only aggregate
time, keep the assertion open pending explicit scope review.

## Replay

[Verify run 49746562277](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49746562277)
passed at [d087400](https://github.com/arthurianresolve/technitiumdns-rs/commit/d08740035c982d32d2eb2f7458e59783f93e37a1)
using default features and Rust 1.99.1 (`58cf8f9c3`) on
`x86_64-unknown-linux-gnu`. The lockfile SHA-256 was
`a4d0b95490efe6011698c6026afd905d874a495b8c70db9ab50d6dad3d0f4934`.
The workspace reported 155 passed, zero failed and six ignored. Both Core
and Advanced Blocking passed the Q022 refresh and restart replays. All 24
Python tests passed, including the [Q027 regression checks](../s05/RESOLVER-STALE.md#offline-review).
Formatting, build, Clippy, API plan and Linux package checks passed.

To repeat the tests after fetching the locked dependencies, run the following
from the repository root. See the [workflow](../../.github/workflows/verify.yml)
for the full job. This review reused the recorded reference observations.
It did not run new .NET captures.

```sh
cargo +1.99.1 test --workspace --locked --offline
python3 tools/check_api_plan.py
python3 tools/reference/verify_evidence.py
```

## Later check-time scope decision

The [22 December 2026 scope review](CHECK-TIME-SCOPE.md) supersedes the open
internal per-feed clock assertion above. It retains the measured external
HTTP windows, aggregate clock and feed state as the S04 comparison contract.
The candidate-only status deviation and S09 concurrent edit replay remain
pending.

## Compatibility deviation inventory

The [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
now tracks the scoped last-valid retention, cold missing-feed retry, report
source redaction, policy-only RA and fallthrough, regex revision rejection and
normalized forwarder loop exclusion, as well as the candidate-only feed status. Each
entry links the original observation or evidence gap and an actual Rust
regression. These are implementation-side dispositions; independent review
remains pending. The S04 acceptance record does not extend to an unmeasured
regex dialect or the S09 concurrent feed-edit path.
