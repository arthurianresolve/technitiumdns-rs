# Rust migration guide

Start with the [slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
for the current decision on each slice. The [repository README](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/README.md)
covers building and running the daemon.

## Find the governing document

| Question | Where to look |
|---|---|
| What belongs in the daemon, and when can it ship? | [Architecture and implementation plan](Technitium-Rust-Architecture.md) defines ownership, sequencing, acceptance and release gates. |
| What needs an answer? | [Behaviour questions](Technitium-Rust-Behaviour-Questions.tsv) owns each question's revision, first gate, case IDs, observations and review. A case may support several questions. |
| Which differences are intentional? | [Compatibility deviations](Technitium-Rust-Compatibility-Deviations.tsv) records the original observation or gap, intended result, implementation, regression and review status. |
| Which decisions need structural evidence? | [Decision scope](Technitium-Rust-Decision-Scope.tsv) identifies responsibilities. [Decision coverage](Technitium-Rust-Decision-Coverage.md) explains how to map them to compiled Rust conditions and review MC/DC pairs. |
| How do other implementations compare? | The [comparative matrix](Technitium-Comparative-Matrix.md) records observations by task. The [improvement ledger](Technitium-Material-Improvements.md#exhaustive-comparative-matrix-recommendation-ledger) tracks the corresponding work by MI identifier. |

## Choose a verification guide

| Area | Guide |
|---|---|
| DNS wire, policy, cache and resolver | [DNS checks](Technitium-Rust-DNS-Checks.md) |
| State changes, recovery, forwarding and source selection | [Operational resilience](Technitium-Rust-Operational-Resilience.md) |
| Authority, transfers, signing, denial validation and socket performance | [Authority checks](Technitium-Rust-Authority-Checks.md) |
| Optional encrypted transport and cryptographic policies | [DNSCrypt](Technitium-Rust-DNSCrypt.md), [TLS key exchange](Technitium-Rust-TLS-PQ.md) and [DNSSEC algorithms](Technitium-Rust-PQ-DNSSEC.md) |
| S09 management API | [API checks](Technitium-Rust-API-Checks.md) defines scenarios for the [method and path contracts](Technitium-Rust-API-Contracts.tsv). |

## Distinguish inputs from results

The [source audit](Technitium-Rust-Source-Audit.md) identifies the pinned
snapshots behind the [file ledger](Technitium-Rust-File-Audit.tsv),
[route registrations](Technitium-Rust-API-Route-Inventory.tsv) and
[RFC inventory](Technitium-Rust-RFC-Inventory.tsv). The [TTL inputs](Technitium-Rust-TTL-Inputs.jsonl)
contain the pilot cases. Keep expected results independent of Rust output.

Read the [evidence index](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/README.md) for tested builds and the
[replay history](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md) for earlier failures and comparisons.
A passing replay can reproduce a known difference. Acceptance requires a
[review record](Technitium-Rust-Architecture.md#slice-acceptance-record).

## Check which results still apply

The [requalification checkpoint](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
identifies the last tested builds and which campaigns need another run.
The [Q046 resource comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/q046-ownership-follow-up.md)
has its own verifier outside the campaign registry.

Run these offline checks from the root of the [implementation snapshot](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/README.md). Only the API checker and plan lookup ship on this branch.

```sh
python3 -B tools/check_migration_plan.py
python3 -B tools/check_api_plan.py
python3 -B tools/reference/evidence_freshness.py
python3 -B tools/reference/verify_q046_current.py
```

Choose the commit before your edits for `--base` to check question revisions.
Omit it to check the current files alone. The freshness report includes local
changes by default. Add `--committed-only` to assess the committed revision.
A changed input calls for another comparison. Only a replay can establish
whether the observed behaviour changed.
