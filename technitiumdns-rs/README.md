# Rust migration guide

Start with the [slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
for the current decision on each slice. The [repository README](../README.md)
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

<a name="distinguish-inputs-from-results"></a>

## Check the evidence

| Question | Where to look |
|---|---|
| Which source was audited? | The [source audit](Technitium-Rust-Source-Audit.md) identifies the pins behind the [file ledger](Technitium-Rust-File-Audit.tsv), [route registrations](Technitium-Rust-API-Route-Inventory.tsv) and [RFC inventory](Technitium-Rust-RFC-Inventory.tsv). The [TTL pilot](Technitium-Rust-TTL-Inputs.jsonl) supplies inputs only. |
| Which builds produced the results? | The [selected reports](../evidence/README.md#selected-reports) identify capture producers. The [published replay](../evidence/README.md#current-runtime-qualification) names the revision that checked them. See the [replay history](../evidence/PLAN-HISTORY.md) for earlier failures and comparisons. |
| What remains open? | The [requalification checkpoint](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md) records the Q042 deployment gap. The [S05 queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md) separates missing evidence from pending decisions. A passing replay can reproduce a known difference. Acceptance requires a [review record](Technitium-Rust-Architecture.md#slice-acceptance-record). |

## Check which results still apply

Run these offline checks from the repository root before publishing a plan change.

```sh
python3 -B tools/check_migration_plan.py --base origin/dev
python3 -B tools/check_api_plan.py
python3 -B tools/reference/evidence_index.py
python3 -B tools/reference/evidence_freshness.py
python3 -B tools/reference/verify_q046_current.py
```

Use the commit before your edits for `--base` to check question revisions. The freshness report includes local changes by default. Add `--committed-only` for a committed revision. Inspect the reported campaign statuses even when the command succeeds.

[Replay affected campaigns](../evidence/README.md#offline-verification) from a clean checkout before advancing their baselines. The [configured-route Q046 comparison](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#current-schema-7-pair) runs separately. The current [DNSCrypt lifecycle pair](../evidence/material-improvements/dnscrypt-ownership-26a78139/manifest.json) has its own registered campaign.
