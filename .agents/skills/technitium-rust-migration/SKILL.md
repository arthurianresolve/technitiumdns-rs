---
name: technitium-rust-migration
description: >-
  Use for arthurianresolve/technitiumdns-rs and its working copies when planning,
  reviewing, implementing or verifying the Rust port of Technitium DNS Server.
  Covers S00–S15, behaviour questions, case IDs, material improvements (MI),
  reference capture, offline replay, campaign requalification, DNS and API
  compatibility, MSRV 1.99.1 and MC/DC. Exclude general Rust work and
  administration of running DNS servers.
---

# Technitium Rust migration

## Start with the requested task

| Request | Action |
|---|---|
| Status, evaluation, explanation or review | Read existing evidence. Report the answer or findings with file locations, impact and missing proof. For external recommendations, use the [comparison checks](references/slice-checks.md#comparative-reviews). Leave files unchanged unless edits are requested. |
| Refine a plan or design tests | For a proposal, describe the changes without editing. When asked to edit, update affected gates, questions and decision areas together. Run the [plan checks](references/evidence.md#check-a-plan-edit). Keep proposed tests distinct from executions. |
| Implement or resume | Check prerequisites and reproduce the next unverified behaviour. Implement and verify each increment against the requested scope. Preserve unrelated work. |
| Verify or diagnose | Use the [campaign and specialist checks](references/evidence.md#requalify-campaigns) for the claim. Reproduce the first discrepancy and distinguish stale inputs, product, fixture, observer and environment failures. |

Follow explicit scope. A question about design alone does not authorise a build, deployment or toolchain change. Use [slice checks](references/slice-checks.md) for the selected behaviour, [evidence procedures](references/evidence.md) for capture and replay, and [qualification checks](references/qualification.md) for coverage, performance or acceptance.

### Complete or resume a multi-slice request

Recover the requested priorities from the conversation. For material improvements, reconcile the requested MI IDs with `technitiumdns-rs/Technitium-Material-Improvements.md` and the [slice records](references/slice-checks.md#first-checks-and-follow-through). Separate implementation status from the remaining comparisons, regressions and decisions. Plan shared captures before making changes.

Track each item through implementation, verification and any required review. At a handoff, record the tested revision, evidence links, failed or interrupted runs and the next outstanding check in the existing ledger or task summary. On resume, recheck changed inputs and continue through all feasible items. Report progress against the full request, including blocked items and the exact decision or observation still needed.

## Locate the correct plan

1. Confirm the working directory, target and applicable `AGENTS.md` files. In a checkout inspect `git status --short --branch`, `git rev-parse HEAD` and relevant staged and unstaged diffs. Preserve the active branch and user edits. Treat a supplied snapshot as a snapshot.
2. Locate `technitiumdns-rs/Technitium-Rust-Architecture.md`. Use the requested revision and its `technitiumdns-rs/README.md` index. If the candidate lacks planning files, resolve an available local `plan` or `origin/plan` to one commit and read its files directly without switching branches.
3. Read the selected slice in section 5, its design and verification rules in sections 6–8, and relevant rows of `Technitium-Rust-Behaviour-Questions.tsv`. Check the first gate, later integration reruns and actual linked acceptance evidence. Reopen affected conclusions if inputs have changed. The plan governs if these notes drift. Follow a case through the register even when its prefix differs from its first gate.
4. For an unspecified implementation task, start at the earliest unmet prerequisite. While S00 is open, limit implementation to reference capture, evidence and the test harness. Later design and review can proceed. If the plan is unavailable, state which evidence is missing and continue independent analysis.

On the standalone `plan` branch, resolve the `dev` commit linked in the root README. Use that exact tree for linked evidence, runtime paths and replay commands. Keep plan-only edits and checks on `plan`. Compare with live `dev` separately when requested. Matching architecture revisions can have different registers and capabilities. If a pin or review is unavailable, report the gap.

### Work against the current branch

For work targeting current `dev`, check the live remote tip before starting or resuming implementation or verification, and again before committing for or pushing to that branch. Use the confirmed SHA for each pass. Treat an explicitly requested snapshot as fixed. If the remote is unavailable, state which local ref you used and that its freshness is unverified.

If another session advances `dev`, compare the relevant changes, including shared plans, registers and evidence checkers. Reconcile overlapping edits in a separate worktree when the active checkout contains unrelated work. Rerun checks whose inputs changed. Record the published tip, the local candidate and the revision that produced the evidence. After an authorised push, verify the intended commit is on the remote branch.

### Optional offline lookup

Use Python 3 and the directory containing **this loaded SKILL.md** for `SKILL_DIR`. Resolve it from the actual skill location. Use the project root for `PROJECT`. For a project-local skill the directory is `$PROJECT/.agents/skills/technitium-rust-migration`. A personal installation can be elsewhere.

```sh
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT"
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" --ref "$PLAN_SHA" S05-ECS-001
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" --open-questions
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" --ref "$PLAN_SHA" --reopened-slices "$BASE_SHA"
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" --improvements
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" MI-067
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" S03-UDP-LINK-LOCAL
python3 "$SKILL_DIR/scripts/inspect_plan.py" --root "$PROJECT" --pending-deviations
```

With no selector, inspect the first unaccepted slice. A case lists every owning question. An MI, deviation or question shows related records, including IDs used in multiple roles. Use `--improvements` for implementation totals and outstanding checks. Supply `--ref` to pin every lookup to one local Git revision. The default is the working tree. The reopened view compares the selected plan with an earlier revision.

`--pending-deviations` groups review signals for triage. Check the linked disposition, reviewed candidate and recheck conditions before relying on a scoped approval. Inspect ambiguous records manually. The helper does not grant acceptance or run any verifier.

## Keep the Rust implementation independent

- Follow the modular monolith and narrow adapters. Keep Rust 2024, `rust-version = "1.99.1"` in `[workspace.package]`, inheritance in every member, the project toolchain pin and committed lockfile. Leave host defaults untouched. Verify version, features, MSRV, licence and advisories before adding a crate.
- Keep the original .NET runner isolated and development-only. Reuse reviewed fixtures for candidate-only changes. No reference service belongs in ordinary Rust builds, offline replay or the production daemon. Keep `rust-anything` and external agent skills out of required tooling. Keep the optional `technitium` client in a separate interoperability workspace.
- Preserve wire bytes where required, ordering, cancellation, ownership, drop timing and observable errors. Keep the diff focused. Reject panics on untrusted input. Avoid project-owned unsafe code unless a narrow platform exception has been reviewed.
- Use isolated synthetic data and controlled peers. Keep raw observations, secrets, private configuration and production traffic out of commits. Never use live resolvers, LAN DHCP or an existing cluster as test fixtures.
- From S01, when a workspace exists, start with the focused test and run the [applicable checks](references/evidence.md#rust-verification). Require separate evidence for functional replay, standards, decision coverage and performance.

## Conclude with evidence

Give the answer or change first. Include the slice, relevant IDs, tested revision, commands and observed results. Link durable evidence when present. Distinguish exact matches, approved differences, failures and unverified claims. Name the first mismatch or missing prerequisite and its effect on acceptance. State whether changes are local edits, a local commit or confirmed on the remote. Never infer completion from an inventory, mock, partial pass or successful build. Do not mark a gate accepted without a reviewed record.
