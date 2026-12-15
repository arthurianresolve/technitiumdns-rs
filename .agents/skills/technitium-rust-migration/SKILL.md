---
name: technitium-rust-migration
description: >-
  Plan, implement, review or verify a slice of the Technitium DNS Server C# to
  Rust migration in arthurianresolve/technitiumdns-rs. Use for S00–S15 readiness,
  .NET reference capture, TTL replay, DNS and API parity, RFC conformance,
  Rust 1.99.1 compatibility, decision coverage and release evidence.
  Limit use to this project and its working copies.
---

# Technitium Rust migration

## Select one behaviour

1. Confirm the target checkout or supplied project snapshot. Read the applicable `AGENTS.md`, then `technitiumdns-rs/Technitium-Rust-Architecture.md` sections 5–8 and the relevant design section. If the plan is absent, read it at one resolved `plan` revision from this project. Record the plan revision separately from the candidate. Keep the current branch and user edits intact.
2. Follow the requested mode. For an assessment or test design, report findings without writing. For implementation, check actual artefacts and pick the smallest unverified behaviour in the requested slice. If unspecified, pick the earliest unmet gate. Use [slice checks](references/slice-checks.md) for the applicable probes. The project plan governs if it changes.
3. Check prerequisites before coding. While S00 is open, work on the reference, evidence and test harness only. A later slice can still be designed. Report missing evidence precisely. Never advance on the strength of a plan, inventory count, mock or passing subset.
4. Trace a stable requirement and case ID to a pinned source path and symbol in `Technitium-Rust-File-Audit.tsv` or a registration in `Technitium-Rust-API-Route-Inventory.tsv`. Read the actual source for the behaviour. Consult `Technitium-Rust-Source-Audit.md` for limitations and `Technitium-Rust-RFC-Inventory.tsv` for applicable standards. These files are alongside the architecture. Verify the relevant section and supersession before claiming conformance.

## Capture, then replay

- Define synthetic input, pre-state, clock or seed, actions, client-visible output and post-state. Use isolated disposable peers and two isolated reference nodes for server scenarios. Keep live DNS, DHCP and clusters untouched. Keep secrets, private configuration and raw captures out of Git.
- Call the original .NET code in a separate development runner. Record source revisions, build environment, loaded assemblies and hashes, case-set digest, comparison rules and schema. Capture twice in fresh processes. Investigate instability. Freeze reviewed synthetic expectations with SHA-256 digests outside the candidate's write path.
- Implement the one behaviour. Replay affected cases and the slice suite from the same initial state. Compare typed fields and effects after each step. Preserve meaningful order and exact bytes where required. Bound any variable field explicitly and test a just-outside value. Reduce a mismatch to a regression case before changing code.
- Record an intentional difference by case, field, original and intended values, reason, reviewer decision, regression and recheck condition. Keep the observation intact. Count a reviewed deviation separately. Reopen it on any other outcome, even a return to the original. Test correctness and RFC requirements independently.
- For upstream, fixture, setup or comparator changes, compare old and new references on shared cases first. Version the reviewed replacement, record retirements and replay Rust separately. For a candidate-only change, reuse the frozen baseline. Never derive expectations from Rust.

## Run the TTL pilot

Use the [read-only checker](scripts/check_ttl.py) with Python 3 standard library from the repository root. Set `SKILL_DIR` to the directory containing this file. For a repository-local copy use the path below.

```sh
SKILL_DIR=.agents/skills/technitium-rust-migration
seeds=technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl
python3 "$SKILL_DIR/scripts/check_ttl.py" "$seeds"
```

With only the seed path, the checker verifies the 24 pinned inputs. For S00, supply two independently captured JSONL files. Each row has `id` and exactly one of `seconds` (parse, u32), `text` (format, string) or `error` (mapped category). Supply each approved exception category with a separate `--error-category` option. Reject runner failures before comparison. Never map a crash, timeout or diagnostic to an exception.

```sh
python3 "$SKILL_DIR/scripts/check_ttl.py" "$seeds" "$run_a" "$run_b" \
  --error-category "$category" --controls
python3 "$SKILL_DIR/scripts/check_ttl.py" "$seeds" "$expected" "$candidate" \
  --error-category "$category" --reference-sha256 "$reviewed_sha256"
```

Use paths from the run manifest and the expected digest from the independent review. The checker compares exact outcomes by ID. With `--controls` it also exercises four mutations in memory. It cannot certify provenance, execute either implementation or approve a deviation. A new seed digest needs review. Repeat the controls in the S01 Rust reader and run the actual Rust implementation in S02. Keep this helper optional and outside the daemon and CI dependency graph.

## Keep the Rust change small

- Follow the planned modular monolith and internal adapters. Use edition 2024, `rust-version = "1.99.1"` in `[workspace.package]`, inheritance in every member, the project toolchain pin and committed lockfile. Leave the host default untouched. Check release versions, features, MSRV, licensing and advisories before adding a crate. Keep `rust-anything` out of dependencies, agent setup and CI.
- Apply the small-diff discipline of `rust-deslop` directly, without requiring that skill. Inspect staged and unstaged changes. Remove unnecessary abstractions or clones only when wire values, errors, ordering, cancellation, ownership, drop timing and observability stay intact. Replay after cleanup. Forbid project-owned unsafe code by default. Keep any reviewed platform exception narrow. Reject panics on untrusted input.
- From S01, run `cargo +1.99.1 build --workspace --locked` and `cargo +1.99.1 test --workspace --locked`, including offline replay and supported feature combinations. Run project formatting and Clippy checks. Where no project commands exist, use `cargo +1.99.1 fmt --all -- --check` and `cargo +1.99.1 clippy --workspace --all-targets --locked`. Record unavailable tools and unrun checks. Test release independence from the reference runner.
- For critical conditions, apply the [decision coverage procedure](references/slice-checks.md#decision-coverage). Keep MC/DC, replay, standards and performance results distinct.

## Hand off evidence

Report slice and case IDs, source and candidate revisions, toolchain, lockfile digest, target, features, fixture digest, commands, results and evidence paths as applicable. Give the first differing field and next actionable gap. Separate exact matches, reviewed deviations, failures and unverified cases. Do not close a gate with missing, duplicated, unexpected, stale, unstable or skipped mandatory cases, an unexplained difference, a harness failure or an unmet exit criterion. A passed slice does not authorise deployment.
