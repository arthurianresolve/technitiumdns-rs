> This initial submission is superseded by the [S00 acceptance review](review-2026-12-15/ACCEPTANCE.md).

S00 execution passed; acceptance remains open pending review. Plan 0.7 is pinned
to `d744ca5`. The harness was committed as `3f8efa8` on `dev`. Main and plan were
not edited. No production Rust implementation has started.

Both original upstream builds succeeded using isolated SDK 10.0.405 and runtime
10.0.16 on Linux x86_64. All 576 ledger blobs matched the two pinned trees.
The five references match original outputs, server resolved paths, copied DLLs
and actual loaded DLLs by SHA-256. `build.json` contains complete digests and
`process-a.json` / `process-b.json` include assembly identities and actual binding.
Six project DLL hashes matched a full rebuild in the same directory with locked
packages and deterministic source path mapping. Cross-host identity was not tested.

The 24 unchanged inputs were captured in two independent process invocations
under en-US. All outcomes agree exactly. Five inputs raised System.FormatException;
there were no observed OverflowExceptions. Unchecked library accumulation wraps
4294967295s1s to zero, despite checked arithmetic in the runner. Trailing digits
are seconds: 1h30 is 3630, while 1h30m is 5400. All ten formatted strings are
preserved literally. The paired output SHA-256 is
`15947a45075f814465dc214849a0a0d871c56d3e911ea8091edb5c59882109e1`.
This is an observed digest awaiting baseline approval.

All four comparator mutations failed for their intended reasons. The independent
Net manifest corruption failed before capture with zero stdout. Its process
exit was -6 from an uncaught manifest validation exception; it is a harness
rejection and was not classified as a TTL error. See `assembly-control.json`.

Q001–Q007 have measured answers and linked support in `questions.json`. Each
remains open for closure review. `acceptance.json` lists every gate, unresolved
review and handoff. No reviewer identity, approval or frozen baseline is invented.
The intended Rust overflow policy still needs an explicit compatibility decision.

`licenses.json`, CycloneDX `sbom.cdx.json` and restore locks inventory the source
projects, 14 resolved NuGet packages, SDK and framework versions. Both source
repositories carry GPL v3 licence text; NuGet metadata declares MIT for the
resolved packages. Hashes identify the licence or package metadata; nuspec hashes
are explicitly labelled as metadata, not DLL hashes. This is a build dependency
inventory, not a legal approval or a complete redistribution bill for bundled web
assets, SDK-internal packages or every platform native dependency. Source assets
remain bound to the verified source trees. Review applicable redistribution
notices before packaging; no reference binaries are distributed here.

The API checker passed against the pinned server: 14 source files, 146
registrations, 139 primary URLs, 287 method/path pairs and one fallback. External
client source comparison was skipped. Four comparator unit tests passed.
Rust checks are not applicable until the S01 workspace exists; installed Rust
1.99.1 was verified and the default stable toolchain was preserved.

The skill installer validation passed, local and installed copies compare equal,
and Codex app-server skills/list reports both repository and user copies enabled
(`skill-discovery.json`). No skill is a build dependency.

Reproduce using `tools/reference/README.md`. Exact build/capture command arrays,
exit codes and output digests are in `commands.json`. Raw execution evidence and
the initial successful run before path mapping remain ignored under `.reference`.
One premature offline verification attempt reported a missing sha256.json before
the submission index had been generated; it was an incomplete evidence package,
not a TTL mismatch. The completed package must pass the offline verifier.

S01 readiness: technical prerequisites have been measured; review/freeze of S00
is still required. The architecture and question register retain their open
status. Next action is a recorded reviewer decision on this concrete package,
followed by S01; later slices must follow their own acceptance gates.
