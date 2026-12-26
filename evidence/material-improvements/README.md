# Material improvement implementation evidence

The worktree starts at `9a58c9bb`. The [implementation tracker](../../technitiumdns-rs/Technitium-Material-Improvements.md) describes the completed scope and all remaining recommendations. Tests use synthetic inputs, local stores and loopback sockets. No production service, DHCP segment or cluster is exercised.

| Case | Implementation | Regression and observation |
|---|---|---|
| S00-BUILD-001, S01-EVIDENCE-001 | tools/reference/evidence_freshness.py | Nine Python tests cover unrelated commits, changed/staged/deleted/new inputs, ignored Cargo configuration, missing revisions/paths, literal path handling and malformed registry entries. The campaign inventory remains partial. |
| S01-RESOURCE-001 | Native ResourceMonitor and daemon resource report | The real held-UDP pool test observes one worker with two waiters, cancellation with the worker preserved, and final quiescence with reconciled cache byte charges. Resource limits beyond the reported owners remain open. |
| S02-DECODE-001 | Existing private record codecs | Seeded property test generates 10,000 ANAME/FWD/APP examples and checks fields and encoded bytes after decode/re-encode. This adds property evidence, without an additional original capture. |
| S04-LISTS-001 | ManagedFeed configuration generations | Held HTTP tests cover URL replacement, A-to-B-to-A edits, disabled refresh with zero accepted peer connections in a 50 ms window, re-enable, source-specific validators and independent cache recovery. S09 group/edit transactions remain open. |
| S06-LOCAL-001/002 | Snapshot authoritative views and daemon lookup | Longest-prefix selection is invariant to input order for IPv4/IPv6. Mapped clients share IPv4 selection. An empty view does not fall back to default authority. Real daemon UDP clients receive distinct default and scoped answers. |
| S06-PUBLISH-001/002 | View-aware Store publication and opt-in online control | Tests pin old snapshots, reject regressed serials and stale preview identity, verify restart recovery, and require scoped removal names. The real daemon keeps serving during a partial control frame and preview, rejects wrong digest/base, publishes the reviewed answer and recovers after restart. |

The earlier S05 integration evidence retains its original source. The [fresh integrated qualification](../s05/integrated-forwarder-24c7c879/README.md) matches the current runtime and frozen expectations. The [fresh transport cohort](../s03/current-refresh-875966b3/README.md) repeats the inventory, 11 candidate pairs and 16 two-interface replies without transferring accepted coverage. The freshness report identifies other changed campaigns and does not rewrite archived results or expected packets.

The first default workspace run failed the existing future-signature ECS test at its one-second peer deadline under shared-host load. Its isolated rerun passed. The two-thread workspace run then exposed extra diagnostic frames appended to the established signal output. Consolidated resource reporting is now opt-in with `--resource-report`. The existing counter collectors and a new running/shutdown report test verify the correction.

## Verification after the dev reconciliation

The tested candidate at `875966b3` includes published dev at `4d2ce223`. The
subsequent merge at `aa2e2cfa` includes published dev at `d56bda62` and changes
none of the measured runtime inputs. Its new Q045 original comparison remains
separate from this candidate's transport evidence. The measured
runtime inputs match the fresh integrated build and capture revisions above.
The locked Rust 1.99.1 default workspace suite passes: **1,072 passed, 16
ignored**, across 94 result summaries including documentation tests. It ran
with one test thread, incremental compilation disabled and development debug
information disabled. Formatting and API-plan consistency pass; the API check
covers 287 pairs and skips the optional client/upstream source comparisons.
Twelve freshness/deviation tests and 84 integrated/transport evidence tests pass.
The optional DNSCrypt daemon suite passes **168 tests, four ignored**. Strict
all-feature workspace Clippy passes with `-D warnings`.

An initial reconciled-candidate workspace run failed the client-fairness
snapshot header assertion (two fields observed, three expected). A capture
build was using the same target directory and could replace the daemon path
while tests ran. The same test passed both alone and under workspace feature
unification. The capture now uses a separate build target and frozen image;
the full stable-target rerun passes. The failed run is retained outside Git
and excluded from pass claims. No production behavior was changed for this
verification setup issue.

Raw audits reconstruct all ten admission profiles, twelve listener profiles
and thirty-six HTTP physical profiles against the new instrumented image.
The full evidence verifier passes the integrated and current S03 groups, then
rejects the older retry-deadline runtime snapshot. Fresh [native waiter](../s05/native-waiter-lifecycle-material-refresh/README.md)
and [paired caller-deadline](../s05/waiter-deadlines-material-refresh/README.md)
campaigns now pass all 26 and 32 profiles respectively, including raw audits.
Sixty-six waiter/freshness rejection tests pass. The campaign registry covers
the fifteen current-source entry points; it remains separate from execution
and approval credit. Retry and subsequent source-bound campaigns still need
their own current runs; those results will be recorded after execution.

No new measured MC/DC pairs or slice acceptance are claimed. The original observation for concurrent management edits, native authority views and local online review remains an explicit evidence gap. Independent compatibility review remains pending.
