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

The earlier S05 integration evidence retains its original source. Changing runtime inputs requires requalification through the existing checks. The new freshness report identifies changed campaigns and does not rewrite archived results or expected packets.

The first default workspace run failed the existing future-signature ECS test at its one-second peer deadline under shared-host load. Its isolated rerun passed. The isolated rerun passed. The two-thread workspace run then exposed extra diagnostic frames appended to the established signal output. Consolidated resource reporting is now opt-in with `--resource-report`. The existing counter collectors and a new running/shutdown report test verify the correction. Final results are recorded below after verification completes.

No new measured MC/DC pairs or slice acceptance are claimed. The original observation for concurrent management edits, native authority views and local online review remains an explicit evidence gap. Independent compatibility review remains pending.
