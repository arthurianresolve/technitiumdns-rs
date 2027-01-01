# Qualification tools

This directory contains project-owned development tools for measurements that
must stay outside broad runtime and campaign input trees. These tools do not
enter the daemon dependency graph or required Rust build.

The [S03 UDP destination collector](s03_udp_destination_current_release.py)
captures or replays current-source, default-feature `tdnsd` branch observations.
Raw profiles and binaries stay under ignored `.reference` and `target` paths;
only normalized synthetic evidence is committed.

The [S03 release record](../evidence/s03/udp-destination-daemon-current.json)
uses `source_commit` for the daemon build and `collector_source_commit` for
the Git revision containing the collector bytes identified by `collector_sha256`.
New captures pin both to HEAD. Replay checks each revision against Git history
and verifies the historical collector digest even when the verifier has changed.

The daemon at `053a2893` predates the collector at its current path. The v2
record restores the digest from `1ef8f0d7`, which contains both the collector
and these observations. The change at `93a7b7bc` had replaced that digest with
the updated verifier's digest. The binary, profiles and observations retain
their original hashes and review status.

The [archived v1 record](../evidence/s03/udp-destination-daemon-current-3bec03e0.json)
predates the runtime inventory required by this campaign. Its daemon revision
`3bec03e0` contains neither collector. For historical replay, use
`tools/decision-coverage/s03_udp_destination_current_release.py` at `8b00ac85`
with the original checkout path, binary, logs and profiles. The replay command
is in `evidence/s03/UDP-DEST-SITE-INVENTORY.md` at that revision.

The focused [S03 UDP destination edge collector](s03_udp_destination_edge_release.py)
maps D04, D07 and D10 against the current-source release binary. Its
[normalized record](../evidence/s03/udp-destination-edge-current.json) has
six candidate pairs, zero MC/DC records and no accepted coverage credit. It
is separately replayed with `--replay`; the evidence integrity check pins its
record and verifies its case order, source identity, branch counts, pair
mapping and pending-review status. D10's EAGAIN case observes the guard only;
its synthetic input does not establish retry completion.
