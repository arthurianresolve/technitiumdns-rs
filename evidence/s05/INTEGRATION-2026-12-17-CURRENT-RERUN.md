# S05/S06 merged-candidate integration rerun, 17 December 2026

Historical candidate record. The [later integrated rerun](INTEGRATION-2026-12-17-5717A02.md)
tests the signed-negative fix and backend reconciliation on current `dev`.

This is a current-candidate functional rerun, not a new original-server
capture or an acceptance decision. The clean local `dev` candidate was
`220a9d76e93f7333f150bb301f67a86720a1c7a6`, including the chronological
ECS replay and the forwarding target-boundary controls. `origin/dev` was
`ceb61da3525b4fd688e66d8e60fa47946a991a62` and `origin/plan` was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust was 1.99.1 on Linux
x86-64. The locked `Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`;
the rebuilt default `target/debug/tdnsd` SHA-256 was
`236d366b1ed38d7d2c00fa29328a459fbaee54c5260649865717d175d895468e`.

All commands below exited zero from the repository root after
`git fetch origin dev plan`. Each `unshare` invocation created a disposable
user and network namespace with loopback only. The optional signed-child
Python environment lived under ignored `.reference/s06-child-venv/`; it was
not a Rust build, CI or production dependency. Raw command logs remain under
ignored `.reference/integration-*-2026-12-17.log`.

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_native.sh'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; bash tools/reference/replay_zones.sh'
bash tools/reference/replay_decode.sh
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; .reference/s06-child-venv/bin/python -B tools/reference/independent_child.py target/debug/tdnsd'
```

| Check | Observed result |
| --- | --- |
| Native routes, two passes | Each matched the fallback and 80 cold/warm pairs. Unbound referrals checked 24 matches, six documented stricter refusals and two direct referrals; bound referrals checked 26 matches, including child completion and repeat, plus six stricter refusals. Eight native admission outcomes matched. Both passes reran four recursion cases, equal and differing two-view routes in both orders, and the encrypted native forwarder. |
| Zone publication, two passes | Each matched 23 publication snapshots and 126 UDP replies across seven delegation cases. Rejected duplicate and ownership-changing publications left the serving generation intact. |
| Decoder, two passes | Each matched eight pinned decoder observations, verified 22 Rust work traces and rejected three incomplete traces. |
| Signed child, two independent runs | Each passed signed answer, wrong delegation key, validation disabled with a published DS, and altered signature. The optional Python dependencies emitted DSA deprecation warnings during import; the synthetic tests used Ed25519. |

This rerun checks the merged candidate after the latest S05 changes. It does
not supply the remaining [Q043 matched ECS matrix](INTEGRATION-2026-12-17-Q043-MATRIX.md),
Rust daemon internal cache occupancy, independent approval of the
[compatibility deviations](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv),
S05/S06 integrated acceptance, or the S07 update and transfer observations.
Those gates remain open. The [earlier integration record](INTEGRATION-2026-12-17-CHILD-ECS.md)
and the scoped [S06 acceptance](../s06/EXIT.md) retain their original tested
revisions and limits.
