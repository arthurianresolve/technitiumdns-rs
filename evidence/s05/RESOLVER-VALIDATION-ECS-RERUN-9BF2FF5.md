# Signed ECS daemon rerun at `9bf2ff5`

Status: **two source-bound candidate replays passed; Q043 remains open.**
This rerun checks signed validation, ECS scope handling and checked versus CD
client behavior against the frozen, independently captured reference. It is
not a new original-server capture, independent compatibility approval, or
integrated S05 acceptance.

Both runs used Rust `1.99.1`, the frozen input SHA-256
`3108052841d2cd2e8f31925935cfa790ba1bb015a3a2c3f0b840da8e6520ccd6`, frozen
reference SHA-256
`32014b967be37791973659dd4c36b63e2c63e232ec2a4d0607cbf76884024ddd`, and
the signed peer binary SHA-256
`163ed1d65e2d2b67f3743315921261f59f612ab5d05bbd938b5620aaf1b93b87`. The
locked workspace SHA-256 was
`0fd122a877ec800b41f1e1f3f94768c6bf01e26cc14e0a1e01334ff14b9a92db`.
The test binary SHA-256 was
`3e1093d3bb1a50d8e54d0606c47cd4b95970a5a04b7789e5df69864b34628871`; the
fixture-root daemon SHA-256 was
`12be6f70135d7fc92163dbe051cc41732371a71d01596136dc68a0dc70a8ea92`.

The exact probe ran twice with `unshare --user --map-root-user --net`, only
loopback interfaces and routes, and distinct outer test, daemon and peer
processes. Both passed `s05_ecs_001_signed_validation_keeps_scopes_and_checked_state_separate`.
Each replay exercised signed-valid and altered-signature zones with two ECS
scopes, unchecked and checked clients, warm reads, and six request phases.
The comparator found identical typed candidate results in both runs and
rejected all ten provenance and mutation controls.

The comparison reports **25 typed differences** from the original: 12
cumulative peer-query counts, five EDE fields, four AD fields and four client
ECS response fields. The candidate kept the A payload and checked valid/bogus
disposition, but the differences remain subject to individual compatibility
review. In particular, the pinned original sets AD on unchecked signed
answers, whereas Rust leaves AD clear; the original returns ECS addresses
masked to `/24`, while Rust echoes the `/32` client address with scope `/24`.
The comparator did not observe cache internals, so zero additional peer work
on warm requests is not direct cache metadata evidence.

The normalized comparison SHA-256 is
`951f6b6f255c90bdcc6e1ebebe56329953eca3dcd00f01e044e75fbd1d31295b`.
Run directories and their normalized candidate reports remain under ignored
`.reference/q043-native-signed-runs/`; the comparison path is
`normalized-9bf2ff5/resolver-validation-ecs-native-comparison.json`.
No live DNS service was queried.
