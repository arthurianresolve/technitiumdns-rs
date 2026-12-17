# Q043 ECS integration replay, 17 December 2026

This is a candidate-only replay of `S05-ECS-001`, not a new original-server
capture or an acceptance review. The tested local `dev` commit was
`659af6be7cb201f57c66c337bfc71f043cecb65d` with a clean working tree.
The checked `origin/dev` was
`ceb61da3525b4fd688e66d8e60fa47946a991a62` and `origin/plan` was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust was 1.99.1 on
`x86_64-unknown-linux-gnu`. The locked `Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
The rebuilt default-feature `target/debug/tdnsd` SHA-256 was
`95b09033edccbe7058cb3529f30f1653aecce82d37120e35faf9dce3a2c493e7`.

From the repository root, after `git fetch origin dev plan`, these commands
exited 0 with the frozen reference data unchanged:

| Command | Observed result |
| --- | ---: |
| `cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1` | 18 passed |
| `cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001` | 2 passed |
| `cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference` | 8 passed |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding` | 10 passed |
| `cargo +1.99.1 build --locked --offline -p tdnsd` | passed |

The focused test total is **38 passed, zero failed**. The first command
replayed the frozen client packets for live IPv4/IPv6 overlaps, expiry in
both directions, source caps, exact-source misses, source zero, REFUSED
fallback and the joint private-view route. It observed selected controlled
peers and warm quiet windows where those tests specify them. The cache and
engine commands checked both direct insertion orders and explicit original
versus intended-Rust differences. The resolver command checked cold and
warm ECS provenance, a rejected mismatched response and a rejected
mismatched REFUSED fallback.

## Rerun after route EDNS sharing correction

The current local `dev` commit `0947b778887ac5a7c71992ffbfe0092d9402e6e8`
changes multi-target unsigned A sharing for two client EDNS payloads at or
above the server's UDP limit. After fetching `origin/dev` at
`ceb61da3525b4fd688e66d8e60fa47946a991a62` and `origin/plan` at
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`, the same five locked,
offline commands in the table above passed on Rust 1.99.1, Linux x86-64:

| Check | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| `tdnsd` `s05_ecs_001` | 18 | 0 | 0 |
| `tdns-cache` `s05_ecs_001` | 2 | 0 | 0 |
| `tdns-engine` `ecs_reference` | 8 | 0 | 0 |
| `tdns-resolver` `ecs_forwarding` | 10 | 0 | 0 |

The build succeeded. `Cargo.lock` remained SHA-256
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`;
the rebuilt default `target/debug/tdnsd` was SHA-256
`81692b2d1a8d3b8689098318fb4be5597ae24f63a131ca7dfadaaeca59ae41ca`.
The frozen original observations were unchanged. This rerun checks for
regression in the existing 38-case Q043 projection. It does not supply the
missing matched original route observation, internal daemon cache state,
independent deviation decisions or integrated S05 acceptance.

| Q043 closure control | Original observation | Current Rust replay and limit |
| --- | --- | --- |
| Both insertion orders and one-scope control | [Direct cache capture](resolver-ecs-reference.json) | Cache and engine tests passed both orders; a broad-first normal resolver [capture](resolver-ecs-overlap-reverse-reference.json) and daemon replay observed one retained broad entry. A normal reverse-order path cannot fill a narrow entry while the live broad answer already satisfies its query. |
| Live overlap and IPv6 | [IPv4](resolver-ecs-overlap-live-reference.json) and [IPv6](resolver-ecs-v6-overlap-live-reference.json) client-wire captures | Matched-input daemon tests passed; the selected answer and public scope retain the documented standards-oriented difference. |
| Natural expiry | [Broad-expired](resolver-ecs-overlap-expiry-reference.json) and [narrow-expired](resolver-ecs-overlap-narrow-expiry-reference.json) captures | Both daemon directions passed with controlled peer counts and remaining TTL assertions. |
| Second private view | [Joint public-ECS/private-view capture](resolver-ecs-joint-reference.json) | Matched client-wire daemon test passed in both orders. The pinned Advanced Forwarding route omitted public ECS upstream, while Rust forwards the explicit client prefix. View-specific upstream ECS scopes therefore have no matched original route observation. |
| Source shorter than reported scope | [Exact-source direct](resolver-ecs-special-reference.json) and [normal-wire](resolver-ecs-special-wire-reference.json) captures | Daemon, cache and resolver tests passed the `/23`, `/24`, `/25` and maximum-source controls. The original `/25` cache reuse and Rust miss remain a documented deviation. |
| Source zero versus global scope | [Direct cache](resolver-ecs-zero-coexist-reference.json) and [client-wire](resolver-ecs-zero-coexist-wire-reference.json) captures | Cache and daemon coexistence tests passed. The original wire capture directly primed and flushed cache for each row; the daemon test built its cache chronologically through peer replies. These setups are not a paired per-row comparison. |

The [Q043 review](ECS-CACHE-REVIEW.md) and
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
retain the original values and the intended Rust values separately. Their
independent deviation decisions, complete matched daemon comparison of
answer, TTL, cache state, peer count and reported scope, and S05 acceptance
remain open. Passing tests do not establish those decisions or approval.
