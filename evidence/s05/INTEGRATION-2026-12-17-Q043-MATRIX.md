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
| Live overlap and IPv6 | [IPv4](resolver-ecs-overlap-live-reference.json) and [IPv6](resolver-ecs-v6-overlap-live-reference.json) client-wire captures | Matched-input daemon tests passed; the selected answer and public scope retain the documented standards-oriented difference. An additional in-process `ConfiguredResolver` regression counts one, two and two cache entries across the frozen IPv4 schedule; the separately launched daemon's internal count is still unobserved. |
| Natural expiry | [Broad-expired](resolver-ecs-overlap-expiry-reference.json) and [narrow-expired](resolver-ecs-overlap-narrow-expiry-reference.json) captures | Both daemon directions passed with controlled peer counts and remaining TTL assertions. |
| Second private view | [Joint public-ECS/private-view capture](resolver-ecs-joint-reference.json) | The exact frozen client-wire daemon test passed in both view orders. It checks view-specific answers, peer choice, TTL bounds, public ECS source and scope, and warm peer silence. An in-process resolver replay counted two retained private-view entries after the cold reads and two after the warm reads. The pinned Advanced Forwarding route omitted public ECS upstream, while Rust forwards the explicit client prefix. View-specific upstream ECS scopes therefore have no matched original route observation; internal daemon cache occupancy and independent review remain open. |
| Source shorter than reported scope | [Exact-source direct](resolver-ecs-special-reference.json) and [normal-wire](resolver-ecs-special-wire-reference.json) captures | Daemon, cache and resolver tests passed the `/23`, `/24`, `/25` and maximum-source controls. The original `/25` cache reuse and Rust miss remain a documented deviation. |
| Source zero versus global scope | [Direct cache](resolver-ecs-zero-coexist-reference.json), [directly primed client-wire](resolver-ecs-zero-coexist-wire-reference.json), and [chronological default-forwarder](resolver-ecs-chronological-reference.json) captures | Cache and daemon coexistence tests passed. A new matched chronological daemon replay observed the documented difference: original source-zero warm A10 without ECS, Rust global A20 with ECS scope 0; both saw two cold and zero warm peer requests. Rust internal cache occupancy and independent review remain open. |

## Chronological source-zero/global follow-up

At local reference commit `0339310`, two independent paired .NET 10 runs produced identical normalized report SHA-256 `d6962425059e6ecd1d9042d385b47cc2f8d56752c6b7794b5df3af59bf8ed803`. The input and report are verified offline with five mutation tests and a pinned digest; eight in-capture comparator controls were rejected. A fresh rerun of the older directly primed client-wire capture remained byte-identical to its frozen SHA-256 `ca6244ceeba354cc2ac1c35dc83508f4431e2f03b37ae83151274e6f21af01e3`. The offline verifier passed 172 tests.

The focused Rust daemon test `s05_ecs_001_daemon_chronological_zero_and_global_default_peer` passed on Rust 1.99.1 with the exact frozen query packets and controlled peer replies. Original client A addresses were `[10, 20, 10, 20]` in the `192.0.2.0/24` documentation block; Rust returned `[10, 20, 20, 20]`. The original warm source-zero reply omitted ECS, while Rust returned ECS source 0, scope 0. Both warm requests had zero peer packets in 50 ms observation windows. This is a measured compatibility deviation, not an accepted Q043 closure. The Rust test does not expose internal cache entries, and the remaining matched matrix and independent decisions are still required.

The [Q043 review](ECS-CACHE-REVIEW.md) and
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
retain the original values and the intended Rust values separately. Their
independent deviation decisions, complete matched daemon comparison of
answer, TTL, cache state, peer count and reported scope, and S05 acceptance
remain open. Passing tests do not establish those decisions or approval.

## Current private-view rerun

At local `dev` `38408bbb039099a880b424c8e59c7214b72ac3a7`, after fetching
`origin/dev` `ceb61da3525b4fd688e66d8e60fa47946a991a62` and
`origin/plan` `d03cbadf3945341dbd0dcaab774b377c88fa23fb`, the locked
offline Rust 1.99.1 commands below passed:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_matched_private_views_preserve_public_scope_zero -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1
```

The exact frozen-client replay passed once; the full daemon ECS filter passed
19 tests with zero failures or ignored tests. This corrects the older
[review table](ECS-CACHE-REVIEW.md) that called the exact matched private-view
replay missing. The replay does not reveal the daemon's internal cache entries
or resolve the independent deviation decision. The other component tests in
the 38-check historical matrix were not rerun in this diagnostic.

## In-process private-view cache-state follow-up

On local `dev` based on `fc4b2100d776a096ad0cb624ecd5ece718384115`, the
[resolver integration test](../../crates/tdns-resolver/tests/ecs_forwarding.rs)
was updated to use both exact frozen joint client-query orders and the two
distinct reference A answers. One controlled UDP peer returned no ECS. After
the first and second cold reads, the production `PeerForwarder` cache reported
one and two entries; both warm reads returned their own view's answer and
public scope zero, with two entries still retained and no new peer packet in
the 50 ms window. The daemon socket test separately checks selected peers and
client replies. These are complementary observations; the daemon process's
internal cache count remains unobserved.

After fetching `origin/dev` and `origin/plan`, these commands passed on Rust
1.99.1 with the modified integration test:

```sh
cargo +1.99.1 fmt --check
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 clippy --locked --offline -p tdns-resolver --all-targets -- -D warnings
python3 -B tools/reference/verify_evidence.py
```

The test binary passed 10 tests, Clippy had no warnings, and the offline
evidence verifier passed 204 tests. The first test build failed with Rust
`E0284` because a test-only expected IPv4 address parse lacked a concrete
type. An explicit `Ipv4Addr` parse corrected that fixture compile error; no
resolver behavior ran in the failed build. The first formatting check also
reported only layout changes, which `cargo +1.99.1 fmt` applied before the
passing check. Neither failed attempt supplies behavioral evidence.

## Current merged `dev` replay after S07 reference capture

After fetching `origin/dev` and `origin/plan`, local `dev` and `origin/dev`
both resolved to `7924b4678bd7002225d4ccb05a99312bb22c6c87`, and the
working tree was clean. The plan was
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. Rust was
`rustc 1.99.1 (58cf8f9c3 2026-10-13)`. `Cargo.lock` SHA-256 remained
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.
The locked offline `tdnsd` build succeeded; its default-feature binary SHA-256
was `81692b2d1a8d3b8689098318fb4be5597ae24f63a131ca7dfadaaeca59ae41ca`.

| Command | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| `cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001 -- --test-threads=1` | 19 | 0 | 0 |
| `cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001` | 2 | 0 | 0 |
| `cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference` | 8 | 0 | 0 |
| `cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding` | 10 | 0 | 0 |

The **39 focused tests passed**. Cases that replay frozen original inputs
used those files unchanged; other cases use controlled synthetic peers.
Together they cover integrated client-wire selection, independent peer routing,
private-view isolation, exact-source admission, cap and zero-source behavior,
IPv4/IPv6 overlaps, natural expiry and REFUSED fallback as specified by each
test. The daemon socket tests still infer warm cache reuse from the reply and
the measured peer quiet window. The in-process resolver test directly counts
two private-view cache entries but cannot inspect entries inside the separate
daemon process. This run supplies no new original-server process or approval;
the complete matched Q043 comparison and independent deviation review remain
open before merged S05/S06 acceptance.

## In-process daemon route cache-state follow-up

The candidate based on local and remote `dev` `b558f513b3f70949e344fb3abb4675e817e7a141`
adds a test in the daemon's `ConfiguredResolver` path. It reads the exact
frozen joint-view client queries from `resolver-ecs-joint-reference.json` in
both recorded arrival orders. Both private routes use the same rule, target
identity and **one** controlled UDP peer, which returns distinct A answers in
the scheduled order despite the same question and public ECS source. This is a
candidate-only stronger view-isolation control; the matched original and
daemon socket replay use two peers. The base forwarder and selected route
clones share the production cache. The entry count was **one** after the first
cold query, **two** after the second,
and **two** after both warm queries in each order. The shared peer received no
warm packet in the 50 ms observer window. The Rust warm public ECS scope remained
zero; the pinned original's warm scope was 32, as documented above.

After fetching `origin/dev` and `origin/plan`, these Rust 1.99.1 locked offline
commands exited zero:

```sh
cargo +1.99.1 fmt --all
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd dns::tests::s05_ecs_001_daemon_route_keeps_two_private_view_cache_entries -- --exact
cargo +1.99.1 clippy --locked --offline -p tdnsd --bin tdnsd --tests -- -D warnings
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd
```

The focused test passed once with zero failures or ignored tests. The full
binary unit suite passed ten tests, and Clippy reported no warnings. Three
earlier test builds failed on test-only type comparisons or inference before
behavior ran; the corrected source passed. This count is
from the in-process daemon route implementation. It does not expose cache
entries inside the separately launched daemon used by the socket test, and it
does not settle independent deviation review or merged S05 acceptance.
