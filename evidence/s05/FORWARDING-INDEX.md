# S05-FORWARD-001 · Indexed Advanced Forwarding selection

Status: the [current original/index/prior-scan comparison](forwarding-index-current/README.md)
qualifies its selector and physical UDP scope. Broader integrated acceptance,
reload/load qualification and independent review remain open. The historical
selector diagnostic below ran against `dev` at `4bf9c1691294a3b3baa6987dd7773acdc1bbb058`;
its candidate was then rebased onto `c6810ee526a411dea599d926408bd8e7c399aa30`.

[OxiDNS at `c9daa98`](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/src/core/rule_matcher/domain.rs) uses a reversed-label trie for domain-set membership. The [Rust forwarding policy](../../crates/tdns-policy/src/forwarding.rs) previously scanned every configured rule on each selection. The new [immutable index](../../crates/tdns-policy/src/forwarding/index.rs) stores rule and domain positions so it can retain the pinned server's declaration-order and multi-domain precedence. AdGuard upstream-file selection continues through its existing selector.

The [deterministic differential regression](../../crates/tdns-policy/src/forwarding/index.rs) compared 1,200 index selections with the prior Rust scan over root, catch-all, wildcard, exact, duplicate, uppercase and multi-domain cases. The full `tdns-policy` suite, `tdns-engine --test forwarding`, and all 54 `tdnsd --test forwarding_config` tests passed on locked Rust 1.99.1. Existing S05-FORWARD-001 pinned-reference captures remain the independent behavioral expectation. This run does not re-capture the C# server.

The [selector probe](../../crates/tdns-policy/examples/selector_probe.rs) imports one group from synthetic JSON, alternating a last-entry hit with a shared-suffix miss. It warms 2,048 selections and times 8,192 per process. Five paired repetitions alternated baseline and index order on one pinned AMD Ryzen 7 5800U CPU under Linux 6.12.121, Rust 1.99.1, locked release builds. The probe SHA-256 is `59f99a3c2f707c583d71941ce96c111f82a38115c7d0db82414361ab74cdd804`. [Raw paired samples](forwarding-index-samples.tsv)

| Domains | Baseline median ns/selection | Index median ns/selection | Observed ratio |
|---:|---:|---:|---:|
| 8 | 324.6 | 114.2 | 2.8× |
| 128 | 4,770.1 | 109.3 | 43.6× |
| 1,024 | 38,111.6 | 109.1 | 349.3× |

These are historical selector measurements for this corpus. The later
[paired daemon comparison](forwarding-index-current/README.md) supplies functional
peer and cache-view observations. Daemon tail latency, resident memory under
sustained load and policy reload cost remain unmeasured. The functional replay
does not extend these selector timing claims or close S05 integration review.
