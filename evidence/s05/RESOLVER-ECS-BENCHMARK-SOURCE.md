# S05-ECS-001: inferred ECS from benchmarking-range socket clients

Status: measured original and Rust candidate; privacy deviation pending independent adjudication. This is one bounded Q043 source-range control, not the complete ECS view, validation or encrypted-route matrix.

The [frozen three-client input](resolver-ecs-benchmark-source-inputs.json) sends A queries without client ECS from `198.18.0.31`, `198.18.0.32`, then `198.19.0.33`. The first two share a `/24`; the third lies in a disjoint `/24` within the [IANA Benchmarking `198.18.0.0/15` block](https://www.iana.org/assignments/iana-ipv4-special-registry). The registry marks this block non-globally reachable. The pinned `NetUtilities.IsPrivateIPv4` predicate does not classify it as private, whereas Rust `routable_ecs_source` excludes it. The original and native harnesses use isolated loopback-only namespaces and one controlled local UDP peer; no external resolver is contacted.

| Observation | Pinned original | Rust daemon |
| --- | --- | --- |
| Peer ECS queries | `198.18.0.0/24`, then `198.19.0.0/24` | One query without ECS |
| Peer work for the three clients | `[1, 0, 1]` | `[1, 0, 0]` |
| Client A and public ECS | `192.0.2.84`, TTL 60; no client ECS on all three | Same A, TTL and no ECS on all three |
| Direct cache metadata | Two original A records tagged by the two `/24` prefixes | Unobserved in the separate Rust daemon |

The pinned [original normalized report](resolver-ecs-benchmark-source-reference.json) came from two independent .NET 10 processes `108988` and `109047`, source commit `a569e9dbfeb3a883451fe11fbfbe022bf48f0669`, report SHA-256 `a2ab4bf28a553c673cf425cb4c2c9461afcc92997d2ea408cb2b2dec2855d2e1`. The runner DLL and all four loaded assembly identities and hashes are in the report. Ten deliberate changes were rejected, including both peer ECS prefixes, both direct-cache tags, answer bytes, warm work, process reuse and source or assembly digests. The current [native first report](resolver-ecs-benchmark-source-native-candidate-a.json) and [independent repeat](resolver-ecs-benchmark-source-native-candidate-b.json) used fresh Rust 1.99.1 builds at source `d6f6b90b9ab85f46ada56bccd4a88c094c49da36` with identical daemon SHA-256 `d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`. Daemon PIDs `184118` and `184246` produced equal normalized packets and typed results; five report and two pair controls were rejected. The native report SHA-256 values are `73f6297c3396ccfa21840e938a977a18ab8d851f3c84d3a72ae462e2c65361b5` and `9d9465cbe7ef68c994ae6134e51353d2d746be7017a815eee57de980101492d6`. The [pre-positive-EDE A](resolver-ecs-benchmark-source-native-candidate-ca6c742-a.json) and [B](resolver-ecs-benchmark-source-native-candidate-ca6c742-b.json) reports retain the same result under their earlier source pin.

The [two-client input](resolver-ecs-benchmark-source-two-client-inputs.json), [original report](resolver-ecs-benchmark-source-two-client-reference.json) and [native A](resolver-ecs-benchmark-source-native-two-client-a.json)/[B](resolver-ecs-benchmark-source-native-two-client-b.json) reports remain historical source-bound evidence. They measured only one `/24` and peer work `[1, 0]` in both implementations. The three-client extension shows the partition difference. Both original peer replies deliberately used the same A payload, so an answer-value difference under a source-dependent peer remains unmeasured. The original's direct-cache record enumeration order changed between processes; the comparator checks both complete records, then sorts by prefix only for independent comparison. The first disjoint run failed because the third synthetic address was not bound; the next two provisional pairs exposed the unordered listing assumption. Their raw packets, logs and failures remain ignored under `.reference/resolver-ecs-benchmark-source-runs/`. The first native disjoint run exposed a stale two-client assertion in the harness; its raw packets and failure remain under `.reference/native-ecs-benchmark-source-runs/`.

Reproduce the two strict captures with:

```sh
bash tools/reference/capture_resolver_ecs_benchmark_source.sh
bash tools/reference/capture_native_ecs_benchmark_source.sh
python3 -B tools/reference/compare_resolver_ecs_benchmark_source.py --report evidence/s05/resolver-ecs-benchmark-source-reference.json
python3 -B tools/reference/replay_native_ecs_benchmark_source.py --compare evidence/s05/resolver-ecs-benchmark-source-native-candidate-a.json evidence/s05/resolver-ecs-benchmark-source-native-candidate-b.json
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_matched_private_views_preserve_public_scope_zero -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_private_route_views_keep_distinct_peer_scopes -- --exact
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_ecs_001_native_private_and_inferred_source_policy
```

The Rust privacy rule intentionally shares an unscoped answer across these special-use clients and avoids sending their address prefixes upstream. That measured peer-work and original cache-tag difference remains pending separate policy approval. Direct Rust daemon cache metadata, source-dependent answer values, other special-use ranges, and the wider Q043 matrix remain open.

At source `d6f6b90`, Rust 1.99.1 focused tests `s05_ecs_001_matched_private_views_preserve_public_scope_zero` and `s05_ecs_001_private_route_views_keep_distinct_peer_scopes` each passed one test with zero failures, and `s05_ecs_001_native_private_and_inferred_source_policy` passed one. The first replays frozen original public-ECS/private-view input; the second exercises two view orders and distinct peer scopes. They do not expose separate-daemon cache records or complete validated outbound or encrypted-route ECS coverage.

The production default configured `PeerForwarder` uses `tdns-cache::ScopedCache`, which has global entry and byte caps but no separate per-tuple scoped cap. The opt-in native `--resolver-config` Pool adds a fixed 64-entry ceiling per base key; it prunes expired scopes and declines new cache admission when full. ECS is opted into per native route. This capture exercises neither capacity bound, a trusted downstream source ACL nor a route-specific prefix cap. Those are bounded design questions for the remaining Q043 matrix, not measured defects in this replay.
