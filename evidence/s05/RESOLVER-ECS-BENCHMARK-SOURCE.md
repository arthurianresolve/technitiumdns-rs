# S05-ECS-001: inferred ECS from benchmarking-range socket clients

Status: measured original and Rust candidate; privacy deviation pending independent adjudication. This is one bounded Q043 source-range control, not the complete ECS view, validation or encrypted-route matrix.

The [frozen three-client input](resolver-ecs-benchmark-source-inputs.json) sends A queries without client ECS from `198.18.0.31`, `198.18.0.32`, then `198.19.0.33`. The first two share a `/24`; the third lies in a disjoint `/24` within the [IANA Benchmarking `198.18.0.0/15` block](https://www.iana.org/assignments/iana-ipv4-special-registry). The registry marks this block non-globally reachable. The pinned `NetUtilities.IsPrivateIPv4` predicate does not classify it as private, whereas Rust `routable_ecs_source` excludes it. The original and native harnesses use isolated loopback-only namespaces and one controlled local UDP peer; no external resolver is contacted.

| Observation | Pinned original | Rust daemon |
| --- | --- | --- |
| Peer ECS queries | `198.18.0.0/24`, then `198.19.0.0/24` | One query without ECS |
| Peer work for the three clients | `[1, 0, 1]` | `[1, 0, 0]` |
| Client A and public ECS | `192.0.2.84`, TTL 60; no client ECS on all three | Same A, TTL and no ECS on all three |
| Direct cache metadata | Two original A records tagged by the two `/24` prefixes | Unobserved in the separate Rust daemon |

The pinned [original normalized report](resolver-ecs-benchmark-source-reference.json) came from two independent .NET 10 processes `108988` and `109047`, source commit `a569e9dbfeb3a883451fe11fbfbe022bf48f0669`, report SHA-256 `a2ab4bf28a553c673cf425cb4c2c9461afcc92997d2ea408cb2b2dec2855d2e1`. The runner DLL and all four loaded assembly identities and hashes are in the report. Ten deliberate changes were rejected, including both peer ECS prefixes, both direct-cache tags, answer bytes, warm work, process reuse and source or assembly digests. The [native first report](resolver-ecs-benchmark-source-native-candidate-a.json) and [independent repeat](resolver-ecs-benchmark-source-native-candidate-b.json) used fresh Rust 1.99.1 builds at source `ca6c742441e85a5722b0c37dd4037f488c2dabe8` with identical daemon SHA-256 `554db87a4a309314b0cedc4455ff245947b2defb7c1dde356fb5eec713ba08e9`. Daemon PIDs `118300` and `118444` produced equal normalized packets and typed results; five report and two pair controls were rejected. The native report SHA-256 values are `0996d67d4ed192b8e2d45bce0f8a60a5491a90dd557e4fb0b4d45f6e710a86cc` and `5639b8613d015b09cbb74289b82d42f775137d2670081f7e01d93c0cc9a7f551`.

The [two-client input](resolver-ecs-benchmark-source-two-client-inputs.json), [original report](resolver-ecs-benchmark-source-two-client-reference.json) and [native A](resolver-ecs-benchmark-source-native-two-client-a.json)/[B](resolver-ecs-benchmark-source-native-two-client-b.json) reports remain historical source-bound evidence. They measured only one `/24` and peer work `[1, 0]` in both implementations. The three-client extension shows the partition difference. Both original peer replies deliberately used the same A payload, so an answer-value difference under a source-dependent peer remains unmeasured. The original's direct-cache record enumeration order changed between processes; the comparator checks both complete records, then sorts by prefix only for independent comparison. The first disjoint run failed because the third synthetic address was not bound; the next two provisional pairs exposed the unordered listing assumption. Their raw packets, logs and failures remain ignored under `.reference/resolver-ecs-benchmark-source-runs/`. The first native disjoint run exposed a stale two-client assertion in the harness; its raw packets and failure remain under `.reference/native-ecs-benchmark-source-runs/`.

Reproduce the two strict captures with:

```sh
bash tools/reference/capture_resolver_ecs_benchmark_source.sh
bash tools/reference/capture_native_ecs_benchmark_source.sh
python3 -B tools/reference/compare_resolver_ecs_benchmark_source.py --report evidence/s05/resolver-ecs-benchmark-source-reference.json
python3 -B tools/reference/replay_native_ecs_benchmark_source.py --compare evidence/s05/resolver-ecs-benchmark-source-native-candidate-a.json evidence/s05/resolver-ecs-benchmark-source-native-candidate-b.json
```

The Rust privacy rule intentionally shares an unscoped answer across these special-use clients and avoids sending their address prefixes upstream. That measured peer-work and original cache-tag difference remains pending separate policy approval. Direct Rust daemon cache metadata, source-dependent answer values, other special-use ranges, and the wider Q043 matrix remain open.
