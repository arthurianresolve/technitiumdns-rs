# Q043: zero-boundary ECS reference observations

Status: **original packet paths and source-bound Rust daemon comparisons captured; independent deviation review pending**. These three `S05-ECS-001` probes address separate inputs. The [explicit 0NET input](resolver-ecs-explicit-zero-net-inputs.json) sends ordinary client ECS `0.1.2.3/8` with an IPv4 maximum `/24`; the [no-client zero-cap input](resolver-ecs-cap-zero-no-client-inputs.json) sets the maximum to `/0` without client ECS; the [explicit-client zero-cap input](resolver-ecs-cap-zero-explicit-inputs.json) sends `198.51.100.8/24` under that zero maximum.

The [0NET](../../tools/reference/capture_resolver_ecs_explicit_zero_net.sh), [no-client zero-cap](../../tools/reference/capture_resolver_ecs_cap_zero_no_client.sh) and [explicit-client zero-cap](../../tools/reference/capture_resolver_ecs_cap_zero_explicit.sh) wrappers use isolated, loopback-only .NET 10.0.405 reference builds. They require pinned DnsServer `9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, check the executed runner DLL digest, and reuse the original development-only runners. The 0NET path verifies three loaded assembly identities and SHA-256 digests; both zero-cap paths verify four, including BouncyCastle. Exact client and peer DNS packets, direct-cache observations, source blobs and distinct process IDs are checked by their separate comparators.

| Original input | Peer and client observations | Direct cache | Independent capture |
| --- | --- | --- | --- |
| Ordinary explicit `0.1.2.3/8`; maximum `/24` | Peer query ECS source `/8` and response scope `/8`; cold and warm client ECS source/scope `/8`; A `192.0.2.81`, TTL 120; one cold and zero warm peer requests | A `192.0.2.81`, TTL 120, source/scope `/8` | [Normalized report](resolver-ecs-explicit-zero-net-reference.json), SHA-256 `f871a8bb79bc21663fcf6a5752fe4cb3f8b61418d97a2aeea7cd3ea8617666ed`; PIDs `4106484` and `4106539`; runner SHA-256 `1bdd5673afe3998f913a47ecb7da2fb61ab2628e2ada6a010dc63ef142110d90`; seven controls rejected |
| No client ECS from `127.0.0.31`, then `127.0.0.32`; maximum `/0` | No peer or client ECS; A `192.0.2.82`, TTL 60; peer requests `[1, 0]`; no late request in 80 ms | A `192.0.2.82`, TTL 60, ECS property present but null | [Normalized report](resolver-ecs-cap-zero-no-client-reference.json), SHA-256 `e4f60d8cba6609ca7e0350571f68ddef422e5fc37a4f1f6f9ab42e9a0ac2ac10`; PIDs `4106870` and `4106925`; runner SHA-256 `10692e63bdb4ab9d058b986e9ecae73ba715473d283ddd93eb55d53b14ce8f45`; seven controls rejected |
| Explicit client `198.51.100.8/24` from two loopback sockets; maximum `/0` | Peer query and response ECS source/scope `/0`; cold client source/scope `/0`, warm client source `/24` scope `/0`; A `192.0.2.83`, TTL 60; peer requests `[1, 0]` | A `192.0.2.83`, TTL 60, source/scope `/0` | [Normalized report](resolver-ecs-cap-zero-explicit-reference.json), SHA-256 `c114779f85fabe514a8b931a8670cfe22370e8fb283019a991b4b2045648536a`; PIDs `42043` and `42099`; runner SHA-256 `4b58d6221c31f164e132e6ed36e22bd055f6a52e3c62af36422ef98e1f4a23e6`; nine controls rejected |

The first two final captures used committed source `2a52ad356d2b6e988fd30fe4b303090c5fa243e4` for both process pairs. An earlier explicit 0NET pair at source `ff70c8a` returned the **same DNS packets, cache fields and peer count**, but the provisional comparator compared randomized peer DNS IDs before normalization. It exited with `explicit 0NET independent trial differs`. Its raw observations and failure remain under ignored `.reference/resolver-ecs-explicit-zero-net-runs/run.EYs3gF/`. The corrected comparator verifies each raw DNS ID and packet first, then zeros only that ID and the validated loopback source port before independent comparison. The final raw runs remain ignored under `.reference/resolver-ecs-explicit-zero-net-runs/run.4t2Ksb/` and `.reference/resolver-ecs-cap-zero-no-client-runs/run.gJYIUP/`; only normalized reports are committed. The explicit-client zero-cap provisional pair at source `7d6e1c3` and strict pair at source `a5136be851afca8b941e608ba50337e08ab9c45d` returned identical normalized DNS packets, peer work and direct cache state. The strict pair ran in two fresh processes (`42043`, `42099`) with immutable runner SHA-256 `4b58d6221c31f164e132e6ed36e22bd055f6a52e3c62af36422ef98e1f4a23e6`, checked four loaded assembly digests and rejected nine cause-specific controls. Provisional raw `.reference/resolver-ecs-cap-zero-explicit-runs/run.MFKOqi/` and strict raw `run.bSPcDV/` remain ignored; only the strict normalized report is committed.

The [pinned resolver decision](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4870-L4950) and [private-address predicate](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/NetUtilities.cs#L32-L91) explain why the explicit `0.0.0.0/8` prefix is eligible in the pinned server. The Rust [native ECS policy](../../crates/tdns-resolver/src/native.rs) deliberately withholds the special-use `0.0.0.0/8` prefix upstream and keeps the client-facing reply scoped to zero. Its [config validation](../../crates/tdns-resolver/src/config.rs) accepts an ECS-enabled native route with a zero maximum. The zero-cap reference used the pinned server's default UDP forwarder, so it establishes original setting acceptance and no-client behavior, not an identical project-owned native-route configuration. The [later 0NET observer pair](cache-state/explicit_0net.json) records unscoped publication and warm selection; independent review remains open.

The historical `ca4bb4d` [run A](resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-a.json) and independent [run B](resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-b.json) use exact `0.1.2.3/8` client queries on the native UDP route. A fresh locked offline Rust 1.99.1 build at source `ca4bb4df87b6ac468fff97c59b8f843652bd146e` produced daemon SHA-256 `aafa8693e604d9c09698982525aed3888eaabee5ce62c4f4261f4bd02feda86d`. Four distinct daemons (`4177488`, `4177489`, `4177664`, `4177665`) returned the same normalized result: no peer ECS, client source `/8` scope `/0` on both cold and warm replies, A `192.0.2.81` TTL 120, peer requests `[1, 0]`, and no late peer request. A separate native ECS-enabled route with IPv4 maximum `/0` exited with `tdnsd: native ECS requires positive source caps` before either readiness message. The two report SHA-256 digests are `ab46578204abb926006d10a751e1f9f9faee8963a0843729008c492d33630cff` and `a2fee89a50477f2665c554d8ba98e11c3ed930127461f3f51c271f904503329d`. Six report mutations and two cross-pair identity mutations were rejected. Raw packets and process traces remain ignored under `.reference/native-ecs-zero-boundary-runs/`; only normalized reports are committed.

The current [run A](resolver-ecs-zero-boundaries-native-candidate-a.json) and [run B](resolver-ecs-zero-boundaries-native-candidate-b.json) at source `d6f6b90b9ab85f46ada56bccd4a88c094c49da36` used immutable daemon SHA-256 `d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2` and four distinct PIDs `163335`, `163336`, `163500`, `163501`. Both replayed the same packet and startup results, with six report and two pair controls rejected. Their normalized SHA-256 digests are `4b870c7b746c30e720062218844710c381760238906d2494f2d8098b5f42e86e` and `a7f9afb9a526b80fc8287e513716c338d81722e4193f0d04e931c38ec4c40aea`. The `e3db628` pair is retained as historical source-bound evidence; raw packets remain ignored under `.reference/native-ecs-zero-boundary-runs/capture.Nd71WT/`.
At source `00d53927e28fa860504295690b0d19832b810a58`, the historical native zero-cap pair each exercised a no-client-ECS route and an explicit `198.51.100.8/24` client over separate native daemons. Both runs accepted the configured `/0` cap. The no-client route sent no ECS upstream and served the warm answer with peer counts `[1, 0]`. The explicit-client route sent upstream ECS source `/0`, returned that client's canonical `/24` ECS with scope `/0` on both cold and warm replies, and served the warm answer with peer counts `[1, 0]`. The pinned original instead returned client source/scope `/0` cold, then source `/24` scope `/0` warm; this wire difference remains for independent review. Four distinct daemon PIDs were used (`2347183`, `2347184`, `2347625`, `2347641`), seven controls per run and two cross-run controls were rejected, and both answers had TTL 60. The normalized pair report had SHA-256 `b183cffb8898058377d7be3e91e6f459f490fbf89478e983c630202512aa73d4`; both reports used daemon SHA-256 `76779417ac242e01486aa5005b83849b0f2f2524031a45e2c22d80a6ffdd5469`. These historical runs contain no direct Rust cache metadata; warm reuse is verified by the independent peer observer.

The historical `f2ed9595af75661e1fc5ba13a1f5e5571cb94247` replay followed scoped-cache maintenance. Two fresh runs again accepted both `/0` routes; explicit-client runs sent ECS source `/0`, echoed client `/24` with scope `/0` cold and warm, and made peer requests `[1, 0]`. Four distinct daemons (`2996407`, `2996408`, `2996846`, `2996847`) rejected seven per-run and two pair controls. Its pair report SHA-256 was `5883fb00954cc8809d1565dd3283db82487fae0db964d71497851b194d511b4f`, with daemon SHA-256 `df1b0121efd9e38b14e9b917c352da43f978ba12f71a0080d7a33c68e6b1c5e2`.

The `bd90384` replay is retained as historical evidence. At source `738fbd11582e4b3c862d131093222a7a6089d740`, the native zero-cap capture was repeated after the Q027 regression-test alignment. Two fresh runs again accepted both `/0` routes; the explicit-client runs sent ECS source `/0`, echoed client `/24` with scope `/0` cold and warm, and made peer requests `[1, 0]`. Four distinct daemons (`3290445`, `3290446`, `3290884`, `3290885`) rejected seven per-run and two pair controls. The pair report SHA-256 was `9ce23c98f775882c08fb605d158d518484caca4879efe60421afdde6de8ae7d2`, with daemon SHA-256 `fef45d2564e493d8d4cfb8f15155f7937f4c8ec107b8a9f808a125ed5e45aa32`. These historical runs contain no direct Rust cache metadata. The [later stock/observer matrix](native-zero-coexistence/README.md) measures coexistence, selection and independent expiry directly; independent review of the cold client ECS echo difference remains open.

At source `380dab56066197fecb248bf0220d46370a676234`, both native zero-cap runs repeated the typed client and peer observations from the earlier pair. The explicit-client route sent upstream source `/0` and echoed client source `/24` with scope `/0`. Both routes made one cold request and zero warm peer requests. The four daemon PIDs were 3387627, 3387654, 3388269, 3388294. The daemon SHA-256 is `b6e8dd57040bbc16723ac956f6ee91077e882e3011b0b39a1a5acf9cb1c14313`, and the [pair report](resolver-ecs-cap-zero-native-candidate-pair.json) SHA-256 is `33b61c765084eb9ba3a309c0b9a9aa13760801247ac42d9d06f429892f1a62bd`. Seven per-run and two pair controls were rejected.

The historical `d6f6b90` packet path supports `S05-NATIVE-ECS-EXPLICIT-0NET` and the former pre-readiness rejection. The paired replay supports the accepted `/0` configuration and explicit-client packet path for `S05-NATIVE-ECS-CAP0`. The [cache observer](#native-cache-publication-and-warm-selection) measured retained state separately.

Reproduce the original captures only in the isolated development environment:

```sh
bash tools/reference/capture_resolver_ecs_explicit_zero_net.sh
bash tools/reference/capture_resolver_ecs_cap_zero_no_client.sh
bash tools/reference/capture_resolver_ecs_cap_zero_explicit.sh
python3 -B tools/reference/compare_resolver_ecs_explicit_zero_net.py --report evidence/s05/resolver-ecs-explicit-zero-net-reference.json
python3 -B tools/reference/compare_resolver_ecs_cap_zero_no_client.py --report evidence/s05/resolver-ecs-cap-zero-no-client-reference.json
python3 -B tools/reference/compare_resolver_ecs_cap_zero_explicit.py --report evidence/s05/resolver-ecs-cap-zero-explicit-reference.json
bash tools/reference/capture_native_ecs_cap_zero.sh
python3 -B tools/reference/replay_native_ecs_cap_zero.py --compare evidence/s05/resolver-ecs-cap-zero-native-candidate-a.json evidence/s05/resolver-ecs-cap-zero-native-candidate-b.json
python3 -B tools/reference/replay_native_ecs_zero_boundaries.py --compare evidence/s05/resolver-ecs-zero-boundaries-native-candidate-a.json evidence/s05/resolver-ecs-zero-boundaries-native-candidate-b.json
python3 -B tools/reference/verify_evidence.py
```

Offline validation uses Python and committed source history, with no .NET runtime or DNS daemon. It verifies source freshness, frozen inputs, loaded assembly hashes, exact packet fields, direct-cache fields, process separation and cause-specific negative controls. These observations do not close Q043 or approve either deviation.

## Native cache publication and warm selection

The observer at `7d7a80e` replayed the same frozen inputs after the EDNS padding
change. It ran the two schedules twice with the stock daemon and twice with a
disposable cache observer, using eight distinct daemon processes and isolated
loopback networks. The instrumented and stock runs matched on the client
replies, upstream packets and request counts of `[1, 0]` for both schedules.
[Source and observations](resolver-ecs-cap-zero-cache-7d7a80e.json)

| Input under the configured `/0` cap | Pinned C# direct-cache observation | Rust publication and warm selection |
|---|---|---|
| No client ECS | Unscoped A at TTL 60 | One unscoped A at TTL 60 |
| Explicit client `198.51.100.0/24` | A tagged `0.0.0.0/0` at TTL 60 | One covering `0.0.0.0/0` entry at TTL 60 with the upstream source capped to `/0` |

Both Rust runs observed fresh entries and zero failures, active lookups or
retry state at publication and warm selection. The verifier rejected an
exact-source classification substituted for the covering entry, a missing
cache observation, a reused daemon PID and an altered observer digest.

The original cold explicit-client reply used source `/0`. Rust preserved
the client's `/24` with scope `/0` on both replies. This wire difference,
the remaining Q043 matrix and independent review stay open.

```sh
python3 -B tools/reference/observe_zero_cap_cache.py --capture
python3 -B tools/reference/observe_zero_cap_cache.py --verify evidence/s05/resolver-ecs-cap-zero-cache-7d7a80e.json
```

## Signed encrypted comparison

The [signed DoT and DoH replay at `5747c30`](RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md) repeats cap-zero through both ECS families. It directly observes route-local covering cache reuse and the pinned original's extra unscoped entry after an explicit source-zero query.
