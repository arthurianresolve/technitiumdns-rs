# S05-STALE-SCOPE-BROAD: broad TTL-zero refresh over a live narrow scope

Status: **original, pre-change Rust and corrected Rust daemon pairs measured;
independent behavioral approval pending**. The
[frozen synthetic input](resolver-stale-broad-fallback-inputs.json) sends five
ECS queries through loopback-only UDP peers. The original process runs and
Rust daemon runs share the exact client query bytes and controlled peer reply
bytes, except for each peer's randomized transaction ID. No production DNS
server was contacted.

| Step | Original client / peer requests | Rust before fix | Rust after fix |
| --- | --- | --- | --- |
| Prime `/24` A1 TTL 60 | `192.0.2.1` TTL 60 / 1 | Same | Same |
| Prime sibling `/16` A2 TTL 1 | `192.0.2.2` TTL 1 / 1 | Same | Same |
| After 1.1 s, refresh `/16` with A3 TTL 0 | `192.0.2.3` TTL 30 / 1 | A3 TTL 0 / 1 | A3 TTL 0 / 1 |
| Read covered `/24`, peer fallback A9 available | `192.0.2.9` TTL 60 / **1** | old A1 TTL 59 / **0** | A9 TTL 60 / **1** |
| Read broad after zero, peer fallback A4 available | `192.0.2.4` TTL 60 / 1 | Same | Same |

The original [normalized report](resolver-stale-broad-fallback-reference.json)
also contains **direct original cache tags**. After the A3 TTL-zero refresh,
the `/16` A3 had `original_ttl=0`, `stale=true`, `expired=true`; the older
`/24` A1 remained tagged `original_ttl=60`, `ttl=59`, `stale=false`,
`expired=false`. Despite that live narrow record, the next covered query went
to the peer and returned A9. The [pinned-source review](cache-state/SOURCE-SELECTION.md) explains why
the original selects the shorter scope before checking its freshness and
does not reconsider the live narrow record.
The Rust [first pre-change report](resolver-stale-broad-fallback-native-prefix-a.json),
[repeat](resolver-stale-broad-fallback-native-prefix-b.json) and
[pair comparison](resolver-stale-broad-fallback-native-prefix-pair.json)
measure the old narrow A1 warm hit. Direct Rust daemon cache metadata is
**unobserved**; zero peer work on that one read is measured.
The [corrected first report](resolver-stale-broad-fallback-native-current-a.json),
[repeat](resolver-stale-broad-fallback-native-current-b.json) and
[pair comparison](resolver-stale-broad-fallback-native-current-pair.json)
measure a new peer request and A9 on the covered read. This matches the
original client and peer outcome, but does not prove that the two caches use
the same internal invalidation mechanism.

The original pair used committed source `893ecdb`, .NET 10 SDK `10.0.405`,
independent processes `215216` and `215276`, and executed runner DLL SHA-256
`be85e5d38e086ab03247e17603c294d59f5416f9b3c26b94a2a30e1e5ad179c3`.
It checked the three loaded assembly hashes against pinned S00/S04 inventories
and rejected eight deliberate mutations. The Rust pair used source `d0f4595`,
Rust 1.99.1, separate isolated daemons `223689` and `223797`, executable
SHA-256 `d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`,
and seven deliberate mutations. Both pairs agreed within the stated
two-second TTL bound. The original report SHA-256 is
`b92654db601055e2d263fac7e05fcc56eade569f9b862c7acb8be06d267aa162`.
The native generator checks five client-query SHA-256 values recalculated from
**both** original raw processes and rebinds only the peer DNS ID from the
committed normalized reply. The original raw capture and native raw packets,
build logs and runtime configuration remain ignored under
`.reference/resolver-stale-broad-fallback-runs/run.QqlCtJ/` and
`.reference/native-stale-broad-fallback-runs/capture.DKs67e/`.

The corrected pair used committed source `f8901a2`, locked offline Rust
1.99.1, binary SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`,
independent daemon PIDs `285403` and `285591`, and seven rejected mutation
controls. Its ignored raw runs and build log are under
`.reference/native-stale-broad-fallback-runs/capture.G7rQge/`.

Commit `b9965e2` implements the narrow rule in
[`Pool::publish`](../../crates/tdns-resolver/src/pool.rs): a **TTL-zero positive
covering** ECS answer without a diagnostic invalidates overlapping covering
scopes under the same base key. Disjoint and exact-source scopes remain, and
the focused Rust regressions cover these guards. The original direct
observation retained the narrow record after the broad refresh, so internal
state still differs or is unobserved on Rust; no direct-state parity is
claimed. Ordinary nonzero overlap needs distinct review.
The older Rust TTL-zero client TTL difference is already tracked in
[cache admission review](CACHE-ADMISSION-REVIEW.md).

Reproduce the two strict pairs and offline report checks:

```sh
bash tools/reference/capture_resolver_stale_broad_fallback.sh
python3 -B tools/reference/compare_resolver_stale_broad_fallback.py --report \
  evidence/s05/resolver-stale-broad-fallback-reference.json
bash tools/reference/capture_native_stale_broad_fallback.sh
python3 -B tools/reference/replay_native_stale_broad_fallback.py --compare \
  evidence/s05/resolver-stale-broad-fallback-native-current-a.json \
  evidence/s05/resolver-stale-broad-fallback-native-current-b.json
```

S05-STALE-SCOPE and Q027 remain open pending independent state-policy review,
the changed-CNAME-scope adjudication and integrated acceptance.

The [current direct cache pair](cache-state/stale_broad_fallback.json) now
records removal of overlapping Rust scopes and subsequent fresh
publications. Historical packet-only runs above did not observe that state.
