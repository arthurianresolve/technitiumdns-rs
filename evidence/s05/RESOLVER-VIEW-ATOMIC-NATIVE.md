# S05-VIEW-001/002 matched native view replay

Status: **candidate observation passed; S05-VIEW-ATOMIC review pending**. The
frozen [inputs](resolver-views-inputs.json) and pinned-original
[reference](resolver-views-reference.json) were written independently of this
Rust candidate. The original advanced-forwarding app selected two private
views for the same A question. After simultaneous cold misses, five of six
original processes retained only one of two directly observed cache entries;
one retained both. A warm query for a missing entry made one more peer request.
That first-write variation is a measured cache-state outcome. The suggested
unsynchronized dictionary publication in the pinned source is an inference.

The [native replay](../../tools/reference/replay_native_view_atomic.py) used
the same question, client and peer addresses, answer patterns, order, held
cold-miss overlap, 100 ms settling window and 50 ms quiet window through
`tdnsd --resolver-config`. The route configuration is Rust-native, rather than
the original app's configuration artifact. The
[capture wrapper](../../tools/reference/capture_native_view_atomic.sh) built
`tdnsd` with Rust 1.99.1, `--locked --offline`, in a fresh ignored Cargo
target directory. It checked the executable SHA-256 before and after two
fresh loopback-only network namespaces. Build logs and paths remain under
`.reference/native-view-atomic-runs/capture.SIHwtd/`; raw wire and process
configuration remain under the ignored `run.kp8wgbqk/` and `run._zbo27jj/`
directories beside it. The prior [first](resolver-view-atomic-native-pre-udp-a.json)
and [second](resolver-view-atomic-native-pre-udp-b.json) reports remain
available for historical offline validation.
The build used `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_INCREMENTAL=0`
without changing the host toolchain. An earlier fresh build failed when
concurrent generated Cargo targets filled the filesystem; its build log is
retained under `.reference/native-view-atomic-runs/capture.dYLOXB/` and only
its generated target directory was cleaned before this successful rerun.

The [pre-final first](resolver-view-atomic-native-candidate-a-pre-final.json)
and [second](resolver-view-atomic-native-candidate-b-pre-final.json) preserve
the `0f1770f` source-bound replay. The pre-scope normalized
[first](resolver-view-atomic-native-candidate-a-pre-scope.json) and
[second](resolver-view-atomic-native-candidate-b-pre-scope.json) reports are bound to
source commit `fd39f5c09bbbdb0d72a23900a80390b8de2a7eeb`, daemon SHA-256
`d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`,
and six distinct daemon processes (`200415`, `200416`, `200419`,
`200481`, `200482`, `200483`). The report hashes are
`5add6fbdefe0080dd057c2c6d7dc0a7443a5f64c1540fe3932e7526646689cb3`
and `bba1ac432afacd2c253a707a593401f3e1db654f1c1d4f1380562a7764182aa6`.
The two normalized results match after excluding process IDs. Four controls
changed cold peer attribution, removed held-miss overlap, introduced warm
peer work and reused a process ID; all were rejected.

The [current first](resolver-view-atomic-native-candidate-a.json) and
[second](resolver-view-atomic-native-candidate-b.json) pin source
`5252a9ae24dbe55fe48fcc114b765e3d2c41620f`, daemon SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`,
and six distinct daemon PIDs `329843`, `329844`, `329845`, `329909`,
`329910`, `329911`. Their typed results and reference comparisons match
the pre-scope reports. Four controls were rejected; A/B SHA-256 values are
`2c18a4d64d5fa14972bf83a0922c9c5066c31d00e71435f1121fde49d0fe8cf5`
and `db7512e02becccae948027c181220dee90398224c1255a6e724ec955a7ca3c00`.
Raw observations remain ignored under `.reference/native-view-atomic-runs/run.7egdm_jj/`
and `run.8p8iamev/`. Direct Rust cache records remain unobserved.

| Schedule | Rust cold answers | Rust peer work, cold then warm | Original first-write state |
| --- | --- | --- | --- |
| Equal addresses, first view held | `192.0.2.1`, `192.0.2.1` | `[1,1]`, then `[0,0]` | Both original captures initially lacked one cache entry. |
| Different addresses, first view held | `192.0.2.1`, `192.0.2.2` | `[1,1]`, then `[0,0]` | Original captures varied between one and two entries. |
| Different addresses, second view held | `192.0.2.1`, `192.0.2.2` | `[1,1]`, then `[0,0]` | Original captures initially lacked one entry. |

Each Rust cold and warm reply had the intended A address, TTL 60, NOERROR,
AD/CD clear and no client ECS. Both peers observed the selected view's query
from `127.0.0.1`; neither observed a warm query through the quiet window.
These are functional warm-hit observations. The replay has no direct Rust
cache-record observer, so its cache metadata is **unobserved**, not measured
as two records. The result supports retaining both useful view answers
without reproducing the original warm miss, but independent adjudication and
current integrated S05/S06 acceptance remain open.

Reproduce after `git fetch origin` from the repository root:

```sh
bash tools/reference/capture_native_view_atomic.sh
python3 -B tools/reference/replay_native_view_atomic.py --report evidence/s05/resolver-view-atomic-native-candidate-a.json
python3 -B tools/reference/replay_native_view_atomic.py --report evidence/s05/resolver-view-atomic-native-candidate-b.json
python3 -B tools/reference/replay_native_view_atomic.py --compare evidence/s05/resolver-view-atomic-native-candidate-a.json evidence/s05/resolver-view-atomic-native-candidate-b.json
python3 -B tools/reference/replay_native_view_atomic.py --historical-report evidence/s05/resolver-view-atomic-native-pre-udp-a.json
python3 -B tools/reference/replay_native_view_atomic.py --historical-report evidence/s05/resolver-view-atomic-native-pre-udp-b.json
```

The offline commands verify the frozen input and original-reference digests,
committed source blobs, candidate observations, process independence and
negative controls. They do not need .NET or a DNS daemon.
