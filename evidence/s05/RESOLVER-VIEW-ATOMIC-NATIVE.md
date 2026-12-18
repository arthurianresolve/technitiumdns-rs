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
fresh loopback-only network namespaces. Raw wire and process configuration
remain ignored under `.reference/native-view-atomic-runs/capture.3l3vwu/`.

The normalized [first](resolver-view-atomic-native-candidate-a.json) and
[second](resolver-view-atomic-native-candidate-b.json) reports are bound to
source commit `83df914`, daemon SHA-256
`9adf4b988fc9dee99b52a7e5b225a264b37a815cf320d7ff8f58080cb5306b74`,
and six distinct daemon processes (`3962489`, `3962541`, `3962577`,
`3962821`, `3962880`, `3962965`). The report hashes are
`0971ace068ee078103c2a3dddd248c40f7b36edba7a66e16e495e8306f7cc3ef`
and `3ca735003be46f39d6e8b10bc515ad863b9fa11382016ccb2c99f9e593d02f05`.
The two normalized results match after excluding process IDs. Four controls
changed cold peer attribution, removed held-miss overlap, introduced warm
peer work and reused a process ID; all were rejected.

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
```

The offline commands verify the frozen input and original-reference digests,
committed source blobs, candidate observations, process independence and
negative controls. They do not need .NET or a DNS daemon.
