# S04 current-input reconciliation after Q046

The wire dependency of the CNAME policy test changed after the previous
measurement. A fresh locked Rust 1.99.1 run and a separate instrumented
nightly-2026-11-09 test build at `fb8e0476` executed all four CNAME profiles.
Raw profiles and their LLVM replay reproduced the original client observations,
branch paths, occurrence mapping, three candidate pairs and rejection controls.
The report binds the actual new source, compiler, binary and profile digests.

The IPv6 listener, forwarding and report-mode reports retain the exact bytes
and producer commits of `policy-accf4b56`. Every declared input for those three
scoped tests still matches the current checkout byte for byte. They were not
relabelled as fresh runs, and they make no claim about changed runtime paths
outside their recorded inputs. The previous four-report set remains pinned.

The [new feed replay](../feed-status/decisions-68dc24e0.json) used optimized
instrumented executable SHA-256
`17f471c5764060613e14bc0c88e0c4bcaeb47c85ab61c2d0e90110a5d38e8841`
from the [current S03 cohort](../../s03/current-refresh-68dc24e0/README.md).
Both nine-case passes ran in an isolated loopback namespace with fresh daemons
and independent warm seed processes. All 18 recorded profiles replayed against
the compiled inventory's five feed conditions. Generations, HTTP validators,
publication decisions and branch counts matched the unchanged expectations.
Four proposed feed pairs remain unaccepted.

```sh
python3 -B tools/reference/verify_current_policy.py
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_current_feed_decisions.py tools/reference/test_current_slices.py
```

Fresh CNAME reproduction uses `tools/decision-coverage/s04_cname.py` with a
separate MSRV target and fresh optional instrumented test target. Feed
reproduction uses `s04_feed.py` with the current instrumented daemon and its
actual build root, followed by `--replay` to reconstruct the report from retained
raw profiles. Neither workflow changes the host default toolchain. Raw compiler
streams, profiles and binaries remain in ignored storage.

This closes the stale S04 source/executable gates for these scopes. It does not
accept MC/DC pairs, grant a release denominator, resolve Q047 management
compatibility, approve a deviation or accept S04.
