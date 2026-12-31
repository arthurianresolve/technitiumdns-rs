# Current-source signed validation lifetimes

The [paired lifetime report](lifetimes.json.gz) replays the frozen six-case
Q040 signed validation schedule in both orders against the rebuilt historical
baseline and current-source daemon. It records 104 fresh processes, 392
client replies, 52 independent trust anchors, and 446 versus 448 physical
upstream queries for the baseline and current daemon. The verifier checks
signature identity and lifetime, denial proofs, response TTLs, peer work and
cache resource accounting. The current daemon is the source-bound
[00567608 build](../denial-corpus-00567608/build.json); the baseline build is
recorded separately at its pinned source commit.

This cohort is bound to source commit
`f2f1054b1dcc8cbd496f703cf04d5d6637013d17`. The previous lifetime report
remains an archive and cannot qualify current-source behavior. Q040 review,
the other scope gaps and slice acceptance remain open.

The current capture reused the verified baseline build from the local isolated
worktree and current daemon, with the old build selector overridden in memory
for the capture only:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B -c '
from pathlib import Path
from types import SimpleNamespace
import sys
sys.path.insert(0, "tools/reference")
import capture_validation_lifetimes as capture
capture.AFTER = Path("evidence/s05/denial-corpus-00567608/build.json")
capture.capture(SimpleNamespace(
    before=Path(".reference/q040-validation-before-608c18b/build/tdnsd"),
    after=Path(".reference/current-source-00567608-build/tdnsd"),
    output=Path(".reference/q040-validation-lifetimes-current-f2f1054b/lifetimes.json.gz"),
))'
```

Raw per-process logs and the baseline build workspace remain under ignored
`.reference/`.
