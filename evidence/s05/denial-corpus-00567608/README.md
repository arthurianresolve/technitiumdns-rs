# Current-source ordinary DNSSEC denial replay

The [report](report.json.gz) replays the frozen 77-profile ordinary denial
schedule in forward and reverse order against the source-bound stock daemon
recorded in [build.json](build.json). The harness ran 154 fresh daemon
processes, collected 322 client replies and observed 878 physical upstream
queries. It used the current runtime at capture commit
`0504957bab479cb7a7a80eded6a9d0e522f7a698`; the daemon build was produced
from runtime source `005676088431d1a6f5a022b5c4a8ae04e1c8dbeb`.

The schedule includes the 40 mapped RFC 8198 review cases and 19 additional
ordinary-denial controls. It adds no accepted corpus IDs and does not qualify
aggressive proof admission. The [previous report](../denial-corpus-ee75756b/report.json.gz)
remains pinned as an archive. Q040 compatibility review, remaining scope work,
independent review and slice acceptance stay open.

The current report passes `tools/reference/verify_denial_corpus.py`. The
reproduction command uses the recorded binary and build digest in an isolated
user and network namespace. The Python invocation overrides the old build
digest constant in memory; the capture implementation and its source-pinned
dependencies remain unchanged:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B -c '
import sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, "tools/reference")
import capture_denial_corpus as capture
capture.BUILD_SHA = "fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636"
capture.capture(SimpleNamespace(
    binary=Path(".reference/current-source-00567608-build/tdnsd"),
    build=Path("evidence/s05/denial-corpus-00567608/build.json"),
    output=Path(".reference/denial-corpus-00567608-capture"),
))'
```

Raw per-process logs remain under ignored `.reference/`.
