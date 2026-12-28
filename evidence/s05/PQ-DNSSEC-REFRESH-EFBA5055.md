# PQ DNSSEC candidate replay at `efba5055`

Candidate revision: `efba5055c87354eaa31c31613434c1bc2f6112c3`.
Toolchain: Rust `1.99.1`.

The daemon integration cases ran twice in two fresh, isolated network
namespaces with loopback as the only interface and route. Both the algorithm
suite and advertised-PQ policy suite passed in each run, with byte-identical
typed summaries and the same daemon, test and synthetic-peer binary identities.
The two test-process IDs are `2263069` and `2265067`.

- [`S05-PQ-DNSSEC-001`](pq-dnssec-algorithms-efba5055.json) covers 42 workloads:
  valid and invalid algorithms 18/19, signed NODATA and NXDOMAIN, signature and
  key expiry, malformed proofs, unsupported and mixed DS, and dual classical/PQ
  chains. Cold and CD observations include AD, EDE, reply sections and peer work.
- [`S05-PQ-DNSSEC-002`](pq-dnssec-policy-efba5055.json) covers 55 scenarios:
  11 ordinary and strict-policy workloads over forward, conditional,
  iterative, DoT and conditional-DoT routes. It includes valid and invalid
  advertised-PQ paths, mixed DS and cold/warm reads.

Both exported records include runtime source snapshots, probe-tree identity,
lockfile and executable digests, distinct test-process IDs and namespace
observations. They passed their current-source verifiers:

```sh
PYTHONPATH=tools/reference python3 - <<'PY'
import hashlib, json
from pathlib import Path
from compare_pq_policy import verify_record
from export_pq_dnssec_replays import verify_algorithm_record

root = Path('.')
policy = Path('evidence/s05/pq-dnssec-policy-efba5055.json')
verify_record(json.loads(policy.read_bytes()), root, require_current=True)
algorithms = Path('evidence/s05/pq-dnssec-algorithms-efba5055.json')
record = json.loads(algorithms.read_bytes())
verify_algorithm_record(algorithms, hashlib.sha256(algorithms.read_bytes()).hexdigest(),
                        record['summary']['source_commit'], require_current=True)
PY
```

These are Rust candidate observations. The new runtime was not compared with
the pinned Technitium server or an independent validator in this replay.
Historical comparative observations remain tied to their recorded revisions.
Compatibility adjudication, independent review, measured decision coverage and
integrated S05/S06 acceptance remain open.
