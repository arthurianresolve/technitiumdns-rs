# Default-feature cache and UDP requalification

The 13 frozen cache schedules completed twice per executable on the current
runtime, covering 72 fresh daemon processes and 108 observer snapshots. Four
additional literal UDP reuse captures covered eight more daemons. Both delayed
complete replies and malformed three-byte/one-byte packets were injected after
an earlier transaction completed on the reused source port with a different ID.
All clients waited through the 100 ms hold, received the current answer and read
it warm with zero additional peer work or failure-cache entries.

[The build record](build.json) binds the default-feature release stock image and
a separately rebuilt default-feature development observer. Both compiled all
repository/vendor targets freshly; neither enables fixture roots. Each record
binds its source, collector, runtime, overlay, image and logs. The
[verifier](../../../tools/reference/verify_s05_gap_evidence.py) checks compiled
role and feature identities, including rejection controls for changed features,
reused artifacts and a substituted image. The ordinary release binary was
frozen before integration-test compilation replaced the target binary.

The existing exporter reproduced every committed report from retained captures
and audited those bytes again. Raw packets and local paths remain in ignored
storage. Historical archives, regression expectations and their original source
identities remain separately pinned. The current signed authority comparisons
use their [separate integrated build](../integrated-forwarder-68dc24e0/build.json).

```sh
python3 -B tools/reference/verify_s05_gap_evidence.py
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_s05_gap_evidence.py
```

Fresh reproduction follows [the archived procedure](../cache-default-608c18b5/README.md#reproduction)
with current default-feature builds and new capture directories. Use
`capture_s05_cache_evidence.py` for all 13 schedules and
`replay_udp_port_reuse.py` for each role/repetition in a fresh namespace; then
run `export_default_cache.py` and its `--audit` mode. Process and source bindings
must be preserved throughout capture.

The original/Rust UDP compatibility differences and independent review remain
open. This functional replay grants no approved deviation, performance claim,
accepted MC/DC pair or slice acceptance.
