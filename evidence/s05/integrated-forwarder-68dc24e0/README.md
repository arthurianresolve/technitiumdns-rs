# Integrated forwarder requalification after Q046

The complete functional campaign passed on the current full Rust source tree.
The [build record](build.json) binds the five separate executable roles: release
stock, fixture-root stock, scoped-denial observer, validation peer and signed ECS
observer. Ordinary release and peer builds were prepared at `e36353e1`; captures
and the two fresh ECS rebuilds used `c15e7385`. Their full runtime and peer trees
match. All repository/vendor compiler artifacts were rebuilt, and the fixture
image used by the authority replay exactly matches the retained matrix stock
image. Source identities and frozen expectations remain separate.

| Observation | Result |
| --- | --- |
| Explicit-forwarder A/B | Each repeats eight FIFO/SIEVE runs and two seven-step backoff schedules. All functional outcomes match the frozen schedule; no performance credit is claimed from host timing/RSS fields. |
| Signed authority A/B | Each matches all 109 ordered results and 47 co-hosted authority controls. The 32 pending signature differences per run remain visible. |
| Encrypted signed ECS | DoT and DoH/2 overlap, exact and zero-cap schedules complete 64 fresh daemons, 512 replies and 256 observed cache selections. |
| Scoped zero-denials | Two stock and two observer daemons match the frozen NXDOMAIN/NODATA schedule, including 16 cache publications. All 18 original/Rust differences remain visible. |
| Release integration tests | All 57 compiled forwarding tests passed, including the adaptive-health regression and the archived sharing cases. The stock release image was frozen before the test build replaced it. |

Across authority, ECS and denial observations the checker verifies 162 distinct
process IDs; explicit-forwarder processes are additional. Raw profiles, compiler
streams, packets and observer worktrees remain in ignored `.reference` storage.
The committed reports contain synthetic observations and hashes.

The initial ECS preparation attempt in `.reference/current-integrated/matrix`
was rejected before capture because producer tools had uncommitted changes. The
complete replacement in `matrix-current` used committed producer bytes. No rows
from that attempt were reused. The first scoped-denial reconciliation and both
observer repetitions completed without an excluded runtime attempt.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_integrated_forwarder.py tools/reference/test_forwarder_trials_refresh.py
```

Fresh reproduction follows the [original procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
with current source and new ignored capture directories. Use
`capture_signed_ecs_builds.py` to preserve both rebuilt ECS identities. Retain the
ordinary release executable before compiling integration tests; copy it beneath
`.reference/native-ecs-zero-denial-runs` before paired denial capture/export.
Instrument only a disposable worktree with `observe_cache.py --instrument` and
compare both observations against the corresponding ordinary capture.

Previous complete archives remain pinned at their original digests. This is
functional requalification, with independent review pending. It grants no slice
acceptance, approved deviation, performance claim or accepted MC/DC pair. The
remaining S05 followup campaigns and pending compatibility findings retain their
own gates. RFC 8198 aggressive synthesis remains disabled.
