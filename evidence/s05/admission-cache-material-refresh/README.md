# Current positive and negative cache admission replay

The runtime at `eebb4332` passes eight stock/observer executions: positive and
negative admission schedules, each repeated twice per role. The stock image
retains its fresh fixture-root build receipt. The observer freshly rebuilds
the same complete twelve-target project/vendor set with its declared overlay.
The exported [report](report.json) is reconstructed from retained client,
peer and publication observations; expected outcomes remain frozen separately.

Earlier admission and accounting reports retain their original digests and
runtime identities. Run `python3 -B tools/reference/verify_admission_cache_refresh.py`.
The raw audit additionally accepts the retained work and report paths. This
scope grants no performance, accepted MC/DC or independent-review credit.
