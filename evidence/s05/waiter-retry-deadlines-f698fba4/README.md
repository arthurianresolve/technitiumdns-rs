# Default-worker retry qualification

Capture producer `a3b4dec1` has the same measured runtime inputs as `f698fba4`,
including published dev through `6ab07300`. All 56 fresh isolated retry
profiles pass. All 56 paired client reply hashes match, with zero TTL delta;
eighteen recorded upstream DO differences remain visible. The raw audit
reconstructs all 56 processes, packets, endpoints, reply ordering, caller
deadlines and lifecycle observations against the retained build parents.

The [report](report.json) binds those parents and the unchanged [inputs](inputs.json).
Earlier groups retain their digests and recorded source scope. Run
`python3 -B tools/reference/verify_waiter_retry_deadlines.py` for the pinned
comparison. This record supplies no accepted MC/DC, compatibility approval or
slice acceptance. Later runtime changes require a separate freshness check.
