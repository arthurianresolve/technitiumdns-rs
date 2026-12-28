# Caller deadlines after the forwarding reload refactor

The [frozen inputs](inputs.json) and [32-profile comparison](report.json)
bind the original server, stock Rust daemon and separate observer at
`9600a22b`. The two locked offline Rust builds used the fixture-roots feature.
The [raw auditor](../../../tools/reference/audit_waiter_deadlines.py)
rechecked the retained binaries, captures, clocks, actual UDP and TCP
transports, cleanup and original-before-candidate ordering.

All 32 paired replies matched byte for byte with zero TTL difference.
The first deadline left the later caller attached, and the warm read reused
the result. The ten upstream DO-bit differences remain separate. The
[previous matrix](../waiter-deadlines-c18680fe/README.md) remains archived.
Replay with `python3 -B tools/reference/verify_waiter_deadlines.py`.
The verifier also checks all 17 earlier pairs of inputs and reports,
including [`fc809037`](../waiter-deadlines-fc809037/report.json), against
their own digests and source revisions. Only the selected pair must match
the current runtime. The [registry check](../../../tools/reference/test_evidence_freshness.py)
compares the tracked files, verifier selections and registered inputs for
caller deadlines, retry deadlines and native waiter lifecycle.
Independent review of Q025 and Q026 remains open.
