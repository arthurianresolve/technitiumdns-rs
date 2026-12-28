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
Independent review of Q025 and Q026 remains open.
