# Default-worker retry qualification

At `eebb4332`, all 56 frozen retry profiles pass with fresh isolated processes
and the qualified current [caller-deadline images](../waiter-deadlines-material-refresh/README.md).
The original SDK remains 10.0.405 and its reference assemblies are unchanged.
All 56 paired client reply hashes match with zero TTL difference. Eighteen
profiles retain the recorded upstream DO difference. The raw audit reconstructs
packet, endpoint, reply-order, clock, caller-deadline and lifecycle witnesses.

The [inputs](inputs.json) and old group digests are unchanged. The [report](report.json)
binds its committed producer, native parent, exact original runner and distinct
stock/observer images. Independent review and release condition coverage remain
open. Run `python3 -B tools/reference/verify_waiter_retry_deadlines.py`; the raw
audit additionally takes the retained work directory.
