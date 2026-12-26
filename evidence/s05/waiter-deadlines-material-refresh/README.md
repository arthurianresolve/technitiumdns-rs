# Caller-deadline qualification of the material-improvement candidate

The paired campaign uses the runtime at `afda24e2`, identical to the fresh
stock fixture-root build at `be870233`. The new original-server runner uses
the pinned .NET 10.0.405 SDK and unchanged reference assemblies. Stock and
observer Rust images remain distinct, with the exact two-file observation
overlay recorded in the [report](report.json).

All 32 fresh, isolated processes pass the frozen common and independent-caller
schedules over UDP and TCP. The raw audit reconstructs all 104 replies, packet
and socket witnesses, peer work, clocks, lifecycle state and exact overlays.
All 32 paired original/stock reply hashes match with zero TTL difference.
Ten profiles retain the recorded upstream DO difference. Observer observations
remain separate from stock client-wire results.

The [inputs](inputs.json) and prior evidence are unchanged. The verifier checks
every old group with its original digest and runtime, followed by this candidate.
Independent review, additional expiry schedules and release condition coverage
remain open.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B tools/reference/audit_waiter_deadlines.py RETAINED_WORK
```
