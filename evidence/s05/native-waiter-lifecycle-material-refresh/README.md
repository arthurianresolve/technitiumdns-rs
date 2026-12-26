# Native waiter qualification of the material-improvement candidate

The runtime at `875966b3` passes all 26 frozen lifecycle profiles with fresh
stock and observer library test images. The observer changes only the declared
pool/test overlay in a disposable checkout. All process identities are distinct
and loopback isolated. The raw audit reconstructs the recorded observations,
compiler receipts, exact overlay and executed images.

The [inputs](inputs.json) are unchanged from the independent frozen schedule.
The [report](report.json) records caller attachment, quotas, cancellation,
independent deadlines, cache charging and warm reads, plus the stock/observer
control tests. Old groups retain their digests and validate against their own
recorded runtimes. This is a default Linux library qualification, with no
daemon-socket or release coverage credit. Independent review remains open.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B tools/reference/audit_native_waiter_lifecycle.py RETAINED_WORK
```
