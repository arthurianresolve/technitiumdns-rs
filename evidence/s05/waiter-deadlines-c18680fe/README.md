# Paired caller deadlines after dev reconciliation

`S05-WAITER-CAP`, Q025/Q026. The [inputs](inputs.json) are unchanged from the
[frozen campaign](../waiter-deadlines/README.md). The report binds the Rust
runtime built at **`c18680fe`**. Reconciling `origin/dev` into `b5a1cf92` did
not change the daemon, resolver, transport, vendor or workspace build inputs
used by this campaign. The current report remains source-pinned to its recorded
candidate; it does not claim that a later candidate was recaptured.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_deadlines.py)

## Observed behavior

The campaign contains **32 fresh process profiles**: eight common controls and
24 deadline profiles. Deadline profiles cover UDP/UDP, UDP/TCP, TCP/UDP and
TCP/TCP caller pairs, with two repetitions for each original, stock Rust and
observer Rust role. It records 104 typed client replies and 54 direct Rust
observer snapshots.

Both callers have independent 2,000 ms limits. The second caller starts at
least 500 ms after the first. The peer response is held until the first caller
has returned its deadline failure and is released at least 150 ms later, while
the second caller's deadline is still live. The native worker budget is 6,000
ms; this schedule uses two 2,875 ms upstream attempts.

The recorded original-versus-stock comparison contains **32 paired replies**:
all reply hashes match and the maximum TTL delta is zero. The first caller's
expiry leaves the shared worker available to the later caller. The warm lookup
uses the retained entry without another peer exchange. Cleanup records no late
peer traffic, no remaining worker or waiter, and one cache entry. The report
retains ten upstream-DO differences separately; it does not resolve that
compatibility question.

Original and candidate observations use isolated loopback namespaces. The
original runtime is .NET 10.0.16 with the pinned assemblies. Stock and observer
Rust images use locked offline Rust 1.99.1 builds with the explicit
`fixture-roots` feature. Packet captures, copied observer source, local paths
and binaries remain outside Git; the committed reports contain normalized,
synthetic observations and digests.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B -m unittest discover -s tools/reference -p 'test_waiter_deadlines.py'
python3 -B tools/reference/audit_waiter_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

The offline verifier accepted the 32 current-source profiles and the frozen
prior matrix. The unit suite and raw-capture audit were not run for this
update.

This replay adds evidence for its declared caller-deadline and transport
schedule. It does not establish representative-load capacity, performance,
structural coverage, independent review or slice acceptance. No question or
slice status changes from this report alone.
