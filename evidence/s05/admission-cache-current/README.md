# Current native cache-admission comparison

`S05-STALE-001`, `S05-POS-EDE-ADMISSION`, Q027. The
[packet-free report](report.json) refreshes positive/negative admission for the
current runtime. Eight daemon runs produce 48 client replies and 24 direct
cache snapshots. Original/Rust differences remain explicit and pending review.

| Schedule | Current Rust observation | Original comparison |
| --- | --- | --- |
| Valid covering SOA | Denial admitted for 20 seconds; warm selection returns the retained object | Typed outcomes retain the frozen comparison. |
| Unrelated SOA | Answer excluded; failure backoff retained and reused | Original admitted the unrelated SOA. |
| Negative answer with one-byte EDE | Malformed diagnostic removed; covering denial admitted and reused | Original failed on the malformed diagnostic. |
| Plain positive and well-formed EDE | A admitted for 30 seconds; valid diagnostic retained through warm selection | Typed client and peer outcomes retain the frozen comparison. |
| Positive answer with one-byte EDE | Malformed diagnostic removed; A admitted for 30 seconds | Original cached SERVFAIL for ten seconds. |

Stock and observer each execute both suites twice in separate loopback-only
worker namespaces. Sixteen process identities distinguish workers and daemons.
The ordinary reply records keep direct cache state marked unobserved; the
observer's 24 separate snapshots bind actual publication, selection, lifetime,
failures, flights, scope indexes, entry counts and byte accounting.

Capture producer `939b4683` binds 36 source/input files. Both builds use the
production runtime at `6733d6ad`, locked Rust 1.99.1 and the actual
`tdns-resolver/fixture-roots` feature. Queries use UDP with validation off.
A task-owned target copies the external dependency cache, leaving its donor
unchanged. Every repository package is rebuilt for stock and again for the
observer. The fresh stock executable matches the earlier qualified daemon
byte-for-byte; the observer has a distinct executable and the exact declared
private pool overlay. Raw audits check source snapshots, retained executables,
compiler streams, execution receipts, typed response reports and observer logs.
All attempts, copied sources, binaries and raw observations remain private and
retained.

The current typed client/peer outcomes also match the frozen native common
inputs at `68700e9`. The earlier reports remain immutable historical evidence;
current qualification uses this new source-bound record. The original fixture
inputs and expected outcomes were reused unchanged, with no Rust-derived
replacement expectations.

[Collector and raw auditor](../../../tools/reference/admission_cache_refresh.py) ·
[Default qualifier](../../../tools/reference/verify_admission_cache_refresh.py) ·
[Rejection controls](../../../tools/reference/test_admission_cache_refresh.py) ·
[Independent negative inputs](../resolver-negative-malformed-inputs.json) ·
[Independent positive inputs](../resolver-positive-ede-inputs.json)

```sh
python3 tools/reference/verify_admission_cache_refresh.py
PYTHONPATH=tools/reference python3 -m unittest test_admission_cache_refresh
python3 tools/reference/verify_admission_cache_refresh.py --work RETAINED_CAPTURE
```

The default gate requires the exact current runtime, source manifest and
report digest. Controls reject borrowed executables/processes, cached repository
artifacts, changed outcomes, altered cache accounting and invented performance,
structural-coverage or approval credit. The ten existing admission controls
also run against these fresh snapshots.

This qualifies only the recorded cold-publication and warm-read scope.
Stale-state effects, other routes and Q027 schedules, representative load,
structural coverage and independent review remain open. No deviation is
approved. The main verifier checks this eighth scope before its unchanged
broader integrated-forwarder freshness rejection at `68700e9`.
