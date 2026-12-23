# Paired caller deadlines after transport counters

This report retains its counter-runtime observations. The [connection-pool
refresh](../waiter-deadlines-pool-refresh/README.md) supplies the later runtime
replay. Historical verification checks this report at its recorded source.

`S05-WAITER-CAP`, Q025/Q026. Producer and runtime source: **`bd76b9df`**,
including the transport-counter implementation at `33296bb2`. All **32 fresh
processes** passed on VM108 in isolated loopback-only namespaces. This repeats
the [frozen deadline campaign](../waiter-deadlines/README.md) against the changed
runtime without replacing its report or original baseline.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_deadlines.py)

## Observations

Twelve original processes, including legacy/observer common-input controls,
complete before the 20 stock/observer Rust processes. All four UDP/TCP caller
pairings run twice per executable. Original pins, assemblies, SDK 10.0.405 and
runtime 10.0.16 remain unchanged. Both Rust binaries are rebuilt with locked,
offline Rust 1.99.1 and the explicit fixture-roots feature. The development-only
observer changes the same two copied resolver files; production sources remain
unchanged from `bd76b9df`.

- All **104 typed client reply records** match the historical campaign exactly.
  The new original/stock comparison contains **32 byte-identical replies**,
  with zero measured TTL difference; stock/observer replies also agree.
- **54 native snapshots** retain the measured attachment, first-caller detach,
  surviving shared worker, second-caller completion and warm selection.
  Original promises again go from two to one on the same pending root.
- Every process performs one peer exchange. Warm lookup adds no peer work,
  and direct state verifies flight release and unchanged cache accounting.
  The existing upstream DO difference remains under its separate decision.

The input schedule, observer overlays and expected results are unchanged.
Both callers have 2,000 ms limits. The second arrives at least 500 ms later;
peer release follows the first actual timeout reply by at least 150 ms.
The native worker limit remains **6,000 ms**, with a 2,875 ms first EDNS
attempt matching the original forwarder timeout.

## Freshness and verification

The verifier checks both immutable evidence groups. Historical validation binds
the old report to its recorded source without granting current-runtime credit.
The refresh requires both the observer's complete runtime snapshot and the
stock binary's snapshot to match the current committed runtime. New controls
reject historical evidence presented as current, a substituted old stock
binary and corrupted historical source identity. The default freshness guard
remains enabled for captures, raw audits and current-report verification.

All 32 raw profiles, copied-source overlays and build artifacts passed audit.
The 16 deadline evidence tests, three deviation-register tests, pinned-server
API-plan check, two-JSON privacy check, 720 local Markdown links and
`git diff --check` passed. Only packet-free synthetic inputs and observations
enter Git. Raw packets, configuration, copied sources, local paths and binaries
stay private.

The full offline verifier still rejects the older integrated-forwarder runtime
binding (`runtime sources differ from the integrated forwarder evidence`).
That broader source-freshness obligation remains open; this report supplies
the scoped deadline replay.

S03 evidence through `1e46e13a` was reconciled in candidate `2e088920` without
changing runtime inputs. The 16 deadline, three ledger and five incoming
multi-interface evidence tests passed, alongside the full raw deadline audit,
pinned-server API-plan check and 898 local links. The main verifier also
accepted the incoming multi-interface record before rejecting the older
integrated-forwarder binding. No broader replay result is inferred.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_deadlines.py
python3 -B tools/reference/audit_waiter_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

## Remaining work

The [default-worker comparison](../waiter-retry-deadlines/README.md) now measures
the 2,000 ms caller/EDNS-retry schedule in both late-response orders. Other
caller/worker expiry schedules, original capacity beyond 513, daemon socket
cancellation, representative mixed load and structural coverage remain open.
Other affected S03/S05 campaigns retain their own source-freshness obligations.
Independent review and integrated acceptance remain open; the 80-row queue
still has 41 complete row-specific campaign cells and 39 row-specific gaps.
The [native-library refresh](../native-waiter-lifecycle-counter-refresh/README.md)
supplies the separate current-source waiter-limit and future-cancellation cells.
