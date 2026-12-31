# Default-worker retry and caller deadlines

## Twelve-second worker replay

The [228c44ed report](../waiter-retry-deadlines-228c44ed/report.json) uses the
[version 2 schedule](../waiter-retry-deadlines-228c44ed/inputs.json) and the
[32-process deadline parent](../waiter-deadlines-df0cf46b/report.json).
The native resolver uses its 12,000 ms worker default. Its 11,750 ms peer
budget allows a 5,875 ms first EDNS attempt. The original probe uses the same
first-attempt interval. Each caller has 6,000 ms and ingress allows 7,000 ms.
The second caller starts 1,000 ms after the first send.

Both late-response orders and all four UDP/TCP caller pairs passed. All 56
paired client replies matched byte-for-byte, with zero TTL difference. The
18 upstream DO-bit differences still require independent review. The
[serial run](../waiter-retry-deadlines-d6f56980/report.json) and
[first four-worker run](../waiter-retry-deadlines-bc41bb91/report.json)
gave the same comparison totals on their recorded builds.

The [collector](../../../tools/reference/capture_waiter_retry_deadlines.py)
defaults to one worker. On a prepared private run directory, use
`--collect DIRECTORY --workers 4` to run four isolated trials at a time.
The maximum is eight or the number of CPUs available to the process,
whichever is smaller. Each trial has a separate loopback namespace and one
CPU. The collector saves all 20 reference observations before starting the
36 candidate processes and retains schedule order in the report. Use a fresh
directory for each attempt. A failed trial leaves its logs for diagnosis.
Run the [raw audit](../../../tools/reference/audit_waiter_retry_deadlines.py)
on the completed directory before publishing normalized observations.

The following sections describe the earlier four-second worker schedule.

## Current-source requalification

The [current retry report](../waiter-retry-deadlines-c85becc5/report.json)
was captured against `c85becc5` and binds the exact
[caller-deadline parent](../waiter-deadlines-b941cd4b/report.json). All 56
isolated profiles completed. All 56 original/stock paired client replies
matched byte-for-byte, with zero measured TTL difference; independent review
of the 18 upstream DO-bit differences and acceptance remain open. The prior
`eca66a1b` retry report is retained as historical evidence.

## Historical capture

`S05-WAITER-CAP`, `S05-ADMISSION-001` and `S05-SHARING-001` under Q025/Q026.
The campaign also supplies observations for the existing retry-ID and upstream-DO
decisions (`S05-FAILURE-001` and `S05-FORWARD-001`). Frozen recipe: **`3db346c4`**.
All **56 qualified processes** passed on VM108 in fresh loopback-only namespaces.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_retry_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_retry_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_retry_deadlines.py) ·
[Original body](../../../tools/reference/waiter_retry_deadline_body.cs)

## Schedule and observations

There are eight unchanged common-input controls and 48 deadline trials.
Each UDP/UDP, UDP/TCP, TCP/UDP and TCP/TCP caller pairing runs twice per
executable and reply order. All 20 original/control processes complete before
the 36 stock/observer Rust processes start. Legacy and new original controls
match the independent retained parent.

Deadline trials configure both callers for **2,000 ms**. The second is sent
at least 1,000 ms after the first. Native trials omit `worker_ms` from their
configuration: the observer measures the actual **4,000 ms default**. Its
3,750 ms peer budget allows a 1,875 ms first EDNS attempt and a plain retry.
Original forwarder timeout is 1,875 ms; native ingress allows 3,000 ms.
The common controls retain their older budgets and 150 ms release schedule.

The peer records both requests' real IDs, endpoints and arrival times.
Release waits for the first caller's actual timeout reply plus at least 150 ms.

| Reply order | Controlled response sends | Observed outcome |
| --- | --- | --- |
| EDNS before plain | Send late A `192.0.2.74` to the first transaction endpoint; observe at least 100 ms before releasing plain A `192.0.2.73` to the retry endpoint | The survivor remains pending until plain release, then receives `.73`; warm lookup returns `.73`. Original direct state remains one promise, one pending root and zero cache entries after the late send. |
| EDNS after plain | Deliver `.73` through the plain retry and await the survivor's reply; send late `.74` to the first endpoint and observe at least 100 ms before warm lookup | The survivor and warm lookup return `.73`. Original direct state has a completed root and one cache entry after the late send. |

- **176 client replies** are retained. All **56 original/stock paired replies**
  match byte-for-byte, with zero measured TTL difference; observer replies agree.
- **94 native lifecycle snapshots** record actual receivers and permits,
  first-caller detach, surviving worker, completion and warm object selection.
  Warm reads preserve the retained charge and add no peer request.
- Deadline trials issue two upstream requests; common controls issue one,
  for **104 observed requests**. All 16 original deadline trials reuse the DNS
  ID; all 32 native deadline trials observe different first/retry IDs. Both
  use different source endpoints in every measured trial. Independent draws
  may coincide; this does not change the existing retry-ID decision.
- The first EDNS request retains the existing original DO=0/native DO=1
  difference in 18 compared profiles. Plain retries omit OPT on both servers.
  No new client-response difference is observed within this matrix.

UDP send completion establishes transmission to the recorded endpoint; it
does not establish that the expired first transaction received or parsed the
late payload. The conclusions concern the measured caller and cache outcomes.

## Source, builds and checks

Original pins, loaded assemblies, SDK 10.0.405 and runtime 10.0.16 are unchanged.
Each original observer calibrates its runtime continuation reader and rejects
unknown or completed-task shapes. The new original runner is compiled from
the frozen recipe; assembly and executable hashes are checked around workloads.

The [qualified native parent](../waiter-deadlines-counter-refresh/README.md)
supplies stock and observer binaries built with locked offline Rust 1.99.1 and
the explicit fixture-roots feature. Its complete runtime matches this recipe's
committed runtime, including vendors and the transport-counter changes.
Preparation and raw audit recheck its 32 profiles, source overlays and build
artifacts before reusing copied executables. The daemon remains independent
of the development-only reference runner.

All 56 raw profiles passed audit. The 19 new deadline tests, 17 earlier
deadline tests, three ledger tests and five S03 multi-interface evidence tests
passed. Controls reject lost attempts, swapped endpoints, early release,
restarted deadlines, wrong reply order or late-answer selection, missing state,
changed default-worker observations, fabricated approval and substituted builds.
Cleanup zeroes require integers; Python booleans cannot stand in for counts.
The pinned-server API-plan check, two-JSON privacy check, 735 local Markdown
links and `git diff --check` also passed.

### Cleanup-count regression

The focused [paired](../../../tools/reference/test_waiter_deadlines.py) and
[retry](../../../tools/reference/test_waiter_retry_deadlines.py) cleanup tests
were run against the archived verifiers and their corrections on the same
immutable observations. Before/after sources and logs are retained privately.

| Run | Validator source | Result |
| --- | --- | --- |
| `cleanup-before-paired` | `3db346c4` | Three Boolean/count substitutions were accepted; all three rejection assertions failed. |
| `cleanup-after-paired` | [Corrected paired verifier at 7f9d550e](https://github.com/arthurianresolve/technitiumdns-rs/blob/7f9d550e/tools/reference/verify_waiter_deadlines.py), SHA-256 prefix `80ff5b638b42aeac` | All three substitutions rejected; test passed. |
| `cleanup-before-retry` | `3db346c4` | Two Boolean/count substitutions were accepted; both rejection assertions failed. |
| `cleanup-after-retry` | [Corrected retry verifier at 7f9d550e](https://github.com/arthurianresolve/technitiumdns-rs/blob/7f9d550e/tools/reference/verify_waiter_retry_deadlines.py), SHA-256 prefix `c1c186d44f3a88ee` | Both substitutions rejected; test passed. |

All qualified profiles passed without retry. Development pilots and a rejected
uncommitted-source preflight are retained separately and excluded. Raw packets,
configuration, copied sources, local paths and binaries stay private; only
packet-free synthetic observations and project-owned recipes enter Git.

```sh
python3 -B tools/reference/verify_waiter_retry_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_retry_deadlines.py
python3 -B tools/reference/audit_waiter_retry_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

The main offline verifier checks the integrated forwarder first. Run the
retry verifier separately to check this archive and the selected replay
while that earlier source check blocks the full run.

## Remaining work

These observations cover the 2,000 ms caller/default-worker schedule and both
declared late-response orders on a nonvalidating UDP upstream. Other caller or
worker expiry schedules, complete worker-budget exhaustion, all-callers-expired
retry, original capacity beyond 513, daemon socket cancellation, representative mixed load and
structural coverage remain open. No performance or MC/DC credit is inferred.
Independent review and integrated acceptance remain open. See the
[adjudication queue](../COMPATIBILITY-ADJUDICATION.md) for the remaining gaps
and the [native library replay](../waiter-retry-deadlines-6d33d34d/README.md#native-library)
for waiter limits and cancellation.
