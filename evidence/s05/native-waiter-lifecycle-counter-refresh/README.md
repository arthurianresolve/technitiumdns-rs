# Native waiter lifecycle after transport counters

This report retains its counter-runtime observations. The [connection-pool
refresh](../native-waiter-lifecycle-pool-refresh/README.md) supplies the later
runtime replay. Historical validation checks this record at its recorded
source; the default current-source check belongs to the latest report.

`S05-WAITER-CAP`, admission cases `S05-ADMISSION-001`/`S05-ADMISSION-002` and library
cancellation under `S05-SHARING-002`, Q025/Q026. Producer and runtime source:
**`7f9d550e`**, including the transport-counter changes at `33296bb2`.
All **26 fresh processes** passed on VM108 in separate loopback-only namespaces.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/native_waiter_lifecycle.py) ·
[Probe](../../../tools/reference/waiter_lifecycle_probe.rs) ·
[Verifier](../../../tools/reference/verify_native_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_native_waiter_lifecycle.py)

## Observed results

The [frozen campaign](../native-waiter-lifecycle/README.md) is repeated with
identical inputs. Its report remains unchanged. Ten observer probe processes
produce **2,128 direct snapshots**; sixteen stock/observer controls repeat the
four existing lifecycle tests twice per executable. All snapshot fields match
the historical campaign exactly after excluding process IDs.

| Schedule | Current-runtime observation |
| --- | --- |
| Waiter limits 1, 2, 4 and 512 | Actual receiver and permit counts rise with attachment; the extra caller is rejected at the configured limit. The stored flight retains one additional receiver. |
| Cancel one caller and request another name | Only that caller's receiver/permit disappears. The occupied worker rejects an independent miss without leaving another flight; a same-key replacement attaches. |
| Cancel every library caller | Waiter permits reach zero while one flight, stored receiver and worker remain. Peer release later produces one cached positive answer; warm lookup selects its actual object without extra peer traffic. |
| Short 120 ms and long 2,000 ms ingress deadlines | The short caller returns `Deadline`; the survivor retains its receiver, permit and worker. A replacement attaches and both survivors receive the held result. Warm selection preserves the retained charge. |
| Stock/observer controls | Queue joining, independent worker/waiter limits, late peer data after worker timeout, cache cleanup and authority publication pass unchanged. The authority control drives the dispatcher with ingress metadata. |

The pool's measured client limit is 2,500 ms and worker limit is 4,000 ms,
with one worker and zero queued independent lookups. Capacity cases supply
2,900 ms ingress deadlines; the deadline cases supply 120/2,000 ms. Peer
quiet windows are 30 ms bounded functional checks.

## Source and build identity

Stock and observer library-test images are rebuilt with locked offline Rust
1.99.1, default Cargo features, disabled debug information and incremental
compilation. Both executed files are verified as ELF64 little-endian x86-64.
Only the observer's private copy changes: the same test module is appended
and three `cfg(test)` pool additions expose the sender's receiver count.
Complete runtime trees, source/overlay hashes, compiler versions, copied
executables, build logs and artifact streams are bound in the report.

The dependency build cache is reused; copied executables and retained build
artifacts remain separate from the historical evidence. Production Rust,
vendors, manifests, Cargo.lock and the host default toolchain are unchanged.
The added sender handle and logging retain the earlier observer limitations;
stock/observer controls support these observations without general performance
or noninterference credit.

The verifier checks both immutable evidence groups. Historical validation
checks the old report at its recorded source, and current verification requires
the new complete runtime snapshot to match the committed runtime. New controls
reject historical results presented as current and corrupted historical identity.
Capture and raw audit retain their default current-source checks.

## Validation and typed-evidence regression

All 26 raw profiles and exact copied-source/build overlays passed audit.
Fifteen lifecycle evidence tests pass. Numeric limit fields require integers;
the namespace witness requires a Boolean. Missing fields are rejected.
The paired/retry, ledger and S03 multi-interface suites add 44 passing tests,
for 59 targeted tests. The pinned-server API-plan check, two-JSON privacy
check, 765 local Markdown links and `git diff --check` also passed.

The two focused [regression tests](../../../tools/reference/test_native_waiter_lifecycle.py)
were executed against both validator versions using the same fresh observations.
Before/after sources, logs and hashes remain private.

| Run | Source | Observed result |
| --- | --- | --- |
| `native-limit-types-before` | `7f9d550e` | `False` as queue limit zero, `True` as worker limit one and integer `1` as the namespace witness were accepted; three rejection assertions failed. |
| `native-limit-types-after` | [Corrected validator at e7f512ad](https://github.com/arthurianresolve/technitiumdns-rs/blob/e7f512ad/tools/reference/verify_native_waiter_lifecycle.py), SHA-256 prefix `54b7fa83ce3d057e` | All three substitutions rejected; both focused tests passed. |

The main verifier now checks this current-source campaign before the older
integrated-forwarder runtime guard. That guard still rejects its stale source
binding; broader integrated-source replay remains open.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B -m unittest discover -s tools/reference -p test_native_waiter_lifecycle.py
python3 -B tools/reference/audit_native_waiter_lifecycle.py LOCAL_CAPTURE_DIRECTORY
```

All qualified profiles passed without retry. Raw logs, copied sources, local
paths, binaries and generated test data remain private. Only packet-free
synthetic observations and project-owned recipes enter Git.

## Remaining work

This restores current-source library attachment, configured saturation,
future cancellation and deadline evidence. The [original continuation campaign](../original-waiter-lifecycle/README.md)
retains its separate measurements through 513 callers; the [paired](../waiter-deadlines-counter-refresh/README.md)
and [default-worker](../waiter-retry-deadlines/README.md) daemon campaigns retain
their declared wire schedules. Original capacity beyond 513, other daemon
expiry schedules, physical socket cancellation, representative mixed load,
structural coverage, independent review and integrated acceptance remain open.
No original-server, physical ingress, performance or MC/DC credit is inferred
from these library tests. The queue stays at 80 rows: 41 complete scoped
campaign cells and 39 with row-specific evidence gaps.
