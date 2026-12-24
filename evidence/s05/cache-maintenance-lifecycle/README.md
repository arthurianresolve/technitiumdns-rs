# Cache maintenance beside local authority after lifecycle integration

**Freshness:** this report retains its recorded runtime. The later
[client-admission update](../../s03/CLIENT-FAIRNESS.md) at `f621db4c` requires a new
current-source replay. Default freshness checks remain enabled.

`S05-CACHE-MAINTENANCE-001`, `S06-LOCAL-002` and the existing
`S05-NATIVE-EXPIRED-EVICTION` decision. Producer: **`c8e39f84`**. Both stock
executables are from **`6948d1ba`**, with source snapshots matching the current
runtime. Their committed library and daemon build parents retain distinct
feature and test configurations; no new binary or expected reply was generated.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture, verifier and raw audit](../../../tools/reference/cache_maintenance_evidence.py) ·
[Verifier tests](../../../tools/reference/test_cache_maintenance_evidence.py)

Two fresh loopback-only namespaces each run one stock daemon with a two-entry
cache and a co-hosted primary zone. The original pressure sequence admits a
60-second answer, a one-second answer, waits at least 1,150 ms, then admits a
new 60-second answer and repeats the first question. The local authority query
runs between the third admission and that warm read.

All **eight pressure replies** match the four [pinned original packets](../resolver-cache-pressure-reference.json)
byte-for-byte in both runs. Peer work is `[1,1,1,0]`. Both additional local
answers match the independently retained `S06-LOCAL-002` fields: AA set, A
`192.0.2.2` at TTL 60, and OPT 1232. The controlled peer remains quiet for the
local answer and warm read after calibrated cold requests. Actual client/peer
bytes, endpoints, namespace witnesses and observation windows remain private.
The original DO=0/native DO=1 upstream difference stays explicit; the native
peer query is checked in full and its reply is correlated before comparison.

Six additional fresh processes run these existing library regressions twice:

- Refreshed expiry and stale-eligible entries retain the expected FIFO keys,
  scope cleanup and exact sum of byte charges.
- One bounded search reclaims expired victims at positions 7 and 16 to satisfy
  byte pressure, preserving the out-of-window expired entry.
- When the only aged entry is at position 17, eviction falls back to FIFO and
  the cache retains exactly its configured entry limit.

These are direct assertions in the library test executable. The daemon replay
observes client replies and peer work; it does not inspect daemon cache counts
or transfer the library's internal-state assertions to that process. Expected
wire bytes and authority fields come from retained original evidence.

All eight daemon/library processes pass raw audit. Twelve case-verifier tests
and four capture-process tests passed. Ten mutations of actual raw observations
were rejected. The capture helper now returns the
actual launched PID after owned-descendant cleanup, and the daemon helper
accepts an explicit binary while retaining its existing CLI default. The shared
helper tests check successful/native-failing/timeout cleanup and PID attribution.

```sh
python3 -B tools/reference/cache_maintenance_evidence.py
python3 -B -m unittest discover -s tools/reference -p test_cache_maintenance_evidence.py
python3 -B tools/reference/cache_maintenance_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```

This qualifies the declared current-source packet and library scopes.
Representative pressure, longer soak, isolated admission/lock costs,
production memory accounting, structural coverage, independent review and
S05/S06 acceptance remain open. No performance or MC/DC credit is inferred.
Other integrated comparisons remain stale at `68700e9`; the full verifier
retains that freshness guard.
