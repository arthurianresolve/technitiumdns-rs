# Current native cache-state baseline

The [packet-free report](report.json) repeats all 13 frozen cache schedules
under producer `3c390ff5`: **52 isolated trials, 72 daemon executions and
108 direct cache snapshots**. Stock and observer each run every suite twice.
Independent compatibility review and broader integration remain open.

The schedules cover explicit 0NET ECS, private and benchmarking sources,
IPv6 caps, atomic view selection, CNAME terminal denials, late UDP replies,
correlated TCP fallback, unscoped/scoped TTL-zero refresh, changed aliases and
broad-scope replacement. Existing original fixtures and leaf checkers remain
unchanged. Deliberate original/Rust differences retain their existing reviews.

The actual build enables `tdns-resolver/fixture-roots`, with UDP clients and
nonvalidating routes. The incomplete-TC schedule also exercises upstream TCP
fallback. Stock is the qualified current-runtime executable built at
`6733d6ad`; a separate observer recompiles every repository package in the
same task-owned target. Retained binaries, exact source overlays, compiler
streams, worker/daemon identities, raw typed reports and snapshot files pass
audit. Earlier sources, binaries and observations remain unchanged.

Three schedules expose parsed DNS headers, questions, A/OPT records, original
packet lengths and digests. Their private packets are checked with the original
semantic comparators. Two schedules replace complete synthetic peer-input
bytes with digests checked against the independently frozen fixture inputs.
The public artifact contains no complete packets or private paths. Digests
retain the actual packet identity; the semantic-check adapter renders parsed
fields without claiming identical compression layouts.

[Collector](../../../tools/reference/cache_state_refresh.py) ·
[Observer builder](../../../tools/reference/native_observer_build.py) ·
[Packet description](../../../tools/reference/cache_state_wire.py) ·
[Qualifier](../../../tools/reference/verify_cache_state_refresh.py) ·
[Packet/fixture controls](../../../tools/reference/test_cache_state_wire.py) ·
[Report controls](../../../tools/reference/test_cache_state_refresh.py)

```sh
python3 tools/reference/verify_cache_state_refresh.py
PYTHONPATH=tools/reference python3 -m unittest test_cache_state_wire test_cache_state_refresh
python3 tools/reference/verify_cache_state_refresh.py --work RETAINED_CAPTURE
```

The default qualifier requires current runtime and exact producer sources.
Controls reject changed packet semantics and independent input digests,
borrowed process/build identities, missing snapshots, incorrect accounting
and invented load, coverage or approval credit. Archived projection tests
supply no current-runtime qualification.

This is the preserved baseline for [S05 material improvements](../OPERATIONAL-IMPROVEMENTS.md).
A production source change reopens affected current-source gates. The main
verifier checks this ninth scope before retaining the global `68700e9`
freshness rejection. Source-port reuse, signed authority-integrated replay,
other schedules, representative load, structural coverage and independent
acceptance remain separate obligations.
