# Current DoH candidate at `80925c08`

This qualification retains the two [frozen original observations](../README.md)
at `aaf22e8c` byte for byte and collects four fresh Rust processes after incoming
Rust documentation changes and relocation of the optional ECS example.
Original capture producer files and reference binaries remain unchanged.
The current standalone default-feature daemon is copied to an immutable path
and hashed after every Rust run. Counts remain original/default/reuse = 1/4/2,
with four cold POSTs and no warm POSTs per run, matching client fields within
TTL bounds, and zero peer TLS owners after shutdown.

```sh
python3 -B tools/reference/compare_doh_reuse.py evidence/s05/doh-reuse-original-comparison/current-80925c08
```

The full 1,223-test workspace run at `aaf22e8c` remains recorded separately.
Current documentation tests, all-target Clippy, formatting, comparator tests
and Q046 checks pass. The original expectations were not regenerated from
Rust output. The connection-count difference, matched-load qualification,
remaining variants and independent review remain open. No campaign baseline
advances. See [execution.json](execution.json) for source and artifact identities.
