# Cache-state current-source requalification

At `7d1aba8e`, 13 native cache suites were repeated on stock and observer
builds, covering 52 isolated runs, 72 daemon processes and 108 observer
snapshots. The report binds the schedules to the source, runtime and build;
the private raw packet and observer artifacts were audited before pinning.

Run `python3 -B tools/reference/verify_cache_state_refresh.py` to verify the
current report and historical archive. Signed integration and independent
review remain open; the replay grants no MC/DC or integrated-acceptance credit.
