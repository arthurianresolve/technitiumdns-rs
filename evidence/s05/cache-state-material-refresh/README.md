# Source-bound cache-state qualification

At `eebb4332`, all thirteen frozen suites pass in 52 stock/observer executions:
72 daemons and 108 publication snapshots. The [report](report.json) records
typed client packets, peer work, cache snapshots and unchanged expected
outcomes, together with the fixture-root stock and separately rebuilt observer
receipts. The raw report builder reconstructs the complete collection from its
retained logs, packet descriptions, publication records and exact source overlay.

An initial collection stopped because a raw-output parent directory was missing.
That incomplete pilot remains excluded outside Git. After creating the required
directories, all 52 profiles ran again with the unchanged qualified images in a
fresh collection directory. Their logs and snapshots were associated with the
original retained build directory for the raw audit; the observer checkout,
compiler stream, executable and overlay did not change.

The preceding accounting and original reports retain their digests and recorded
runtime scopes. Run `python3 -B tools/reference/verify_cache_state_refresh.py`.
The qualification remains synthetic, nonvalidating UDP/TCP-fallback evidence;
performance, accepted MC/DC, broader signed integration and independent review
remain open.
