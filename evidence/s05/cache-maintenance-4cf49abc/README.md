# Current-source cache maintenance replay

This report requalifies cache maintenance at producer `4cf49abc`. It binds
to the current [caller-deadline report](../waiter-deadlines-b941cd4b/report.json)
and [native waiter library report](../native-waiter-lifecycle-94451ca0/report.json).

Two isolated daemon runs and six isolated library test processes pass the
frozen cache-maintenance schedule. The report retains packet-free observations,
source-bound stock build records, and hashes for every raw process log. Raw
records and binaries remain in ignored local storage at
`.reference/cache-maintenance-current-4cf49abc/qualified`.

This replay does not grant accepted condition-coverage credit. Independent
review and S05 acceptance remain open.

```sh
python3 -B tools/reference/cache_maintenance_evidence.py
python3 -B tools/reference/cache_maintenance_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```
