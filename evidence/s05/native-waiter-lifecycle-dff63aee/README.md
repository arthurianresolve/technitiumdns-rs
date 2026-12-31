# Native waiter lifecycle refresh at `dff63aee` (historical)

This refresh repeats the frozen 26-process library matrix at
`dff63aee4ff08dce90c99f4a14c3b6b12a508130`. It records 2,128 lifecycle
snapshots across stock and observer builds, independent deadlines, cancellation,
capacity limits, and retained cache state. The original matrix and input file
remain unchanged.

The newer [current-source report](../native-waiter-lifecycle-94451ca0/report.json)
repeats the matrix against source `94451ca0`. It records 26 isolated test
processes under the default Linux library configuration. This evidence does not
claim daemon socket or release coverage credit. Independent review remains
pending.

Verify the committed report with:

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
```

The build inputs and process observations were captured on the Rust 1.99.1
Linux runner. Raw process logs and compiled artifacts remain in the Actions
artifact and ignored `.reference/` storage. Independent review remains pending.
