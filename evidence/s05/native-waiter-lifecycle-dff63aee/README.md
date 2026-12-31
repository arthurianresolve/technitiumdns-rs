# Native waiter lifecycle refresh at `dff63aee`

This current-source refresh repeats the frozen 26-process library matrix at
`dff63aee4ff08dce90c99f4a14c3b6b12a508130`. It records 2,128 lifecycle
snapshots across stock and observer builds, independent deadlines, cancellation,
capacity limits, and retained cache state. The original matrix and input file
remain unchanged.

Verify the committed report with:

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
```

The build inputs and process observations were captured on the Rust 1.99.1
Linux runner. Raw process logs and compiled artifacts remain in the Actions
artifact and ignored `.reference/` storage. Independent review remains pending.
