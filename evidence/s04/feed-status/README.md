# S04 feed refresh observations at source `13a8b0b8`

[`decisions-13a8b0b8.json`](decisions-13a8b0b8.json) records two repeated
trials of the nine `S04-LISTS-001` refresh cases against the optional daemon
binary pinned in the S03 `13a8b0b8` inventory. Each report row binds the
application outcome, compiled occurrence, call count, source spans, branch
counts and a unique profile digest. The local HTTP peer and feed contents are
synthetic.

The candidate check and three focused regression tests passed. Four source
condition pairs are proposed; none has independent approval or structural
coverage credit. The report does not compare the refreshed implementation with
the pinned C# server and does not change S04 slice acceptance.

Reproduce the two-trial capture in a fresh loopback-only network namespace:

```sh
unshare --user --map-root-user --net -- python3 tools/decision-coverage/s04_feed.py \
  INSTRUMENTED_TDNSD WORKDIR --build-root PROJECT_ROOT
```

The capture's raw profiles and logs are transient work files and are not
committed. The versioned report retains synthetic outcomes and their digests.

The feed observations remain pinned to source `13a8b0b8`. After the full
runtime changed at `647fc959`, the current feed check at `8299c2ca` rejects the old runtime
binding. Re-run the feed evidence on a build of the latest runtime before
using it as current-source evidence. Proposed pairs remain unreviewed.
