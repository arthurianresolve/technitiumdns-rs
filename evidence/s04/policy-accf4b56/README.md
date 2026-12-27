# S04 policy decisions and daemon feed replay

The four test builds at `accf4b56` recorded 32 observations. The verifier
checked each recorded input against that commit and the checkout, including
the lockfile and engine source that changed after the [older set](../current/).
Each application outcome, branch trace and proposed pair was checked against
the original decision records.

| Report | Observations | Candidate pairs |
|---|---:|---:|
| [IPv6 listener selection](advanced-select-ipv6-decisions.json) | 4 | 2 |
| [CNAME guard](cname-guard-decisions.json) | 4 | 3 |
| [Forwarding](forwarding-decisions.json) | 8 | 4 |
| [Report mode](report-mode-decisions.json) | 16 | 4 |

The [feed replay](../feed-status/decisions-d91aae8d.json) used the
[instrumented daemon](../../s03/current-refresh-d91aae8d/build.json) at
`d91aae8d`. The [previous report](../feed-status/decisions-06127c1f.json)
failed the executable identity check against this build. Two new passes
of nine isolated loopback cases reproduced all outcomes and branch counts.
Only the executable and profile digests changed. Raw replay checked all
18 profiles against the five compiled conditions. The four proposed pairs
still await independent review. The [original report](../feed-status/decisions.json)
retains its source and executable checks in the pinned archive.

Run `python3 -B tools/reference/verify_evidence.py` from the repository
root. For a fresh feed capture, run the following with the instrumented
daemon, a new work directory and its build checkout. The checkout supplies
the file path recorded by LLVM.

```sh
unshare -Urn python3 -B tools/decision-coverage/s04_feed.py "$BINARY" "$WORK" --build-root "$BUILD_ROOT"
python3 -B tools/decision-coverage/s04_feed.py "$BINARY" "$WORK" --build-root "$BUILD_ROOT" --replay
```

These results leave independent review and the Q047 management comparison open.
