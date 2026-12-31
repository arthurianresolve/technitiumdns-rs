# Current-source DoQ view lifecycle replay

This report requalifies the seven-step two-view DoQ schedule at producer
`94451ca0`. It binds the stock daemon to the current caller-deadline report
[`b941cd4b`](../waiter-deadlines-b941cd4b/report.json), and retains the pinned
original-server expectations and `aioquic` 1.3.0 peer.

Eight isolated daemon processes cover default, reuse, reuse and default modes
in two independent workers. All 56 client replies match the pinned original
wire bytes. The four default-mode daemons open five authenticated QUIC
connections each; the four reuse-mode daemons open two, preserving a connection
per private view. The unchanged-driver control and complete raw audit pass.

The report records packet-free observations and hashes. Raw traces and binaries
remain in ignored local storage at
`.reference/doq-views-current-94451ca0/qualified`. This evidence does not grant
performance or accepted condition-coverage credit. Independent compatibility
review and S05/S06 acceptance remain open.

```sh
python3 -B tools/reference/doq_views_evidence.py
python3 -B tools/reference/doq_views_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```
