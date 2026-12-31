# DoQ view replay after connection lifecycle integration

This report retains its recorded runtime. The later
[client-admission update](../../s03/CLIENT-FAIRNESS.md) required a new
current-source replay, now recorded at
[`94451ca0`](../doq-views-94451ca0/README.md). Default freshness checks remain
enabled.

`S05-FORWARD-005`, Q033 and `S05-DOQ-SESSION-ISOLATION`. Producer:
**`1fd3cae4`**. Stock daemon: **`6948d1ba`**, matching current runtime sources,
including explicit DoQ pooling and the opt-in native encrypted adapter.
This campaign exercises explicit DoQ forwarding with default pool settings.

[Inputs](inputs.json) · [Report](report.json) ·
[Replay](../../../tools/reference/replay_doq_views.py) ·
[Capture, verifier and raw audit](../../../tools/reference/doq_views_evidence.py) ·
[Verifier tests](../../../tools/reference/test_doq_views_evidence.py)

The seven-step, two-view schedule reuses the unchanged [pinned original](../resolver-doq-views-reference.json).
Two independent loopback-only worker namespaces each start four fresh daemons,
in default/reuse/reuse/default order. All **56 client replies** match the
original wire bytes. Both warm reads per daemon produce no upstream request
within the measured quiet windows. Every cold peer query and controlled reply
also matches the original bytes.

Each default daemon opens five authenticated QUIC connections. Each reuse
daemon opens two, preserving one connection per private view. Actual handshake
endpoints, ALPN, stream identities, client sockets, packet bytes and observation
windows are retained in private traces. The report contains packet-free hashes
and typed observations. The stock binary, build log and compiler artifacts are
bound to the committed paired-deadline build parent; current runtime checks
remain mandatory.

Before adding recording, four daemons ran the unchanged driver at `791420d2`.
Their 28 replies and connection traces matched the archived `68700e9` schedule.
Both recorded runs preserve that same summary exactly. This is a common-input
observer control, not a general noninterference or performance claim. The
separate development environment uses the existing peer pin `aioquic==1.3.0`;
its package versions are recorded outside the daemon dependency graph.

All eight recorded processes pass raw audit. Nineteen verifier tests and ten
mutations of actual raw observations reject incorrect view/stream identity,
wire bytes, physical endpoints, namespace witnesses, timing and provenance.
The offline checker was strengthened after capture to reject four previously
accepted Boolean/integer substitutions in connection summaries, control flags,
build exits and runtime schemas. The unchanged traces pass the corrected
checker and raw audit; failing and corrected controls remain private.

An initial collector setup failed before launching any daemon because resolving
the virtualenv interpreter symlink bypassed that environment. The correction
preserves the interpreter path; the failed setup log remains private. No
qualified daemon trial failed or retried.

```sh
python3 -B tools/reference/doq_views_evidence.py
python3 -B -m unittest discover -s tools/reference -p test_doq_views_evidence.py
python3 -B tools/reference/doq_views_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```

This replay does not refresh the earlier release condition mapping, one-slot
capacity, cancellation, maximum-age, idle-expiry or closing-session schedules.
Representative load, structural coverage, independent review and S05/S06
acceptance remain open. The deliberate original-one/Rust-two connection
policy difference remains pending review. The full evidence verifier still
rejects the unchanged `68700e9` integrated-forwarder source guard.
