# UDP receive and truncation at `30cd01f2`

The [previous capture](../receive-harness-1e53ee8f/README.md) failed the
current-runtime check after the resource reporting changes. The UDP adapter
and harness inputs were unchanged. Both previous reports remain pinned
and replay against their recorded runtime.

Two fresh optimized builds in a new checkout each ran the wildcard,
concrete and truncated cases twice in isolated loopback namespaces.
[Build A](a.json) and [build B](b.json) have different executable digests.
All twelve process IDs and raw profile digests were distinct. The independent
raw audit reconstructed all twelve profiles. Each build rejected all seven
controls and reproduced the receive and truncation pairs at
`udp_destination.rs:52:12` and `121:16`.

Use the [capture and audit commands](../receive-harness-1e53ee8f/README.md)
with separate empty target directories. The collector creates `.reference`
when absent. It keeps the original module binding and runs the retained
executable. Independent review remains open for both candidate pairs.
The harness supplies no accepted MC/DC or daemon release credit.
