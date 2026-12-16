# Q031 daemon resolver source selection

The tested candidate revision is `53ce86cc0f4dfd8e96ee7774b7e724f79c1381f3`
on local `dev`, Rust 1.99.1, Linux x86_64, locked offline dependencies.
The [normalized record](resolver-daemon-egress.json) summarizes two independent
isolated runs. Each run started 24 fresh daemon processes and a Python DNS peer
in a separate network namespace. The peer observed 18 queries and 12 TCP/DoT
accepts. Six unavailable-source trials returned SERVFAIL and produced no peer
query. Each failure sat between successful selected-source observations on the
same family and transport. A copied trace with the selected IPv4 source changed
to the other assigned address was rejected by the comparator in both runs.

The selected source was exactly `192.0.2.11` or `2001:db8:31::11` for UDP,
TCP and authenticated DoT forwarding. The unset source was one of the two
assigned addresses; the kernel chose `2001:db8:31::11` on these IPv6 runs.
The first comparator revision incorrectly required `::10` for the unset
case. Its failed observation remains in ignored local run `run.Al1LvQ`; the
corrected comparator accepts either assigned address only for unset selection.
Selected-source checks still require the exact configured address. Each
run verified the peer's destination, transport, port and stream accept source.

The daemon accepts `--outbound-v4 IPV4` and `--outbound-v6 IPV6` with a
concrete forwarding peer. The IPv6 argument also accepts a scoped socket
address with port zero, such as `[fe80::1%2]:0`. A selected source is bound
when a new UDP, TCP or DoT socket is opened. An unavailable source fails
closed. The [process regression](../../crates/tdnsd/tests/process.rs) rejects
unspecified, multicast, broadcast, IPv4-mapped and unscoped link-local
sources before readiness. These admission rules may differ from the original
settings endpoint; its matching acceptance and error response remain
uncaptured and are listed as a pending potential deviation.

Reproduce the isolated candidate trial from the repository root:

```sh
bash tools/transport/check_egress.sh --daemon
bash tools/transport/check_egress.sh --daemon
python3 -B tools/transport/daemon_egress.py compare RUN_DIRECTORY
```

The shell runner builds `tdnsd` offline on 1.99.1, creates a disposable
certificate and two isolated network namespaces, then compares the actual
peer observations. Replace `RUN_DIRECTORY` with either printed run path.
Raw peer logs, route files and the private key stay under ignored `.reference/`.
The committed JSON contains counts and dispositions, not raw capture.

This is a candidate-only S05 rerun of `S03-EGRESS-001` and
`S03-EGRESS-002`. [The S03 paired reference](../s03/EGRESS-PAIRED.md)
established transport-level source and reuse behavior, but the original
resolver's settings path has not been compared with this daemon trial.
The daemon selector currently takes effect on restart through CLI arguments;
runtime mutation, reused resolver sockets, settings persistence and the S09
`dnsServerIPv4SourceAddresses` and `dnsServerIPv6SourceAddresses` API rerun
remain open. Q031 and S05 are not accepted by this observation.
