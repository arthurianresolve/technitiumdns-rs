# Q031 paired outbound source review

Codex reviewed Q031 r2 on 2026-12-15 UTC and resolved the S03 transport
question for the two synthetic cases below. This is the implementation agent's
technical review. Independent review, the S05 integrated resolver rerun and the
S09 settings API rerun remain pending. The S03 slice remains open.

The tested revision was `baef845dd416762b748b90e4d8c31c65d87775ce`. The
candidate used Linux x86_64, Rust 1.99.1 and the locked default workspace
features. The reference used SDK 10.0.405, runtime .NET 10.0.16 and
TechnitiumLibrary revision `e977ca5c56e0eda080b17fcd6eb4291c108be7db`.
Each of the four original client processes loaded TechnitiumLibrary.Net
15.2.1.0, SHA-256
`222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f`.
This identity was verified before opening the test sockets and matches the
[S00 assembly record](../s00/review-2026-12-15/reproduction.json).

| Case | Reviewed finding |
| --- | --- |
| S03-EGRESS-001 | In both backends and families, switching from A to B moved new UDP, TCP and authenticated DoT traffic to source B. The already-established TCP and DoT connections retained A and their connection IDs. The reference UDP pool was active during the switch. |
| S03-EGRESS-002 | With B removed and the explicit selection still present, six fresh binds failed per backend with the platform address-unavailable category. Unset selection reached the peer from A, and restoring B returned new connections to B. The peers observed the same source after separate process restarts with B reapplied. The original UDP pool was closed before the fresh-bind removal probe so a socket opened before removal could not substitute for the new socket. |

Within each run the fixed synthetic inbound sockets were checked across changes.
The external peer recorded transport, local listener, client address, client
port, connection identity and event time. The comparison related each query
to the peer's accepted connection before normalizing process-specific ports
and connection IDs. Two separate captures per backend matched 34 queries and
20 connections per pair, plus six independently typed fresh-bind failures.
Each captured comparison rejected a copied IPv4 trace with A substituted for
the observed B on a new connection. [Paired evidence](egress-paired.json)

```sh
tools/transport/check_egress.sh
tools/transport/check_egress.sh --reference
python3 tools/transport/egress_peer.py pair CANDIDATE_RUN REFERENCE_RUN OUTPUT_JSON
```

Run the first two commands twice and substitute the printed directories in the
pair command. Fresh peer namespaces and development-only certificates are
created for each invocation. The reference runner uses the original
UdpClientConnection, TcpClientConnection and TlsClientConnection classes.
Raw captures stay in the ignored reference directory. The test reopens the
same inbound address after restart and reapplies B in the runner. Resolver
pool policy, binding to an interface by name, address-list selection and
settings persistence have no acceptance credit here. Rerun after changes
to source selection, socket reuse, deadlines, reference pin or the comparator.
