# S03 UDP ANY routing pairs

At pinned runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`,
the instrumented `tdnsd` release binary received the same synthetic RD=1
`example.test` UDP question from a loopback peer in two independent process
sets. `S03-UDP-ANY-001` used type A: the controlled local upstream received
one request and the client received its expected `192.0.2.53` answer.
`S03-UDP-ANY-002` used type ANY: the client received a truncated NOERROR
response with its question intact and the upstream received zero requests.
The socket reply source matched the queried destination in each case.

The [normalized record](udp-any-daemon-pairs-eba08a9.json) attributes the
actual `ConfiguredResolver::route` occurrence at
`tdns-engine/src/lib.rs:323:16` (`kind == RecordType::ANY`) and `:375:12`
(`if any_udp`). Each evaluated once per process: A was `0/1`, ANY was `1/0`.
The transport, peer, listener, RD, resolver and policy were fixed. These are
two eligible daemon release condition pairs pending independent review.
Other UDP encoder, EDNS, ingress and cancellation conditions remain open.

The [collector](../../tools/decision-coverage/s03_daemon_any_udp.py) stores
raw profiles only in ignored `.reference`. Replay the raw observations with
`python3 tools/decision-coverage/s03_daemon_any_udp.py --replay <run-directory>`.
The [offline verifier](../../tools/reference/verify_s03_any_udp.py) checks
the pinned source and binary identity, application outcomes, non-target
controls, branch counts, compiled symbol and distinct profile digests.
