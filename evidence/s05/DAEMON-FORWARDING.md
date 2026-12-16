# S05 opt-in daemon UDP forwarding

The daemon now connects the project-owned `UdpForwarder` through the production
dispatcher when `--upstream-udp IP:PORT` is explicit. The setting is absent by
default. With no blocking configuration, recursion is allowed only for
loopback clients. With a blocking configuration, the configured `clients`
networks control access and the upstream option does not broaden them.

The resolver uses one configured UDP peer and the same bounded cache across
client ingress transports. Current fixed limits are 4096 declared entries,
16 MiB declared retained bytes, 64 active upstream requests, 256 waiters,
1232-byte UDP payload, and ECS source caps of IPv4 `/24` and IPv6 `/56`.
These are configured code limits, not measurements of actual resident memory.
The daemon returns `SERVFAIL` on this path's resolver errors. Unconfigured
recursion retains its previous `REFUSED` behavior. Listener readiness is
printed after the resolver and request handlers are installed.

The [process regression](../../crates/tdnsd/tests/process.rs) starts a fresh
daemon and a disposable loopback UDP peer. A cold UDP client question reaches
the peer once with the same question and transaction ID. The daemon returns
the peer's A data with RA set. A second question with a new ID arrives over
client TCP, returns the cached A data and makes zero additional peer requests
during a 100 ms peer observation window. In the same process, a client ECS
`/25` query is capped to `/24` upstream; the peer returns ECS scope `/32`,
and the daemon preserves source `/25` with scope `/32` on both cold and warm
client UDP replies. The warm ECS reply makes zero additional peer requests
through a second 100 ms window. Separate startup controls reject
unspecified, multicast and zero-port peers before readiness. A synthetic
blocking configuration allows only `127.0.0.2/32`: that client reaches the
same controlled peer and receives its answer, while `127.0.0.1` gets
`REFUSED` and sends zero peer packets during a 100 ms window. This confirms
that the upstream option does not widen an explicit access list.

A separate [TC fallback run](RESOLVER-TCP-FALLBACK.md) gives the daemon a
truncated UDP response and a complete TCP response from the same disposable
peer. The cold client receives the full A answer with TC clear. The new-ID
warm client receives that answer without another UDP or TCP peer request.
The [sharing runs](RESOLVER-SHARING.md#rust-candidate-bounded-unsigned-a-sharing)
also exercise the daemon process: a later TCP client receives a held upstream
A answer after an earlier UDP client's deadline, and a sole TCP disconnect
leaves the worker able to populate the cache for a later UDP client. The
resolver's separate tests bound its workers and waiters, verify warm hits
while a waiter slot is full, and reject a stale transaction ID.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test process
cargo +1.99.1 build --locked --offline --workspace
cargo +1.99.1 test --locked --offline --workspace
cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

This process test establishes a candidate packet path only. It does not
establish original-server parity, client ACL behavior on a non-loopback
network, matched original-versus-Rust ECS daemon comparison, native Advanced Forwarding routing,
iterative resolution, upstream TCP connection reuse, DNSSEC validation, negative and
failure cache, stale serving, broader sharing cases or actual memory use. Q009's S05
rerun and S05 acceptance remain open.

Verification on Rust 1.99.1: the focused cold/warm daemon process test and
the explicit-access-list denial test passed. The locked offline workspace
build and test suite, strict Clippy, 65 offline evidence tests and API plan
checker passed. The API checker reported 287 method/path pairs and one
fallback; optional client source comparison was not supplied.
