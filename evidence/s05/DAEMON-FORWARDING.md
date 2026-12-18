# S05 opt-in daemon forwarding

The daemon now connects the project-owned `UdpForwarder` through the production
dispatcher when `--upstream-udp IP:PORT` is explicit. The setting is absent by
default. With no blocking configuration, recursion is allowed only for
loopback clients. With a blocking configuration, the configured `clients`
networks control access and the upstream option does not broaden them.

The default path uses one configured UDP peer and the same bounded cache across
client ingress transports. Current fixed limits are 4096 declared entries,
16 MiB declared retained bytes, 64 active upstream requests, 3,200 queued
work positions and 256 simultaneous caller waiters,
1232-byte UDP payload, and default ECS source caps of IPv4 `/24` and IPv6
`/56`. The caps can be set at startup with `--ecs-max-v4` and
`--ecs-max-v6`, within the respective family widths.
These are configured code limits, not measurements of actual resident memory.
The entry byte charge includes fixed cache-key and scoped-entry metadata as well
as retained query and answer sizes; allocator and hash-table overhead remain
outside that declared charge.
The daemon drops a request when work or caller-waiter admission returns
`Busy`; other resolver failures return `SERVFAIL`. Unconfigured
recursion retains its previous `REFUSED` behavior. Listener readiness is
printed after the resolver and request handlers are installed.
When a caller's shared resolver wait expires, an EDNS client receives
`SERVFAIL` with EDE 0 and `Waiting for resolver. Please try again.`; a plain
client receives `SERVFAIL` without OPT. Peer and worker failures do not use
that waiting diagnostic.

`--forwarding-config JSON_PATH` now loads a native Advanced Forwarding
policy before readiness. Each active rule supports up to 64 concrete IP
targets over UDP or TCP, or authenticated DoT, HTTPS and DoQ targets with
concrete bootstrap IPs and `--forwarding-ca PEM_PATH`. Same-priority targets start concurrently;
the first NoError, NXDOMAIN or YXDOMAIN answer wins, and unfinished peers are
cancelled. DNSSEC validation remains disabled. Route selection
overrides `--upstream-udp`; an unmatched name uses that default peer when it
is configured. A forwarding-only daemon has no implicit default peer. All
routes share the same bounded cache and worker limits, while the selected
view, route, peer and transport keep their answers separate. An unavailable
validation mode, UDP/TCP hostname target, a route with more than
64 targets, a multi-target route combined with `--serve-stale-seconds`, or an
AdGuard upstream file fails startup before readiness. These are explicit
S05 capability gaps, not accepted compatibility exceptions. The loaded routes
remain fixed until the daemon restarts.

The [view replays](RESOLVER-VIEWS.md#production-daemon-candidate) start fresh
daemons with two synthetic forwarding groups and independent loopback peers.
They verify equal-answer peer attribution and different-answer isolation in
both client arrival orders, including warm cache checks. A separate process
test selects a TCP route over a configured default UDP peer, checks its
framed upstream exchange and warm answer, then sends an unmatched name to
the default UDP peer. Startup controls verify rejection of unavailable
route capabilities without a readiness announcement. The
[multi-target replay](RESOLVER-MULTI-TARGET.md#rust-candidate) compares four
pinned schedules through a fresh daemon for each case. Both UDP
peers receive the question before either is answered; the warm client receives
the winning A record with no new peer query after a success. The two-peer
failure case returns SERVFAIL and ordered EDE diagnostics without publishing
configured peer addresses in generated text.
The resolver's multi-target tests now check one route-wide worker for exact
unsigned A requests, survival after its sole caller times out, and separate
work for routes with one common peer. A fresh-daemon multi-client replay now
holds both routed peers across the first client's timeout: the first receives
the pinned waiting EDE, the second receives the released A answer under its
own ID, and a warm third request causes zero peer packets. The
[pinned two-client capture](RESOLVER-MULTI-TARGET-SHARING.md) now matches this
same-address schedule. A second pinned schedule and daemon replay show two
workers and two queries per peer across different private `/32` views of the
same named group. Other multi-client schedules remain open.
The [routed ECS replay](ECS-CACHE-REVIEW.md) sends one public `/25` question
through each private view. Both peers see the capped `/24` source; cold and
warm client replies keep source `/25`, report scope 0 after no upstream ECS,
and retain each view's distinct A answer with zero warm peer requests.
The [exact-source daemon replay](ECS-CACHE-REVIEW.md#daemon-exact-source-packet-path)
sets the original `/32` maximum and observes the intended `/25` cache miss
through the DNS listener. It does not complete the broader Q043 matrix.
The [DoT route test](RESOLVER-DOT.md) uses the pinned fixture's named endpoint
form, verifies a trusted cold exchange and warm hit, and rejects both a wrong
certificate name and an untrusted certificate before DNS payload delivery.
The [HTTPS route replays](RESOLVER-DOH.md) check the pinned HTTP/2 and
HTTP/1.1 cold/warm outcomes and certificate-name rejection. The original's
failure EDE remains unmatched.
The [DoQ route replay](NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled)
uses an authenticated loopback QUIC peer and the pinned unsolicited-ECS
fixture. A new QUIC connection is opened per exchange; upstream connection
reuse remains a separate S05 performance gate.
The [negative cache test](RESOLVER-NEGATIVE.md) checks cold and warm routed
NXDOMAIN with a covering SOA and EDE 0, including zero warm peer requests.
The [opt-in stale test](RESOLVER-PRODUCTION-STALE.md) uses
`--serve-stale-seconds 20`, holds a peer refresh past the client wait,
checks old A with TTL 30 and EDE 3, then sees the late replacement on the
next read without another peer packet.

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
unspecified, multicast, limited-broadcast and zero-port peers before readiness. A synthetic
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
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config
cargo +1.99.1 build --locked --offline --workspace
cargo +1.99.1 test --locked --offline --workspace
cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

This process test establishes a candidate packet path only. It does not
establish original-server parity, client ACL behavior on a non-loopback
network, matched original-versus-Rust ECS daemon comparison, full Advanced Forwarding routing,
iterative resolution, upstream TCP connection reuse, DNSSEC validation, failure
cache, signed stale serving, broader sharing cases or actual memory use. Q009's S05
rerun and S05 acceptance remain open.

Verification on Rust 1.99.1: the locked offline workspace tests, strict
Clippy, 70 offline evidence tests and API plan checker passed with the native
route integration. The multi-target process cases and simultaneous-answer
cache ownership stress test also passed.
The API checker reported 287 method/path pairs and one fallback; optional
client and upstream source comparisons were not supplied in that run.
