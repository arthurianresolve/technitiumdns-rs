# Signed ECS with a configured zero source cap

Case `S05-ECS-001` under Q043. Rust and the pinned Technitium server
were exercised at harness revision
`5747c3077eb33d3a647b26b34b5a77313354c454`. The trials used a synthetic
Ed25519 chain, IPv4 and IPv6 client ECS, and native IPv6 DoT and HTTP/2 DoH
forwarding. Rust used two validation policy views on one daemon. The
pinned server used two processes with distinct outbound addresses. Each
policy view or source partition had its own signed A answer. Each transport
and ECS family was repeated twice for each build.

| Client read | Rust | Pinned Technitium |
| --- | --- | --- |
| Cold, full client source with a configured /0 cap | One leaf query with ECS source /0 and scope /0. The client received its original address and prefix with scope /0. | The same upstream ECS option. The client received source and scope /0. |
| Warm, full source from a disjoint subnet | Covering /0 cache hit with the caller's address and prefix and zero peer work. | Covering /0 cache hit with the caller's address and prefix and zero peer work. |
| Explicit client source /0 after priming | The same covering /0 entry served the answer. The reply included ECS source and scope /0. No upstream request. | One upstream A query without ECS and an additional unscoped cache entry. The reply included ECS source and scope /0. |

Every leaf answer authenticated independently and the client replies carried
AD. The cold peer option had a four-byte body containing the address family
and two zero prefix lengths, with no address bits. No DS or DNSKEY query
carried ECS. Each Rust view sent one A and seven trust-chain queries. Each
pinned source partition sent the same eight queries during priming, then
sent one unscoped A on the explicit source-zero read.

- Rust verified 96 client replies across 16 isolated stock and observer
  processes. All 64 warm reads made zero peer requests. The 48 observer
  snapshots selected one covering entry per route with no pending retry,
  failure or flight. [DoT](resolver-signed-ecs-dot-zero-cap-5747c30.json) ·
  [DoH](resolver-signed-ecs-doh-zero-cap-5747c30.json)
- Pinned Technitium verified 48 replies and cache observations in 16 original
  processes. All eight captures reproduced both cold echo and explicit
  source-zero differences. [Pinned comparison](resolver-original-signed-ecs-zero-cap-5747c30.json)

The first pinned preview returned SERVFAIL when the synthetic peer required an
ECS option on every A query. The peer closed the connection on the original's
unscoped A. The corrected test peer supports that response path for the
pinned zero-cap schedule and records the packet and cache outcome. The Rust
peer still requires ECS on the scoped A query.

The combined Rust run also replayed all 416 nonzero overlap and exact-source replies with the earlier wire outcomes and peer counts. The focused native UDP zero-cap daemon test passed on locked Rust 1.99.1. The cold client echo
and explicit source-zero cache selection differences are pending independent
review under `S05-NATIVE-ECS-CAP0`. The signed denial, route and client
validation controls elsewhere in Q043 remain open where unmeasured.

```sh
"$VENV/bin/python" -B tools/reference/replay_signed_ecs_overlap.py --matrix --schedule zero-cap
REFERENCE_PYTHON="$VENV/bin/python" bash tools/reference/capture_original_signed_ecs.sh "$CAPTURE_DIRECTORY" --zero-cap
python3 -B tools/reference/verify_evidence.py
```

The Rust capture used the locked Rust 1.99.1 toolchain, dnspython 2.9.2,
cryptography 51.0.1 and h2 4.3.0. The pinned capture verified the S00
assembly digests and used .NET SDK 10.0.405. All peers were isolated in
loopback network namespaces.

## Current-source encrypted zero-cap replay at `196b297`

At source `196b29747c1e6056520baef1568ce790f89f4462`, the DoT and DoH/2
zero-cap schedules each passed with the stock daemon and a disposable
instrumented daemon. Each transport recorded 24 client replies across four
independent processes per role, eight cold peer queries per source, and 24
cache publications in the observer runs. The records bind both daemon
digests, source, tool versions, signing key and peer traces:
[DoT](resolver-signed-ecs-dot-zero-cap-196b297.json) and
[DoH/2](resolver-signed-ecs-doh-zero-cap-196b297.json). This refresh retains
the measured difference: Rust reuses the covering `/0` entry for an explicit
source-zero client; the pinned original makes a new unscoped query. Q043
review and the broader route, view and validation matrix remain open.

## Native coexistence and expiry follow-up

The [128-process stock/observer matrix](native-zero-coexistence/README.md)
keeps unscoped and covering `/0` answers together in one native view, then
expires and refetches either entry without losing the live sibling. It
checks both ECS families, both validation modes and publication orders
over DoT and DoH/2. All 1,408 signed replies and 704 direct snapshots pass.
A matching 64-process original capture now supplies the same lifecycle
and direct state. It selects the unscoped answer for explicit source zero,
while Rust selects the covering entry. The paired historical cold-echo
and source-zero observations above remain their own evidence.
