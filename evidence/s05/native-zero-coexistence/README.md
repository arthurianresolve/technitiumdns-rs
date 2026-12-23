# Native zero-cap coexistence and independent expiry

For `S05-ECS-001` / Q043, **128 Rust daemon processes** exercised unscoped
and covering `/0` answers together in one native view. The stock and observer
builds agreed on all 1,408 signed replies and their peer work. Every daemon
also answered a local authoritative control. All 704 observer snapshots
reconciled cache entries, scope indexing, bytes and released flights.

These are candidate state and lifecycle observations. The pinned original's
cold echo and source-zero refetch differences remain established by the
[earlier paired capture](../RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md).
The original has **not** run this new two-answer expiry schedule. Independent
compatibility review and S05/S06 acceptance remain open.

## Frozen workload and coverage

The [inputs](inputs.json) were committed before capture. Each executable ran
the following 64 profiles, each in a fresh loopback-only network namespace:

| Dimension | Values |
| --- | --- |
| Encrypted upstream | DoT; HTTP/2 DoH, both on IPv6 sockets |
| Explicit client ECS family | IPv4; IPv6 |
| Validation | Disabled; enabled |
| First published answer | Unscoped; covering `/0` |
| First expired answer | Unscoped; covering `/0` |
| Independent repetition | A; B |

The client uses synthetic `127.0.0.31`, which does not infer public ECS.
A client query without ECS therefore primes an unscoped answer. The other
query carries an explicit full source, capped to `/0` upstream. Both leaf
requests remain pending before either reply is released, proving separate
flights and permitting both entries to coexist in either publication order.

The unscoped answer is `192.0.2.10`; the covering answer is `192.0.2.20`.
The selected short-lived answer has TTL 2 and its sibling TTL 60. A separate
DNSKEY warm-up makes trust-chain work visible before the two A requests.
Every served RRset and RRSIG is checked independently with the generated
Ed25519 chain, including when Rust validation is disabled. AD follows the
configured validation mode. The local authority control bypasses recursion.

## Observed lifecycle

Each process checks 11 signed replies:

1. Warm the trust chain with a DNSKEY query.
2. Publish the two held A replies in the selected order.
3. Read unscoped, explicit full-source and explicit source-zero clients warm.
4. Wait beyond the short TTL, then read the surviving entry without peer work.
5. Refetch the expired entry and publish its new answer, `.11` or `.21`.
6. Repeat all three warm reads without further peer work.

Rust selects the unscoped answer for the client without ECS and the covering
answer for both explicit ECS forms. Explicit source zero does not select
the distinct unscoped entry. Client ECS echoes preserve the current caller's
source and scope zero. The peer sees a four-byte ECS body containing only
family and zero prefix lengths, with no client address bytes. Trust-chain
queries carry no ECS. Validating requests additionally carry the observed
DNSSEC-algorithm-understood option.

The scoped expired entry is reclaimed before the survivor's read. An expired
unscoped entry can remain reserved until its own lookup; it is marked neither
fresh nor eligible and is never selected. Refresh replaces the expired entry
without invalidating the live sibling. After refresh, all retained lifetimes
are 60 seconds. No failure entry or flight remains at the warm checkpoints.

| Validation | Total peer queries per process | Leaf A queries | Warm peer queries | Refresh work |
| --- | ---: | ---: | ---: | --- |
| Disabled | 4 | 3 | 0 | One A query |
| Enabled | 19 | 3 | 0 | A plus leaf DNSKEY |

The enabled totals include the initial trust warm-up and both cold
partitions. Refresh reuses the enclosing chain for either expired partition;
it does not repeat the parent DS and DNSKEY work. This is measured existing
cache behavior, not a performance improvement claim or an implementation
change in this pass.

## Build and evidence identity

[Stock record](stock.json) · [Observer record](observer.json)

The locked offline Rust 1.99.1 builds use `tdns-resolver/fixture-roots`, the
development profile and `CARGO_PROFILE_DEV_DEBUG=0`. Each build has its own
Cargo target directory. The reports retain compiler and Cargo versions,
lockfile and build-log digests, arguments, full source commits and runtime
object identities. The stock binary is
`e025f0204824d32182c429634318e1eb12af596b00263436ebf66c13edbfa2b2`;
the instrumented binary is
`b9115851d2564d1afc3b9233472c66696218596dd0e3b26531c296833b676ea4`.
They are separate builds from the older qualified binaries. Complete Rust
runtime objects still match `68700e9` and current `dev`; the observer adds
only the reviewed cache overlay. The initial ordinary-debug build was not
used for these measurements.

The capture uses dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0. Reports
bind the collector and fixture source, each process, its synthetic anchor
and network isolation. Raw daemon logs, generated keys, certificates and
configuration remain outside Git. The offline verifier pins the ordered
digest of both reports and the frozen input.

The first offline check assumed the captured OPT contained only ECS. It
rejected the valid algorithm-understood option on validating requests. The
checker now parses the actual option sequence and checks both options. No
packet, original observation or Rust behavior was changed to satisfy it.

## Reproduction and limits

[Collector](../../../tools/reference/replay_zero_coexistence.py) ·
[Verifier](../../../tools/reference/verify_zero_coexistence.py) ·
[Rejection controls](../../../tools/reference/test_zero_coexistence.py)

Use the collector's `capture` command with the qualified executable,
`--role stock` or `--role observer`, an immutable `--build-info` record and a
fresh `--output` directory. The observer also requires its disposable checkout
through `--observer-source`. It launches every profile in its own namespace.
The optional Python packages belong to reference capture only.

Run the dependency-free offline checks from the repository root:

```sh
python3 -B tools/reference/verify_zero_coexistence.py
python3 -B -m unittest discover -s tools/reference -p test_zero_coexistence.py
```

Eighteen rejection controls cover missing profiles, reused processes or
namespaces, missing authority controls, wrong binaries, altered answers,
ECS disclosure, AD, signatures, peer work, wrong cache partitions, expired
selection and accounting. The full evidence verifier includes these checks.

This matrix covers one default native view and one upstream address family.
It does not cover additional route positions, cross-view reuse, signed scoped
denials, heap usage, load, MC/DC or a matching original two-answer lifecycle.
The explicit-peer source-zero/exact-entry rule under `S05-ECS-ZERO-COLLISION`
is a different cache path and receives no credit from this native replay.
