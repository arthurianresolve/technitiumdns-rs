# Canonical peer condition pairs

The original `canonical_peer` let-chain combined the IPv6-family check and
the IPv4-mapped address check. Its mapped-address operand was skipped for
IPv4, so a family pair had no fixed mapped operand. The source now uses an
IPv6-family `let-else` followed by a separate IPv4-mapped `if let`. Regression
tests cover IPv4, native IPv6 and mapped IPv6 while asserting normalized
address values.

## Current daemon release observations

The current default-feature `tdnsd` was built in optimized release mode on
Linux x86_64 with Rust `nightly-2026-11-09`, `-C instrument-coverage` and
`-Z coverage-options=condition`. The candidate base commit was
`6ab07300ca0491d54707f548c48b8577c01b02d6`, its crate tree was
`ff7b6c3f50c4a36a255780cce4a354364959bd45`, and the effective
`ingress.rs` source SHA-256 was
`2bff4e85fcc92bb2668ac48e5be6263cdfd47c0c0e6fb4257889c6870888b0ad`.
The daemon SHA-256 was
`7e32c3ffa76fdc81473f3c88f862a360d2e3abf603a0b7309c3c907bd722e056`.
The workspace lockfile SHA-256 was
`91500218b9fb880948ab4d3c598e52346946ca56e207fc694046b3461127fc4a`, and
the collector SHA-256 was
`e693f9481618e1349b6f860440fe9c40150599bb2b44ece2e298ce8815f850af`.
The optimized instrumented transport test binary SHA-256 was
`d16746f0c467d6ed66b4b821be274faa47c9cf9a17cceb8d3725511d5713f1ca`.
The normalized report is committed at
[`canonical-peer-condition-pairs.json`](canonical-peer-condition-pairs.json),
SHA-256 `0e24c203e29b8fe242f52ca8a18770dd111be07c2fd891afc4e10f1096920088`.

Each case ran in a fresh daemon process with one UDP request. The collector
used the daemon's reported ephemeral listener port, checked the exact REFUSED
response bytes, and confirmed the expected response source IP and listener
port. The dual-stack case sent IPv4 to an IPv6 wildcard listener. Each
profile recorded two calls to the same compiled `canonical_peer` occurrence:
the kernel peer at `ingress.rs:222` and the listener destination at
`ingress.rs:250`.

| Daemon case | IPv6-family condition at line 280 | Mapped-address condition at line 283 | Reply source | Raw profile SHA-256 |
| --- | ---: | ---: | --- | --- |
| IPv4 wildcard and IPv4 client | false `0/2` | skipped `0/0` | `127.0.0.1:<listener-port>` | `4c4460945beb7b620694fa850932ba8c64e5a4b492b3eb34f1e80c6463afe549` |
| IPv6 wildcard and native IPv6 client | true `2/0` | false `0/2` | `[::1]:<listener-port>` | `ce66e037e01a7dc1f8dfc4e4e6601bf328bac4825c7f2da0610367ce431a23ed` |
| IPv6 wildcard and IPv4 client | true `2/0` | true `2/0` | `127.0.0.1:<listener-port>` | `cb41d787ceb700339635f7c58cb807957c1d182da05fd81294be883ae4236791` |

All three daemon profiles map both decisions to compiled occurrence
`_RNvNtCscbZ4quBpkJY_14tdns_transport7ingress14canonical_peer`. The outer
family pair compares the IPv4 daemon case with native IPv6. The mapped-address
pair compares native IPv6 with the mapped IPv6 case; the family condition
stays true for both calls in both cases. Each pair changes only its own
single-condition decision, and all calls within a process take the same
branch. Independent review confirmed the branch maps and exact response
observations. The review disposition is recorded below. The S03-wide release
denominator and acceptance review remain open.

## Direct helper regressions

The transport release-test binary separately maps the same source decisions
to one call per process at occurrence
`_RNvNtCs3AW31ohZeAt_14tdns_transport7ingress14canonical_peer`. These tests
assert IPv4 preservation, native IPv6 preservation (including scope ID 7),
and mapped IPv6 normalization to IPv4 with its port preserved.

| Test case | IPv6-family condition | Mapped-address condition | Raw profile SHA-256 |
| --- | ---: | ---: | --- |
| `S03-UDP-DEST-CANONICAL-PEER-IPV4` | false `0/1` | skipped `0/0` | `e30f77a20b93b4d21a803225e82e819fb9b4f58ef937ab4a3f811c61f33d1e4b` |
| `S03-UDP-DEST-CANONICAL-PEER-NATIVE_IPV6` | true `1/0` | false `0/1` | `4608c828820fc03c42d83dc4c9b194df62b45280c7d64e2fa4d02480d94f66e7` |
| `S03-UDP-DEST-CANONICAL-PEER-MAPPED_IPV6` | true `1/0` | true `1/0` | `dedbb3bf6c317a57841205e79f5cce10423e351af0347e50f25b50df572da431` |

## Reproduction

The project-owned collector builds the instrumented release test binary and
the default-feature release daemon, runs the three direct helper tests and
the three real UDP daemon cases, then replays all six profiles and their
application observations:

```sh
python3 -B tools/decision-coverage/s03_canonical_peer.py \
  --record-output evidence/s03/canonical-peer-condition-pairs.json
```

The collector stores raw profiles and measured binaries under ignored
`.reference/`. Replay the emitted evidence directory with:

```sh
python3 -B tools/decision-coverage/s03_canonical_peer.py \
  --replay PATH --record evidence/s03/canonical-peer-condition-pairs.json
```

Replay verifies the candidate base, effective source, collector, lockfile,
toolchain, both binaries, exact case identities, all six raw profiles,
compiled branch mappings, response bytes, source identity and both pair
vectors. Raw profiles and binaries are excluded from Git; the normalized
source-bound report is committed in the linked JSON file.

## Independent review disposition

Independent review passed for both current-daemon pair candidates against
the committed normalized report SHA-256
`0e24c203e29b8fe242f52ca8a18770dd111be07c2fd891afc4e10f1096920088`.
The reviewer reran the collector replay against the committed JSON record,
independently reproduced all three daemon cases in a fresh loopback-only network namespace,
and verified exact response bytes, source endpoints, compiled branch counts,
and both pair vectors. The captured JSON keeps its collection-time
`review_status` as `independent review pending`; this separate disposition
records the completed review. This review closes the measured daemon gap for
the two `canonical_peer` decisions only. It does not accept S03 or close its
release-wide critical denominator.
