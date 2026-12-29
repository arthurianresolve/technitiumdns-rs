# Q045 review handoff: wildcard UDP destination and link-local replies

## Review state

**Independent deviation disposition:** approve the scoped endpoint-preservation
improvement. The read-only audit is recorded in
[`Q045-DEVIATION-DISPOSITION-REVIEW.md`](Q045-DEVIATION-DISPOSITION-REVIEW.md).
Q045 remains open for measured structural coverage and S03 acceptance; this
disposition does not accept the slice.

Q045 covers `S03-UDP-DEST-001` and `S03-UDP-DEST-002`. Both cases map to the
approved deviation [`S03-UDP-LINK-LOCAL`](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The reviewed decision is whether Rust should preserve the queried IPv6
destination address, listener port and ingress scope on link-local wildcard UDP
replies, despite the pinned original's observed alternate source endpoints.

## Pinned comparison cohorts

The [Q045 comparison table](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q045--wildcard-udp-destination-identity)
lists all six pinned reports. The table below identifies the two original
capture cohorts and the first Rust-only replay. [Later Rust runs at `40e09723`](multi-interface-udp/README.md#rust-candidate-requalification-at-40e09723),
[`a286832d`](multi-interface-udp/README.md#connection-pool-documentation-at-a286832d)
and [`c1ee97d7`](multi-interface-udp/paired-interface-report-current-c1ee97d7.json)
also matched 16 client reply pairs each. All four Rust replays used the
same two original captures from `b044931f`. Count those captures once.

| Candidate | Rust executable SHA-256 | DNS reply pairs | C# IPv4 source | C# IPv6 source | C# IPv6 ports and scope | C# unscoped bind failures |
| --- | --- | ---: | --- | --- | --- | ---: |
| Historical `4d2ce2237dcda3bdd6945cf9199446c1de097505` | `b9d0e770839f0d5eb65f449ce8fc78cf0680d46c9effd8af62b6061eef313d62` | 16/16 | 8/8 exact | `fe80::53` 7/8; `fe80::f830:f1ff:fe7e:500d` 1/8 | all 8 ephemeral; all 8 retained receiving scope | 8 total |
| Second original cohort `b044931fd6912fa75f27f77ed92fe4e980f9dc65` | `d9537bb8528918195d68447c384214d6f0c22e0d363f3081afa9e627c69ffea5` | 16/16 | 8/8 exact | `fe80::53` 5/8; alternate link-local addresses 3/8 | all 8 ephemeral; all 8 retained receiving scope | 8 total |
| Rust requalification `0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee` (retained C# observations from `b044931f`) | `114de8123f45bfb5f22fd5f2935feb9e7a727cb4715e362beaab3401bf6302a6` | 16/16 | retained C# observations: 8/8 exact | retained C# observations: `fe80::53` 5/8; alternate link-local addresses 3/8 | retained C# observations: all 8 ephemeral and all 8 scoped | retained C# observations: 8 total |

## Rust-source requalification at `0ffdc971`

Two fresh Rust repetitions use the locked Rust 1.99.1 default-feature daemon
from candidate `0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee`. The
[source-pinned report](multi-interface-udp/paired-interface-report-current-0ffdc971.json)
compares those runs with the two retained pinned-original runs from the
`b044931f` cohort.
All 16 client-facing DNS response pairs match. Rust preserved all 16 queried
reply endpoints, including all eight link-local IPv6 address, port and scope
tuples. The retained original observations still show five `fe80::53`
addresses and three alternate link-local addresses, ephemeral ports for all
eight IPv6 replies, and four unscoped-bind failures in each IPv6 phase. The
report pins the candidate build and raw digests and keeps the address
variation unexplained. The scoped deviation was approved separately.
MC/DC review and S03 acceptance remain open.

The `b044931f` cohort's alternate addresses are `fe80::e005:ffff:fe47:1073`
once and `fe80::d831:a1ff:fe30:32e` twice. The two original source
address distributions differ. Treat them as observed run-to-run variation;
the cause is unknown. The recorded socket exception is
`SocketException (22): Invalid argument` for the unscoped link-local bind.
The review does not need a causal explanation to assess the observed endpoint
behavior.

Each original cohort used two fresh C# processes and two fresh Rust processes. Each
run covered IPv4 then IPv6, two delayed-reply orders and two isolated client
links. All 32 prescribed client replies per cohort matched exact expected DNS
bytes, and all 16 cross-actor wire pairs matched. Rust preserved all 16 queried
source endpoints, including all eight scoped IPv6 endpoints per cohort. Each
original IPv6 phase logged four failed binds for `[fe80::53]:54053`.

The C# controller observed two IPv4 destination rows and one **unscoped** IPv6
destination row with count four per phase. It did not expose per-interface IPv6
destination counts. Rust's paired snapshots are process-wide UDP event
counters: all 26 version-1 keys are present, `received`, `dispatched` and
`replied` are four per phase, and the other 23 are zero. Direct destination-keyed
Rust counts come from the separate `S03-UDP-DEST-001` ingress probe. The paired
Rust schedule checks listener-policy isolation through required forwarded work;
the explicit positive TXT listener-group controls are in the separate
[Rust-only client-admission requalification](multi-interface-udp/report-after-client-admission.json).

The pinned C# forwarder adds an EDNS OPT record advertising 1232 bytes to
upstream queries. Rust does not add that record. Wire parity here is therefore
limited to client-facing response bytes.

## Reports and raw-artifact replay

| Cohort | Submitted report SHA-256 | Raw capture directory in this checkout | Archive manifest SHA-256 |
| --- | --- | --- | --- |
| Historical | `dc1918dc30ca1360a89e17e15e7792f6d509f9d82ebd849f7f51c9894e8ffdc8` | `.reference/q045-evidence/4ca5ab89-historical/` | `231b54928c7273a32d01f3afdeb088f3cd2df120be4c03edf5abc2b3c4df76e0` |
| `b044931f` | `4b85b149ba120fbe3f3cb4fae2dc981b936f28ecc5f891f16dbcf2aa22c2a139` | `.reference/q045-evidence/current-b044931f-paired/` | `b0cbd624aeedafc0d3eebbee91d7ef942a8411cd4df02401e959c050dc0ee566` |
| Rust requalification at `0ffdc971` using the `b044931f` C# runs | `eb6ea29fa333786ebc79d9c0967e56b6871240b207e81b89107eb9fe5923a307` | `.reference/q045-evidence/current-0ffdc971-paired/` | `83ccd2e1116f013bd9691fa016067f54eb02d59ed55a7674ebc7d74815358bcc` |

The raw artifacts remain outside Git. Each private archive contains both raw
JSON captures per actor, C# stdout and timestamped bind-failure logs, and an
`archive-manifest.json` with file sizes and digests. The checked-in report
digests pin the normalized rows and detailed source endpoints. The offline
verifier requires the complete version-1 UDP event set, distinct two-interface
topology, exact historical alternate-source row, C# probe identity, both
capture harnesses and the Rust executable and build named by each report.

From the repository root, check all six pinned reports. The next three
commands also reconcile the listed raw archives where available.

```sh
python3 -B tools/transport/check_paired_interface_udp.py
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report.json \
  --raw-dir .reference/q045-evidence/4ca5ab89-historical
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report-current.json \
  --raw-dir .reference/q045-evidence/current-b044931f-paired
python3 -B tools/transport/check_paired_interface_udp.py \
  --report evidence/s03/multi-interface-udp/paired-interface-report-current-0ffdc971.json \
  --raw-dir .reference/q045-evidence/current-0ffdc971-paired
python3 -B -m unittest discover -s tools/transport -p 'test_paired_interface_udp.py'
```

The `b044931f` build used Rust/Cargo 1.99.1, the default feature set,
`x86_64-unknown-linux-gnu`, a locked offline build, no incremental compilation,
and disabled debug information. The report records the compiler, Cargo,
lockfile and executable digests. The C# comparison uses the S00-pinned server
and library assemblies under .NET 10.0.16; its report binds the probe assembly,
host, source and project digests.

## Approved exception and retest conditions

The approved deviation keeps Rust replies on the exact address, port and scope
the client queried. The evidence supports the observed C# source variation and
bind failures, but does not establish why the C# fallback selected each
alternate address. The independent disposition audit covers both
`S03-UDP-DEST-001` and `S03-UDP-DEST-002`; do not infer a cause from the
EUI-64-looking values.

Rerun the affected pair after changes to the UDP destination adapter, ingress
or listener selection; the pinned C# build or probe; either capture harness or
observer; the reference runtime; the two-link topology or relevant kernel
behavior; or the versioned transport-counter schema. Re-run both Rust
repetitions against the pinned C# comparison and preserve the original report
and raw captures.

The independent disposition of `S03-UDP-LINK-LOCAL` is recorded in the review
linked above. Q045 structural coverage and S03 slice acceptance remain separate
open decisions.
