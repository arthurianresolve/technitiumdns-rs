# S05-VALIDATION-002 signed-negative reference review

This is reference evidence for Q040, not a slice acceptance record. The Rust
daemon still needs an independent replay of the full negative response,
including proof records, AD, CD and EDE. Q040 remains open.

## Canonical-order and proof checks

The pinned Hickory 0.26.4 `Name::cmp` compares fully qualified names from the
rootward label to the local label. It folds ASCII letters and compares each
label as unsigned octets, with a shorter equal prefix first. This matches
[RFC 4034 §6.1](https://www.rfc-editor.org/rfc/rfc4034.html#section-6.1).
Its own source includes the RFC's worked ordering example. The local Rust
test `pinned_hickory_orders_the_negative_proof_names_canonically` additionally
checks the exact NSEC interval names in this capture.

The Python comparator has a separate RFC-order oracle, checked against the
worked example including octets `01` and `80`. It decodes the NSEC successor
and type bitmap directly from DNS wire bytes. For NXDOMAIN it requires
`lab.example.com < absent.lab.example.com < z.lab.example.com` and separately
`lab.example.com < *.lab.example.com < z.lab.example.com`. For NODATA it
requires an NSEC owned by the queried apex with neither A nor CNAME in its
type bitmap. The NODATA proof points to `ns.lab.example.com`; the exact
successor is pinned in the comparator. These checks do not use the Rust
candidate's output.

## Pinned original observations

`resolver-negative-proof-inputs.json` pins four signed scenarios, four
queries per scenario, SHA-256 of Bouncy Castle, and the original source build
pins. `resolver-negative-proof-reference.json` contains reviewed normalized
outputs only. The original C# server and library were loaded from the S00
pinned builds in an isolated network namespace with a synthetic DNSSEC peer
and an independent root trust anchor. Each of two script invocations ran two
fresh .NET processes per scenario. The two normalized reports were byte for
byte identical, SHA-256
`e528cd1ec29726413cab6066f75c1d84df3c252122b9705cf4638a874cd8985b`.
The input SHA-256 is
`7ba732bffeb4fc2f2100bea1d65cdf13e9a9299ea9bda81d300c50e4ca2a2773`.

| Scenario | Checked cold/warm/after CD | CD query | Authority on successful reply |
| --- | --- | --- | --- |
| Valid NODATA | NOERROR, AD set | NOERROR, AD set | SOA, SOA RRSIG, NSEC, NSEC RRSIG |
| Corrupt NODATA NSEC signature | SERVFAIL, AD clear, EDE 6 | NOERROR, AD clear, EDE 6 | Present on CD only |
| Valid NXDOMAIN | NXDOMAIN, AD set | NXDOMAIN, AD set | SOA, SOA RRSIG, NSEC, NSEC RRSIG |
| Corrupt NXDOMAIN NSEC signature | SERVFAIL, AD clear, EDE 6 | NXDOMAIN, AD clear, EDE 6 | Present on CD only |

All phases retained the expected CD bit. Each scenario made eight peer
queries, and all observed peer sources were loopback. The comparator checked
the client request, DNS header, answer and authority sections, OPT/DO bit,
EDE and signature metadata against the raw wire before normalizing. Seven
mutations were rejected: AD bit, authority observation, NODATA type bitmap,
NXDOMAIN NSEC interval, peer trace, loaded assembly digest and reused
process. Raw packets, generated keys and private configuration remain in the
ignored `.reference` directory.
The Resolver trial workflow checks the frozen projection with Python and
needs no .NET runtime.

## Reproduce

From the repository root, with the S00 pinned .NET 10 reference checkout and
the Rust 1.99.1 toolchain installed:

```sh
git fetch origin dev plan
cargo +1.99.1 test --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation pinned_hickory_orders_the_negative_proof_names_canonically
python3 -B tools/reference/check_resolver_negative_proof_reference.py
bash tools/reference/capture_resolver_validation.sh --negative-proof
```

Repeat the capture command for a second independent invocation and compare
the two generated `resolver-negative-proof-comparison.json` files. The
capture script verifies pinned source revisions, builds the isolated C#
runner, and checks loaded assembly digests. The comparator runs automatically.
