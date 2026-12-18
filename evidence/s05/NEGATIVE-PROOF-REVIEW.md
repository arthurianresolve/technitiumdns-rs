# S05-VALIDATION-002 signed-negative reference review

Two [Rust daemon replays](#rust-daemon-replay) each matched all 16 normalized
client replies from the pinned original, including denial proofs, AD, CD and EDE.
Cold lookups required 9–12 upstream requests in Rust and 8 in the original.
Q040 remains open pending independent review of that difference and its
performance impact. This comparison does not grant slice acceptance.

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

## Rust daemon replay

The first daemon replay at `1dcdc7799877f092bf28cecd1e8389b2221436f8`
failed on valid NODATA cold: it returned only the SOA with AD clear, instead
of SOA, both RRSIGs, NSEC and AD set. The native backend was discarding
Hickory's validated `authorities` when converting a negative result.

The corrected local candidate preserves bounded authority proof records and
sets AD only when the validated negative response contains a signed SOA and
signed denial record. A corrupt denial leaves checked replies as SERVFAIL
with EDE 6; CD can inspect the proof without conferring AD. The
[daemon replay](../../tools/reference/replay_daemon_negative_proof.py) checks
the exact normalized client projection from this frozen reference, including
NSEC successor and type bitmap, in a disposable loopback network namespace.
Two independent post-change runs each matched all 16 replies; the existing
signed daemon matrix also passed. The added CI step repeats the replay twice.
After the synthetic peer's absent-name NS branch was extended for the daemon
trial, `bash tools/reference/capture_resolver_validation.sh --negative-proof`
rebuilt the pinned .NET runner and peer in isolation and again reported four
signed-negative trials agreed and seven controls rejected. This confirms the
new peer branch did not change the frozen original-server projection.

| Scenario | Original cold peer requests | Corrected local candidate | Extra Rust requests |
| --- | ---: | ---: | --- |
| Valid NODATA | 8 | 9 | One child DNSKEY |
| Corrupt NODATA denial | 8 | 11 | Child DNSKEY, apex NS and DS |
| Valid NXDOMAIN | 8 | 9 | One child DNSKEY |
| Corrupt NXDOMAIN denial | 8 | 12 | Child DNSKEY, absent-name NS, apex NS and DS |

All warm, CD and checked-after-CD reads added zero peer requests in these
runs. The extra cold work is a measured difference in Hickory's route-local
resolution and validation path. It has no approved compatibility-deviation
disposition or performance acceptance. Q040 remains open pending peer-work
adjudication and independent review; S05/S06 integrated acceptance also
remains open.

## Signed semantic denial controls

The later `S05-VALIDATION-002` daemon replay adds two **candidate-only**
controls to the four frozen original-server comparisons. The synthetic peer
signs the same SOA and NSEC RRsets with the same child key as the valid
negative cases, then changes one signed NSEC field before sending it:

| Control | Contradiction | Checked daemon result |
| --- | --- | --- |
| `wrong_nxdomain_interval` | The apex-to-`a.lab.example.com` NSEC interval ends before `absent.lab.example.com`. | SERVFAIL, AD clear. |
| `wrong_nodata_bitmap` | The exact-owner NSEC bitmap advertises A while the reply claims NODATA for A. | SERVFAIL, AD clear. |

For each control, a CD read returned the signed SOA and NSEC records with
their intended successor or A bitmap. The next checked read still returned
SERVFAIL with AD clear. Two fresh network-namespace processes each passed
all four frozen scenarios plus both controls. Each control's cold read sent
nine peer requests, including exactly one A request for the queried name.
The replay checks the canonical name order and parses the CD-visible NSEC
fields independently of the daemon's verdict. The controls verify that this
candidate does not treat a valid NSEC signature alone as a denial proof.
They are not original-server observations and do not close Q040 or grant
integrated acceptance.

The [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50206831626)
and [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50206831765)
workflows passed at `a80c596da671ea6b9321a68fe6f35d7b29dca94b`.

## Reproduce

From the repository root, with the S00 pinned .NET 10 reference checkout and
the Rust 1.99.1 toolchain installed:

```sh
git fetch origin dev plan
cargo +1.99.1 test --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation pinned_hickory_orders_the_negative_proof_names_canonically
python3 -B tools/reference/check_resolver_negative_proof_reference.py
bash tools/reference/capture_resolver_validation.sh --negative-proof
```

For the Rust candidate, build a fixture-root daemon and validation peer, then
run twice with a fresh network namespace each time:

```sh
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_daemon_negative_proof.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer"
```

Repeat the capture command for a second independent invocation and compare
the two generated `resolver-negative-proof-comparison.json` files. The
capture script verifies pinned source revisions, builds the isolated C#
runner, and checks loaded assembly digests. The comparator runs automatically.
