# S05-VALIDATION-002 signed-negative reference review

Two [Rust daemon replays](#rust-daemon-replay) each matched all 16 normalized
client replies from the pinned original, including denial proofs, AD, CD and EDE.
Cold lookups required 9–12 upstream requests in Rust and 8 in the original.
Q040 remains open pending independent review of that difference and its
performance impact. This comparison does not grant slice acceptance.

The [historical normalized Rust daemon candidate replay](resolver-negative-daemon-candidate-5ea47fb.json)
is bound to committed source `5ea47fbc98a316516aa58e4231ce9fe2f72b454b`.
It ran two isolated processes (`3869290`, `3869331`), matched all pinned
ordinary signed-negative replies and met the intended Rust rejection results
for the two semantic-denial controls. It recorded cold peer counts of
`9, 11, 9, 12, 9, 9` against the original's eight per trial. Its comparator
rejected eight cause-specific controls, including altered peer DNSSEC flags
and an altered commit. The archived normalized report retains SHA-256
`4468980cce78b6069a172825aadc27acfaa5de99c442108947f475a79756ac9b`.
Raw packets and per-process traces remain ignored under
`.reference/negative-candidate-runs/run.uPR1Lk/`.

After the CNAME-terminal negative implementation changed resolver source,
the offline verifier correctly rejected that historical report as a *current*
candidate because its `backend.rs` and `reply.rs` digests no longer matched.
The [next historical replay](resolver-negative-daemon-candidate-83df914.json) used a fresh
ignored Cargo target for both the daemon and synthetic DNSSEC peer. Its
committed source is `83df914170162c7071149abb8bb041fed70eb281`, daemon
SHA-256 `83a391a642632852763b192f3be4bb1d25e0b7f0d8453a9af4c9ef4e147a8491`
and peer SHA-256 `a697f5d8ec14bb9dec75ad5caf7bd91b3f23bb584aa3fc8b23f648b5d6984a92`.
Two distinct isolated processes (`3963475`, `3963615`) again passed all six
scenarios and eight controls. Their normalized replies, peer sequences and six
cold peer counts are exactly equal to the historical report. The current report
SHA-256 is `2197ded8ce48f15df6e18cdcaa7922bd6c939cd8e2320a3fd489323546ece34f`;
its ignored raw runs are under `.reference/negative-candidate-runs/run.vRMSx8/`.

After the resolver reply changes, the [pre-native-UDP replay](resolver-negative-daemon-candidate-pre-udp.json)
used the low-debuginfo, nonincremental fresh build at commit
`fc0941c5850bd4171ef0b4bffa48904bca746242`. The daemon SHA-256 is
`5e1e3c78b5f9e5402fc4c9152fe13e785d2f6d116c496e9811f916e3fd4554e6`,
and the peer SHA-256 is
`a2fa46a99fc50e83ed03d68088c6d25c459b4b4820cc7f13df8953a2f9794ed4`.
Two distinct isolated process IDs (`4068375`, `4068430`) passed six scenarios
and eight mutation controls. All typed replies, peer schedules and six cold
peer counts are identical across the three source-bound reports. That
report SHA-256 is `a62471d201a3483f0aa2674f1582e89d8f9eb02715afce3682e43efc5568255f`;
the ignored raw observations remain under
`.reference/negative-candidate-runs/run.ysG81k/`.

The [pre-final replay](resolver-negative-daemon-candidate-pre-final.json)
preserves the source-bound `ce5db9e` observation. After the positive-EDE
admission change, the [pre-scope replay](resolver-negative-daemon-candidate-pre-scope.json)
used a fresh isolated Cargo target at commit
`fd39f5c09bbbdb0d72a23900a80390b8de2a7eeb`. The daemon SHA-256 was
`5b8e489ee065fe76b402563b620e78f2925faaf174202e2e59cec1485a396a55`;
the synthetic peer SHA-256 was
`77ac2a106653918c3c1c63970ba2c902c7e335121534afb073aac5335e1f0252`.
Two distinct process IDs (`195022`, `195087`) passed all six scenarios and
eight mutation controls. Typed replies, peer schedules and six cold peer
counts matched the archived results; the pre-scope normalized report SHA-256
is `f55771081bac57f2db70315b5552a75a60785a291ade275060919e5b9fb697a0`.
Raw observations and build logs remain ignored under
`.reference/negative-candidate-runs/run.PCBOFq/`; only its generated Cargo
target was cleaned after verification. The [current replay](resolver-negative-daemon-candidate.json)
at source `5252a9ae24dbe55fe48fcc114b765e3d2c41620f` used two distinct
processes and rejected eight controls. It retained the same typed replies
and peer counts. Its report SHA-256 is
`051ccb32a74b2e55f08c2171f1f26bb79e56f64844a13ff708936a30ae62e267`;
raw observations are ignored under `.reference/negative-candidate-runs/run.iwSKK7/`.
The offline verifier checks each historical source tree against its named Git
commit, the current report against current source files, and rejects any
outcome difference. Extra cold peer
work, its performance impact, Q040 and S05 acceptance remain open.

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

The later `S05-VALIDATION-002` capture measures two additional signed
controls against the pinned original and the Rust daemon. The synthetic peer
signs the same SOA and NSEC RRsets with the same child key as the valid
negative cases, then changes one NSEC field before signing it:

| Control | Contradiction | Original first checked reply | Rust first checked reply |
| --- | --- | --- | --- |
| `wrong_nxdomain_interval` | The apex-to-`a.lab.example.com` NSEC interval ends before `absent.lab.example.com`. | NXDOMAIN, AD set, EDE 12. | SERVFAIL, AD clear, EDE 12. |
| `wrong_nodata_bitmap` | The exact-owner NSEC bitmap advertises A while the reply claims NODATA for A. | NOERROR, AD set, EDE 12. | SERVFAIL, AD clear, EDE 12. |

The original's second checked read returned SERVFAIL with AD clear and EDE 12
for each control. Its CD read exposed the signed SOA and NSEC records with AD
clear; the checked read after CD again returned SERVFAIL. The original made
eight loopback peer requests in each trial. The Rust candidate sent nine cold
requests in each trial, including exactly one A request for the queried name.
Its CD read exposed the signed records with AD clear and EDE 6; the next
checked read remained SERVFAIL with AD clear. This is a measured compatibility
deviation, registered as `S05-NEGATIVE-SEMANTIC`. The Rust verdict follows
[RFC 4035 §§3.2.3 and 5.4](https://www.rfc-editor.org/rfc/rfc4035.html):
a signature over an NSEC RRset does not make an unrelated name or advertised
type absent. EDE 12 is the more specific missing-proof diagnostic under
[RFC 8914 §4.13](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.13);
the Rust checked reply now uses EDE 12 for these visible contradictions.
The CD inspection retains EDE 6, matching the original. The first checked
answer and one extra cold peer request remain measured differences for review.

### EDE 12 correction on checked semantic denials

At `7167ac2`, a replay with only the expected checked EDE codes changed
passed the four signed-negative scenarios, then failed on the first
`wrong_nodata_bitmap` checked reply: Rust returned SERVFAIL with AD clear and
EDE 6 while the comparator required EDE 12. This is a test-only uncommitted
failing state; there is no immutable failing commit for the modified
expectation. An earlier attempt used the ordinary daemon binary and stopped
at fixture-root configuration parsing, before any DNS observation.

The diagnostic path now assigns EDE 12 only when a raw NSEC visibly
contradicts the claimed NODATA or NXDOMAIN. It continues to use EDE 6 for
other bogus proofs, including invalid signatures and NSEC3, and for CD
inspection. The answer remains SERVFAIL with AD clear on checked reads.
Two fresh isolated namespace replays each passed all four pinned signed
cases and both semantic controls. Each semantic control made nine cold peer
requests and none on warm or CD reads. This is a reason-specific diagnostic
judgment based on the visible NSEC fields; it does not assert that the raw
RRset passed signature validation. Independent review, Q040 closure and
integrated S05/S06 acceptance remain open.

Two independent capture invocations ran four fresh pinned .NET processes in
isolated namespaces. Their normalized reports were byte-identical, SHA-256
`653f97702cd1e6fffa97be0b4c05214b92a7daece1fa8198d6036c7fbf05828e`.
The comparator rejected seven mutations: wire AD, authority observation,
NODATA bitmap, NXDOMAIN interval, peer trace, loaded assembly digest and reused
process. The [frozen inputs](resolver-negative-semantic-inputs.json) and
[normalized observations](resolver-negative-semantic-reference.json) contain
the exact test matrix and outcomes; raw packets and generated keys stay in
ignored `.reference`. The replay checks the canonical name order and parses
the CD-visible NSEC fields independently of the daemon's verdict. Q040 and
integrated acceptance remain open pending independent review.

## Post-validation response boundary

The project-owned [`Answer::new`](../../crates/tdns-resolver/src/reply.rs)
previously accepted a negative message when every authority record carried
`Proof::Secure` and a signed SOA and NSEC existed. Those marks establish RRset
authenticity, but the boundary did not reject an NSEC bitmap that advertised
the queried A or an NXDOMAIN interval that missed the queried name. In a
synthetic post-validation unit test, all records deliberately carry
`Proof::Secure` and dummy signature bytes: this isolates the response
boundary and is **not** evidence that the dummy signatures validate.

Before the guard, `cargo +1.99.1 test --locked --offline -p tdns-resolver
s05_validation_002_rejects_secure_marked_false_nsec_denials -- --nocapture`
exited 101: `No Error ns.lab.example.com.` failed at the assertion requiring
`Failure::Bogus` for the A-advertising NODATA. An earlier invocation with
`--exact` selected zero tests and supplies no behavioral evidence. The
corrected boundary rejects an exact-owner NODATA bitmap advertising the
queried type or CNAME, and an NXDOMAIN reply whose NSEC intervals cannot
cover the queried name in RFC 4034 canonical order. It retains the full
validator's authority over signatures, wildcard and NSEC3 proofs. The same
unit test then passed three contradictory and two valid secure-marked cases;
a separate wrap-order control passed. A first guard draft also rejected an
insecure-marked negative message carrying the same contradictory NSEC: the
focused test exited 101 with `Err(Bogus)` where an insecure, non-AD result was
required. The corrected guard runs only if all authority records were marked
secure and the signed denial would otherwise receive AD. The insecure control
then passed; it neither asserts a secure denial nor invents proof of one.

A later [RFC 4034 §6.1](https://www.rfc-editor.org/rfc/rfc4034#section-6.1)
regression exercises Hickory 0.26.4 `Name::Ord` through the exact nine-name
example, rightmost-label precedence, ASCII case folding, a shorter label
before the same label plus a zero octet, and an NSEC interval whose endpoints
must be excluded. The [unit test](../../crates/tdns-resolver/src/reply.rs)
passed on Rust 1.99.1 alongside the secure-marked NODATA/NXDOMAIN controls:
39 resolver library tests passed. The first focused invocation used `--exact`
without the module path and selected zero tests. The next invocation failed
while constructing the escaped control-byte names through `from_ascii`;
using `Name::from_labels` with raw octets corrected that test fixture. This
confirms the comparator behavior used by the local NSEC guard for these
vectors. It does not validate signatures or close the remaining Q040 daemon
comparison and independent review.

Two fresh isolated Rust daemon processes each matched all four pinned
signed-negative scenarios and rejected both semantic contradictions. Their
logs were byte-identical, SHA-256
`a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`.
Two broader DNSSEC daemon processes also produced identical passing logs,
SHA-256 `ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`.
This added a project-owned fail-closed check without changing the observed
first-read Rust verdict or the then-existing EDE 6-versus-12 difference. The [local
`1945aeb` integrated rerun](INTEGRATION-2026-12-18-1945AEB.md) passed on that source;
independent review, integrated acceptance and Q040 closure remain open.

The [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50206831626)
and [Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50206831765)
workflows passed at `a80c596da671ea6b9321a68fe6f35d7b29dca94b`.

### Exact-owner NXDOMAIN contradiction

A later review found a narrower boundary gap. A single secure-marked NSEC
whose owner equals the queried name was already rejected because its interval
does not cover its owner; that first added test passed and did not reproduce a
defect. The corrected synthetic test includes two NSEC records: one owns the
queried name, while another interval covers it. Before the follow-up fix,
`cargo +1.99.1 test --locked --offline -p tdns-resolver
s05_validation_002_rejects_secure_marked_false_nsec_denials -- --nocapture`
exited 101 at the NXDOMAIN assertion: the interval had overridden the
exact-owner contradiction. These records carry `Proof::Secure` and placeholder
signature bytes solely to test `Answer::new`; their cryptographic validity is
not asserted. The boundary now rejects NXDOMAIN if **any** NSEC names the
queried owner, even when another interval covers it. The focused test,
full `tdns-resolver` suite, formatting and strict resolver Clippy passed.
Locked offline workspace tests passed 468 default and 473 DNSCrypt-enabled
tests, zero failures and 11 ignored in each. Strict workspace Clippy, the
offline evidence verifier (212 comparator tests) and the pinned-upstream API
plan checker (287 pairs across 14 files) passed.

Two fresh isolated signed-negative daemon replays passed with identical log
SHA-256 `a48811374d40059d10f10829ea9c19235fc3612fefa6be4c707d7c230edb9ac9`;
two broader DNSSEC daemon replays passed with identical log SHA-256
`ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`.
Those existing real-signature trials did not exercise the new synthetic
two-NSEC contradiction. The [local integrated rerun at `ed50b23`](INTEGRATION-2026-12-18-ED50B23.md)
passed; the [later `2ece5a8` rerun](INTEGRATION-2026-12-18-2ECE5A8.md) retained
those controls. Independent review, integrated acceptance and Q040
closure remain open.

## Reproduce

From the repository root, with the S00 pinned .NET 10 reference checkout and
the Rust 1.99.1 toolchain installed:

```sh
git fetch origin dev plan
cargo +1.99.1 test --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation pinned_hickory_orders_the_negative_proof_names_canonically
python3 -B tools/reference/check_resolver_negative_proof_reference.py
python3 -B tools/reference/check_resolver_negative_semantic_reference.py
bash tools/reference/capture_resolver_validation.sh --negative-proof
bash tools/reference/capture_resolver_validation.sh --negative-semantics
```

For the Rust candidate, build a fixture-root daemon and validation peer, then
run twice with a fresh network namespace each time:

```sh
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
cargo +1.99.1 test --locked --offline -p tdns-resolver s05_validation_002_rejects_secure_marked_false_nsec_denials
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_daemon_negative_proof.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer"
```

Repeat both capture commands for a second independent invocation and compare
the resulting `resolver-negative-proof-comparison.json` and
`resolver-negative-semantic-comparison.json` files within each pair. The
capture script verifies pinned source revisions, builds the isolated C#
runner, and checks loaded assembly digests. The comparator runs automatically.
