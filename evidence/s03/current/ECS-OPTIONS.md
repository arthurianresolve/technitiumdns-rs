# ECS option boundary measurements and absence pair

The [four-case report](ecs-options.json) adds eight isolated profiles for the
archived default Linux daemon and repeats every application case on the
packaged Rust 1.99.1 daemon: 16 fresh processes. It supports a candidate pair
for shared slot `335.0`, owned by S02-DECODE, S03-EGRESS and S05-ECS. Its
Boolean source guard is `options.is_empty()`. Independent pair review remains
pending; the slice-pattern and uniqueness gaps are separate obligations.

The source/runtime baseline remains `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`,
crates tree `613e189257e2c0967dc5286740babf1ca485882e`, with instrumented
executable SHA-256
`493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.
No production Rust or root build input changed. The evidence extends the
retained executable's measurements; the ordinary build supplies functional
controls and receives no transferred coverage.

## Independent application assertions

The [input and expectation module](../../../tools/reference/s03_ecs_options.py)
constructs fixed DNS packets from synthetic bytes. Every query has one IN A
question, RD set, a 1232-byte EDNS budget and version zero. A valid IPv4 ECS
option carries family 1, source prefix 24, scope zero and address `192.0.2.0`.
The duplicate case repeats that complete option; the surplus case adds a
byte beyond the prefix-implied address length. Expectations are prescribed
outside the Rust candidate. This is a scoped correctness check, not a new
C# parity measurement or an independent compatibility review.

The rejection expectations extend the pre-existing
[codec contract controls](../../../crates/tdns-wire/tests/datagram.rs):
duplicate options fail request-ECS validation and surplus bytes fail packet
decode. The [dispatcher](../../../crates/tdns-engine/src/lib.rs) and
[peer adapter](../../../crates/tdnsd/src/dns.rs) specify SERVFAIL for the
resulting resolver failure and header-only FORMERR for decode failure.
Those response bytes are manually encoded in the expectation module rather
than copied from capture logs. The
[original malformed-input observation gap](../../s05/ECS-CACHE-REVIEW.md)
remains open; these cases do not approve a compatibility difference or claim
that the pinned C# server returns the same errors.

| Case ID | Input | Expected daemon result | Expected peer work |
| --- | --- | --- | --- |
| `S03-ECS-OPTIONS-EMPTY` | Empty OPT | Exact NOERROR A answer with empty OPT | One exact query and prescribed answer |
| `S03-ECS-OPTIONS-SINGLE` | One canonical ECS | Exact NOERROR A answer with the client ECS | One exact query and prescribed ECS answer |
| `S03-ECS-OPTIONS-DUPLICATE` | Two canonical ECS options | Exact SERVFAIL, original question and empty OPT | Zero requests in the observation window |
| `S03-ECS-OPTIONS-SURPLUS` | One surplus-byte ECS | Exact header-only FORMERR | Zero requests in the observation window |

Every process runs in a fresh suite network namespace with only loopback;
its configured peer is a controlled UDP socket. Readiness is checked before
the query. The collector checks the complete query before sending its fixed
answer, validates the daemon's reply source, and monitors both sockets for
300 ms after the client reply. It rejects extra replies and unexpected peer
work. The positive empty/single cases establish that the configured peer
observer can receive actual work. Zero work is bounded by that measured
window. All processes shut down cleanly with no stderr.

## Measured paths and attribution

For both trials the `(true, false, function entries)` triples are:

| Shared slot | Empty OPT | One ECS | Duplicate ECS | Surplus-byte ECS |
| --- | --- | --- | --- | --- |
| `333.0`, EDNS presence | `(14,0,14)` | `(15,0,15)` | `(2,0,2)` | `(0,0,0)` |
| `334.0`, aggregate slice pattern | `(0,14,14)` | `(15,0,15)` | `(0,2,2)` | `(0,0,0)` |
| `335.0`, options empty | `(14,0,14)` | `(0,0,15)` | `(0,2,2)` | `(0,0,0)` |
| `336.0`, duplicate count | `(0,0,14)` | `(0,0,15)` | `(2,0,2)` | `(0,0,0)` |

The source crosswalk binds `335.0` to one complete Boolean expression in the
synchronous `ecs_option` body. No repetition, enclosing callback, async block
or opaque construct can repeat that source evaluation within an entry. Both
candidate endpoints enter the same compiled helper, retain EDNS and fail its
preceding slice pattern in every entry. Their target totals equal their
entry totals and have one verdict throughout each case. The first actual
entry therefore supplies a true endpoint in EMPTY and a false endpoint in
DUPLICATE. The selected decision has no other Boolean operands. Different
numbers of helper entries do not substitute for identifying an invocation.

The two zero triples in the SINGLE column are measured skips inside an
entered helper. In SURPLUS the linked helper has zero entries: decoding
rejects the packet before a `Datagram` reaches it. The shared raw replay
separately verifies that the helper's record exists; absent triples here do
not classify the occurrence as counterless.

## Remaining gaps

The new data measures `336.0` true but not false. A malformed wire payload
cannot be assumed to construct a non-Subnet value inside the Subnet list:
the decoder and all typed construction/mutation paths need separate review.
The dependency's public OPT tuple storage prevents a general invariant from
being inferred from its `insert` helper alone. No infeasibility disposition
or exclusion is granted.

Slot `334.0` retains aggregate true/false outcomes but lacks the daemon's
implicit-condition mapping and pairs. The new single-ECS response also
exposes both outcomes at `373.0`, the non-EDE code guard. Its enclosing OR
also contains a guarded variant/code macro. The skipped right operand is not
independently held fixed, and callback attribution remains open. The source census
keeps those structural parts visible. The new shared totals are 101 candidate
pairs and 671 open slots, including other slice owners. Ten open shared slots
have both outcomes; two affect S03. The primary ledger remains 265 / 125 and
the S03 supplement remains 66 / 28. No release denominator or percentage is
asserted.

The later [hardware-observer campaign](ECS-PATTERN-HARDWARE.md) separately
maps the archived daemon's two pattern checks and adds a length-condition
candidate. Constructor false, typed constraints and observer review remain
open, so the aggregate slot is still unclosed. The measurements in this
four-case report retain their original scope and counts.

Initial construction-path inspection narrows the next review. `Datagram`
keeps its `Message` field private. Its fresh message constructors are bounded
decode and `error_from_header`; other `Self(...)` sites wrap a clone or
truncation of an existing message. ECS source capping and response scope
construction remove prior Subnet options and insert a typed Subnet. Retry
and rebinding remove Subnet options; padding/EDE helpers insert other fixed
codes or retain/remove existing options. These source observations do not
establish that every reachable constructor, clone, decoder and mutation
preserves the code/variant relation. The dependency decoder, `read_sections`,
EDNS conversion, wrapper privacy and all mutation paths need one complete,
source-bound review before an infeasibility proposal for `336.0` or an
implicit pattern condition can be accepted.

## Reproduction

```sh
unshare -Urn python3 -B tools/decision-coverage/s03_ecs_options.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$work"
python3 -B tools/decision-coverage/s03_ecs_options.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$work" --replay
python3 -B tools/decision-coverage/s03_shared_measurements.py \
  .reference/nightly/release/tdnsd "$work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_ecs_options
python3 -B tools/reference/verify_evidence.py
```

Use the retained capture directory with its pinned maps and raw suite
profiles, and a fresh `ecs-options` subdirectory for initial capture. Keep
raw profiles, process logs and binaries outside Git. Only normalized synthetic
observations and engineering controls are committed. The verifier checks
build and input identities, both application builds, distinct profiles,
entry consistency and linked counter layout, source bounds and homogeneous
preceding/target guards. Mutated work counts, reply bytes, quiet windows,
numeric Booleans, missing trials, repeated contexts and changed ownership
are rejected.

On integrated baseline `28965ab8daf50a7c31b02e5bbbd45e498dafa7b0` plus
this increment, all 857 offline evidence tests and 68 focused ECS,
measurement, pair and source controls passed. A further control checks that
the complete ECS bound, including its observer label, cannot be reassigned
to another guard. Capture and raw replay of the 16-process ECS campaign
agreed, and the source crosswalk replay matched exactly. All 100 previous
pair definitions and all previous source crosswalk relations are unchanged.
The complete 1,140-profile raw replay matched the merged measurement report
exactly, including raw record layouts and all counter observations. All
1,132 prior profiles are preserved unchanged. The new cases add no previously
missing outcome at the primary ledger's open slots, so its counts remain
265 candidates / 125 open. Plan consistency and all 224 local links in the
updated documentation passed their checks.
