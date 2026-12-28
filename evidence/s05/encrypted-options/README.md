# Encrypted forwarding with padding and extended DNS errors

MI-024, MI-025 and MI-049 cover nonvalidating DNS over TLS and HTTP/2,
plus a UDP ordering control. The original uses the Advanced Forwarding app.
Rust exercises the native resolver for diagnostics and both explicit and
native forwarders for padding. All trials use synthetic loopback peers.

## What reached the client

The [input file](cases.json) retains the five [S03 cases](../../s03/current/EDE-OPTIONS.md)
in their original order, then adds a valid EDE before a short one, an
intervening option 16, an ordered sequence with two valid EDEs, and a
neutral code 0 with text `ok`. The two encrypted peer names have identical
wire lengths. Each peer answers A `192.0.2.45` at TTL 60. Each daemon starts
with an empty cache. Both client queries have RD set and an empty 1232-byte
OPT. The second uses a different ID.

The [pinned server](original.json) ran twice per transport and input in
36 fresh processes. Eight additional processes repeated the [padding
controls](../encrypted-padding/README.md). Every client received an answer
on both reads. No warm read made a peer request during the observation window.

| Peer options | Technitium cold and warm | Native Rust cold and warm |
|---|---|---|
| Code 0 with text | A with code 0, then A without diagnostics. Direct cache reads found A. | A with the same bytes, then A without diagnostics. |
| Option 16 alone | A without diagnostics on both reads. Direct cache reads found A. | A without diagnostics on both reads. |
| Code 15 alone | A with codes 15 and 35 on both reads. The server added the blocking peer's endpoint to the text and stored a BlockedCache record at TTL 60. | A with code 15 only on the cold read. No synthetic attribution. |
| Any of the six sequences with a short EDE | One EDNS request and one plain retry, then SERVFAIL with codes 23 and 13 on both reads. Direct cache reads found FailureCache at TTL 10. | One peer request, A on both reads. Only valid EDEs appear on the cold read, in wire order. |

Technitium sent DO clear. Native Rust requested signatures with upstream DO
set and returned AD, DO and CD clear to this client. The
`S05-UPSTREAM-DO`, `S05-POS-EDE-ADMISSION` and `S05-BLOCKED-EDE`
differences remain pending independent review. This compares the specified
routes and does not establish parity across validation modes or stale refresh.

The [UDP regression](../../../crates/tdnsd/tests/forwarding_config/edns.rs)
uses the S03 name and A `192.0.2.53`. It checks both reads for each input.
Responses carrying unrelated option 16 bypass explicit cache admission,
so the second query fetches again in three cases. The other six warm reads
suppress diagnostics and require no peer work. A separate [wire test](../../../crates/tdns-wire/tests/datagram.rs)
compares the entire message against independent octets after one and two
filter passes, including two distinct option 16 payloads and EDEs on both
sides of a removal. The archived instruction mapping remains historical.

## Unsolicited padding

At `dff1960e`, adding only the independent reply-padding case failed on the
first DoT reply, ID 21. A peer supplied 31 bytes of option 12 while query
padding was disabled, and the client received that option. The [forwarder](../../../crates/tdns-resolver/src/lib.rs)
now removes unsigned DoT and DoH reply padding before measuring admission
and shaping the client response, even when the query was unpadded.

The explicit regression covers all four query and reply combinations on
both transports. Peer queries measured 56 bytes by default and 128 with
the flag. The native regression independently checks padded and unpadded
replies to 56-byte queries. All twelve cases returned the A on both reads
without client padding, with one cold peer request and no additional request
within 100 ms of the warm reply. The [wire controls](../EDNS-PADDING.md)
cover the payload limit, DO, CD and ECS. Query padding remains opt-in.

## Reproduction

The [collector](../../../tools/reference/capture_encrypted_options.py) checks
the four assembly identities, DNS correlation, raw option bytes, selected
route, TLS or HTTP metadata, cache record data and both client replies.
It checks each peer count after a 100 ms pause and again at shutdown.
The pilot HTTP/2 run from the project directory timed out before Kestrel
startup. The paired run used each fresh trial directory as its content
root. Raw logs, peer keys, certificates and server state stay outside Git.

Use the S00 build and the pinned Advanced Forwarding app for capture.
The second command reconstructs the report offline from the retained files.
The unit checks require only the committed synthetic data.

```sh
python3 -B tools/reference/capture_encrypted_options.py "$work" --app-bin "$app"
python3 -B tools/reference/capture_encrypted_options.py "$work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_encrypted_options.py
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config -- s05_forward_004 edns:: --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram -- s03_ede_options s05_forward_004
```

All nine inputs on both routes and both repeats passed the original
checker. Byte-for-byte reconstruction passed. The ten offline rejection
controls include missing cases, process reuse, a changed assembly, diagnostic
order, cache state, retry count and warm work. S03 and S05 structural
coverage, independent review and integrated qualification remain open.

## Direct Rust cache observations at 8e06f9e6

The [candidate report](candidate-8e06f9e6.json) covers default features on
Linux x86-64 with Rust 1.99.1 and the locked dependency graph. Each of the
five daemon regressions ran twice on the ordinary executable and twice on
a separately built observer. Each run used its own loopback namespace.
These 20 tests exercised 156 fresh daemon processes and 312 client replies.
No stock process emitted a private snapshot. The observer checked 44
native publications and 44 warm selections. Replaying all retained logs
reconstructed the report exactly.

The [observer](../../../tools/reference/observe_encrypted_options.py)
adds two synthetic names to the existing admission observation technique
in a detached checkout. It reads the message and diagnostic list separately.
Every native cache held one A record for the expected owner at TTL 60,
without an OPT, glue, failure, retry or active flight. Each warm selection
pointed to the same retained answer. The cached diagnostics contain
only the valid EDE payloads in input order. The ordered case retained
`000f` followed by `00006f6b`.

Both transports charged 1,165 bytes per entry with no valid diagnostic,
including the padded, short-only and unrelated-option controls. Each valid
diagnostic added four option header bytes plus the payload length. The
ordered case charged 1,179 bytes. These are cache reservations in this
build. The measurements do not establish heap usage or latency.

The [collector](../../../tools/reference/observe_encrypted_options.py)
uses separate Cargo targets and builds the ordinary daemon after the
integration harness in each target. The original run used the same locked
commands in advance with `--built`. To reproduce the source-bound campaign,
use the measured runtime and the linked observation tools, a new work
directory and then the same directory for replay.

```sh
python3 -B tools/reference/observe_encrypted_options.py "$rust_work"
python3 -B tools/reference/observe_encrypted_options.py "$rust_work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_encrypted_options.py
```

The implementation tree passed 1,154 workspace tests with zero failures
and 16 ignored. Formatting, locked build, strict all-target Clippy and
warnings-denied Rustdoc passed. Broader campaigns tied to earlier production
trees still require requalification.
