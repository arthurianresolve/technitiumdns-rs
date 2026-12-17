# Decoder and encrypted listener limits

**17 December 2026. Q036 and Q037 resolved at revision 2 for the S06 cases below.**
The [tested implementation](https://github.com/arthurianresolve/technitiumdns-rs/commit/3d5e775e52767b1388f76ae8f5d447968940241e)
used Rust 1.99.1 on x86_64-unknown-linux-gnu, default workspace features and
Cargo.lock SHA-256 `277e49678c21755e601d0ecd4d84a25e906fd92ded8a360672cf71b8a148fe5b`.
All requests and zones were synthetic. The original implementation supplied
the valid DNS comparison. Work accounting, allocation limits, early-data
policy and resource thresholds are Rust project requirements.

Separate Codex reviews checked the decoder and encrypted transport results.
The decoder review also decoded the eight original packets with dnspython
2.9.2 and reproduced the allocation figures. The transport review checked
the baseline sources, pressure test identity, handshakes and both release
runs. These are functional results without MC/DC credit. The [S06 review](EXIT.md) records
the later Q024, Q025 and Q033 authority comparisons.

## Q036 bounded decoding

**The decoder read each admitted section once, including empty opaque
records.** The [adapter](../../crates/tdns-wire/src/datagram.rs) converts
empty unknown records in that pass. There is no retry to charge. Before
allocating sections it checks minimum wire sizes and reserves a conservative
bound of at most 4,194,304 pointer visits per frame, allowing one name per
question and up to three per record. Potential spans in unrelated bytes can
cause conservative rejection. Recheck that assumption on codec changes.

### S02-DECODE-001

Two pinned Technitium processes and two Rust runs agreed on all
[eight cases](decode-reference.json). Each used an NS question, an NS
answer, TYPE65003 with zero or three data bytes and a final A record.
The [original probe](../../tools/reference/Decode/Program.cs) measured
record offsets and stream position. The [Rust check](../../crates/tdns-wire/tests/decode_reference.rs)
decoded and re-encoded the packet, compared the records and used a separate
reader to check positions against the constructed input. The public Rust
datagram retains no input offsets. The comparator checks input hashes, order,
owner, class, TTL, type, data and complete consumption.

| IDs | Expanded target bytes | Opaque bytes | Plain / compressed input bytes | Final A offset, plain / compressed |
|---|---:|---:|---:|---:|
| 43001–43002 | 20 | 3 | 147 / 81 | 113 / 65 |
| 43003–43004 | 20 | 0 | 144 / 78 | 110 / 62 |
| 43005–43006 | 255 | 3 | 852 / 316 | 583 / 300 |
| 43007–43008 | 255 | 0 | 849 / 313 | 580 / 297 |

The separate Q021 rerun matched 18 exact TXT replies on both UDP and framed
TCP, eight service cases and three SOA layouts. The comparison rejected the
overrun control. This covers unsigned serialization. S07 repeats it for TSIG
and transfers.

### S02-DECODE-002

The [test counters](../../crates/tdns-wire/src/datagram/measure.rs) report
forward consumption, scanned byte pairs, reserved traversal, passes, record
checks and empty conversions separately. The bound is an estimate of
permitted work. It does not measure internal Hickory operations or CPU time.

- Each replay verified 22 traces, with 18 section passes, six empty conversions
  and four budget rejections before section reads. Plain, direct and chained
  owners needed charges of 0, 7 and 14 in this fixture. The wire tests used
  lower thresholds of 6 and 13 to exercise rejection. The comparator rejected
  omissions of a pass, an empty conversion or three name slots even with the
  same trailing-byte verdict.
- Expanded names succeeded at 255 wire bytes and failed at 256. A truncated
  second owner left the cursor at the record boundary. A valid decode followed
  each rejection. Frames succeeded at 65,535 bytes and failed at 65,536.
  The largest measured section vector capacity was 2,228,312 bytes against an
  8 MiB test threshold. This excludes nested allocations and allocator overhead.
- The [loopback test](../../crates/tdns-engine/tests/decode_ingress.rs) varied
  five errors, two owner layouts and two opaque lengths. Each of UDP and TCP
  returned 20 empty FORMERR replies at default limits. The recursion policy
  runs before decoding. Controllers, authority, resolver and postprocessors
  saw zero rejected requests. Every error was followed on the same socket or
  stream by an authoritative SOA and a successful resolver control. Four pairs
  per transport used 4,095 and 4,096 bytes. The pinned snapshot, generation 7,
  serial 100 and persisted manifest were unchanged. Reopening yielded the
  original A record. Over-budget traversal was exercised at the wire layer.
- A separate Linux debug process ran 256 short/full pairs. Its peak RSS
  rose from 3,944 to 4,200 KiB against an 8,192 KiB growth threshold.

### Allocation measurements

The [opt-in tool](../../tools/decode-alloc/src/main.rs) measures decode and
drop on one thread. It uses [allocation-counter 0.8.1](https://docs.rs/allocation-counter/0.8.1/allocation_counter/)
to observe allocator calls and simultaneous live bytes. Its own locked
workspace isolates the global allocator from the daemon and required CI.
The codec uses the daemon's Hickory 0.26.4 features. The root lockfile and
runtime dependencies are unchanged.

Two release runs reproduced the [16 rows](decode-alloc.csv) exactly after
one warm-up and eight measured iterations per row. The size column is the
full length. Truncated cases remove one byte. Both layouts and both opaque
lengths were tested at 4,096 and 65,535 bytes.

| Per decode and drop | Test limit | Highest observation |
|---|---:|---:|
| Allocation calls | 65,536 | 13 |
| Total requested bytes | 33,554,432 | 2,291,615 |
| Peak live bytes | 16,777,216 | 1,720,409 |
| Retained bytes | 0 | 0 |

The oversized control required zero calls. The observer detected a retained
eight-byte allocation. These thresholds apply to this corpus. They do not
impose a production heap quota.

## Q037 encrypted listeners

**All eight normal-policy early offers were rejected across two runs.**
Every follow-up reached the handler once. Both runs completed all 192
recovery cycles and observed zero remaining runtime tasks after shutdown.
[Reviewed measurements](encrypted-limits.txt) contain two sets of 20
handshakes and four process summaries. The [offline check](../../tools/reference/verify_encrypted.py)
requires complete observations and checks each budget.

### S03-EARLY-001

The [handshake tests](../../crates/tdns-transport/src/early_data.rs) used
one TLS 1.3 ticket per connection with a disposable shared store. The normal
policy advertises zero early bytes on DoT, DoH/2, DoQ and DoH/3. Each protocol
ran five sessions in order.

| Session | Offer | Accepted | Handler calls before follow-up | Follow-up calls |
|---|---|---|---|---:|
| Test issuer, full | No | No | 0 | 1 |
| Test issuer, resumed | Yes | Yes | 0 for TLS, 1 for QUIC | 1 |
| Normal policy, resumed | Yes | No | 0 | 1 |
| Normal policy, resumed | No | No | 0 | 1 |
| Normal policy, fresh | No | No | 0 | 1 |

TLS reported the handshake kind. The test issuer allowed 4,096 bytes and
read the accepted control bytes separately after handshake completion,
before starting the DNS handler. QUIC used the maximum early-data setting
only for the control. The client transmitted stream data before server
acceptance, and the accepted control reached the handler. With the normal
policy the early stream reported rejection. The QUIC fixture distinguished
resumption by retaining the issuer identity across certificate rotation
and checked that a fresh client saw the replacement. The observation
boundary is the follow-up request. No normal-policy early request reached
the handler at any point in the test.

### S03-EARLY-002

The same [release probe](../../crates/tdns-transport/tests/encrypted/pressure.rs)
failed the stalled-response deadline on DoH/2 and DoH/3 at
[73f53ad](https://github.com/arthurianresolve/technitiumdns-rs/commit/73f53ad7b06c59de73253dce7e10c24545002ba7).
DoQ passed on that baseline. The probe SHA-256 was
`1c42f71caca3910320e0bc4ba9239394d8dab8251acd7b15e8bcb50688165d90`
on both builds.

[HTTP/2](../../crates/tdns-transport/src/doh.rs) now reserves flow-control
credit before submitting each portion of a DNS response. Previously the
full reply could be queued immediately. [HTTP/3](../../crates/tdns-transport/src/doh3.rs)
previously started a fresh frame timeout after lookup. Both protocols now
use the earlier of the original request deadline and frame timeout for
successful writes. The request budget starts at DNS dispatch after framing.
HTTP errors can precede dispatch and retain separate handling. The
measurement ends at transport submission or reset. It does not cover kernel
transmission or peer acknowledgement.

Each process ran 24 cycles with one global and one per-peer connection slot.
The test exercised a 200 ms request budget and 5 s frame timeout. DoT held
a reader open until the slot was reusable and separately expired a pending
lookup. On each multiplexed connection the client held two successive groups
of 16 replies at 65,535 bytes with a 1,024-byte window. Lookup used 100 ms.
Every group received headers or length fields before its first deadline.
The test checked each reset code and a decrease of 16 live tasks. The first
observed reset had to follow the earliest deadline and all resets and task
drops had to complete within 75 ms of the latest deadline in that group.
Timing therefore applies to the group.

| Protocol | Resets per run | Reused slots per run | Max group lag µs, runs 1 / 2 | CPU ms, runs 1 / 2 | Peak RSS KiB, runs 1 / 2 |
|---|---:|---:|---:|---:|---:|
| DoT | 0 | n/a | n/a | 310 / 220 | 7,348 / 7,600 |
| DoH/2 | 768 | 384 | 16,870 / 22,546 | 360 / 300 | 8,988 / 8,976 |
| DoQ | 768 | 384 | 8,375 / 23,606 | 320 / 440 | 9,552 / 9,528 |
| DoH/3 | 768 | 384 | 28,638 / 19,969 | 380 / 460 | 9,780 / 9,508 |

Across both runs, 4,608 stalled streams reset and 2,304 slots were reused
on the same connection. Separately, 144 pending lookups were cancelled before
expiry and within 100 ms of reset. All 48 DoT lookups expired and released
within 1 s. Each cycle obtained an exact reply on a fresh connection, proving
functional slot reuse. The test does not inspect the per-IP map directly.
Controls preserved the reply count while removing a release, reset, task
drain or reuse. Each failed comparison was required.

The short Linux runs include both client and server. Worst observations per
process were 19,078 ms elapsed (30 s limit), 460 ms CPU (5 s), 9,780 KiB
peak RSS (96 MiB), 6,128 KiB settled growth after 250 ms (16 MiB), 23
sampled tasks (32), 869 ms per cycle (2 s) and 288 µs to drain (1 s).
They do not establish production throughput. S07 must repeat with UPDATE
and check for mutations. S15 owns sustained load. Reopen on changes to
the codec, allocation profile, ticket policy, flow control, timeouts,
dispatcher, reference pins or observer.

## Reproduction

Run in a disposable Linux checkout with cached dependencies and loopback
only. Required CI replays the eight Rust comparisons and 22 work traces
twice. The heavier measurements and original captures are opt-in.

```sh
bash tools/reference/replay_decode.sh
cargo +1.99.1 test --locked --offline -p tdns-engine --test decode_ingress
cargo +1.99.1 test --locked --offline -p tdns-engine --test decode_ingress -- --ignored --exact q036_decode_peak_rss --nocapture
python3 -B tools/reference/verify_evidence.py
```

Fetch the separate allocation tool's locked dependencies before isolation.
Run each command below twice. Compare allocation output exactly on this
build. Compare resource figures with the declared bounds.

```sh
cargo +1.99.1 run --release --locked --offline --manifest-path tools/decode-alloc/Cargo.toml
cargo +1.99.1 test --locked --offline -p tdns-transport --lib early_data:: -- --nocapture --test-threads=1
bash tools/transport/check_encrypted.sh
```

For a new original comparison use the [pinned source manifest](../s00/review-2026-12-15/reproduction.json)
and development SDK 10.0.405 with runtime 10.0.16. The capture runner
checks three assembly digests and requires two distinct process IDs.
Compare the resulting private review file with the frozen one before
changing any expectations. The recorded run used an equivalent loopback
activation helper inside the fresh namespace because netlink was unavailable.

```sh
bash tools/reference/capture_authority.sh decode
bash tools/reference/capture_udp_budget.sh
```
