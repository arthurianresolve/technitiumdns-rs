# S06 authority comparison and encrypted transport measurements

16 December 2026. **Q011 resolved for the UDP A query below.** See the [S06 review](EXIT.md) for subsequent integration results.
Codex reviewed the captures, original dispatch path and Rust counters. A
separate Codex review decoded both reference captures and the Rust reply set
with dnspython 2.9.2 and reran the Rust counter test. No human approval or
MC/DC measurement is claimed.

The [tested revision](https://github.com/arthurianresolve/technitiumdns-rs/commit/7beb6e740dcf6fb29e1f6e2b04b3e7ed0ef9f9ee)
used Rust 1.99.1 on x86_64-unknown-linux-gnu, the default workspace features
and Cargo.lock SHA-256
`277e49678c21755e601d0ecd4d84a25e906fd92ded8a360672cf71b8a148fe5b`.
The daemon replay used the debug build. The separate resource runs used
release builds on Linux with synthetic loopback traffic.

## Q011 review

A complete primary answer bypassed recursion. Both implementations returned
the local RRset with AA set, zero measured resolver entries and zero upstream
requests for the first and repeated lookups. The verified input in all four
steps was `host.lab.example.com. IN A`, RD set, recursion permitted, EDNS 1232.
All positive replies below had TTL 60. No reference observations conflicted.

| Client ID | Case and state | A record | AA | Resolver entries per implementation | Peer queries per implementation |
|---|---|---|---|---:|---:|
| 41001 | S06-LOCAL-001, cold | 192.0.2.9 | No | 1 | 1 |
| 41002 | S06-LOCAL-001, warm | 192.0.2.9 | No | 1 | 0 |
| 41003 | S06-LOCAL-002, primary added and cache reset | 192.0.2.2 | Yes | 0 | 0 |
| 41004 | S06-LOCAL-002, repeat | 192.0.2.2 | Yes | 0 | 0 |
| 41015 | S06-FORWARD-003, outside.example.com. control | 192.0.2.9 | No | 1 | 1 |

The warm control shows why peer silence alone cannot establish a bypass.
The [original probe](../../tools/reference/Authority/Program.cs) registers a
passive handler with blocking disabled. In this configuration
[recursive entry](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L4779)
calls the [observed hook](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4569-L4609)
before a cache hit can answer. The observer checked the client endpoint,
question and ID and remained registered through the last observation.
The original returned the cached A record on the second query. The harness
flushed that cache after creating the zone. Neither local query populated it.

The Rust [dispatcher test](../../crates/tdnsd/src/authority.rs) wraps the real
resolver at entry and counts loopback peer requests separately. The
[daemon replay](../../tools/reference/replay_authority.py) records client and
peer exchanges in a separate run. Both use a fresh service for the cold local
phase. Rust cache contents were not read directly. Each response had a 100 ms
quiet window. The final control verified that both observers could still see
remote work. These results cover a permitted client without policy contention.
Keep the [S03 controls](../s03/RECURSION.md) and [S05 results](../s05/EXIT.md)
separate. Recheck on changes to the dispatcher, cache, policy order, fixture
or upstream pins. The combined Q024, Q025 and Q033 scenarios remain separate
integration work.

## Client and peer comparison

Two original processes produced the same 21 normalized observations. Two
fresh Rust replays matched all 21, including the selected upstream on each
cold miss and silence on each warm hit. The [frozen cases](authority-reference.json)
give the per-ID requests, header flags in hexadecimal, ordered RR sections,
OPT size, peers and original dispatch and cache observations. Cache fields
represent the observed A address only. The original primary was provisioned
with the same explicit SOA, NS and address values as the Rust fixture.
This comparison does not establish parity of zone creation defaults.

| IDs | What matched after correction |
|---|---|
| 41001–41004 | Cold, warm and local Q011 sequence |
| 41005–41009 | Wildcard synthesis, NXDOMAIN, NODATA, local CNAME completion and SOA |
| 41010–41011 | Apex NS addresses and a direct non-recursive referral with in-domain glue |
| 41012–41015 | Local forwarder-zone answer, cold and warm native forwarding and default route |
| 41016–41020 | Localhost A and AAAA, loopback PTR, home.arpa and invalid |
| 41021 | Standalone non-root apex DS with RD clear and no parent zone |

The [baseline](https://github.com/arthurianresolve/technitiumdns-rs/commit/94c2ebe4a083d2e50e5c49a6a133f1842f499fc3)
differed in three replies. [Zone tests](../../crates/tdns-authority/tests/zone.rs)
and [dispatcher tests](../../crates/tdns-engine/tests/dispatch.rs) reproduced
the differences before correction.

| ID | Baseline | Original and corrected Rust |
|---|---|---|
| 41010 | Only OPT in additional | Also includes ns.lab.example.com. 60 IN A 192.0.2.4 |
| 41011 | RA set, 0x8080 | RA clear, 0x8000, same NS and glue |
| 41021 | Authoritative NODATA with child SOA, 0x8480 | REFUSED with empty authority section, 0x8085 |

The DS decision follows the [parent-side lookup](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L3396-L3404).
The initial referral test used RD clear. The [permission matrix](EXIT.md#referral-and-permission-differences)
compares both RD values. The [route comparison](EXIT.md#q024-and-q033-routing)
covers overlapping application rules. Following external CNAME targets remains
outside these tests. The NS-only case supplies one
Q035 control. It does not cover experimental delegation signalling.

### Reproduce

The [source and assembly pins](../s00/review-2026-12-15/reproduction.json)
and [application interface digest](../s04/core-wire-reference.json) identify
the original build. The development capture used SDK 10.0.405, runtime
10.0.16, locked packages and isolated Linux network namespaces. The workspace
used a loopback-only interface ioctl inside each fresh namespace because
netlink was unavailable. The checked-in launcher uses `ip link set lo up`.
No server or library source was patched. Five controls rejected each of three
changed assembly digests, the parent network namespace and a non-empty
configuration directory.

Only refresh the original in a disposable development checkout. Keep the
capture directory private and compare the generated review file manually.
CI and the Rust daemon use no .NET runtime.

```sh
bash tools/reference/bootstrap.sh
bash tools/reference/capture_authority.sh
# Compare the printed run directory's review.json with evidence/s06/authority-reference.json.
```

The two private JSONL capture digests were
`c8e9626c0050cc00cfdd8db3c6440373b02ae20d3812ea64b3d5e59c7868602a` and
`d1e21d7c0c3d8348378d655dcf87e5bb28d4ecb1753fde45fe35bd16916e48da`.
Process and upstream transaction IDs vary. The [comparator](../../tools/reference/compare_authority.py)
checks correlation before dropping those IDs. It expands DNS names, folds
ASCII case and compares the question, all response flags, ordered section
contents, TTLs and each controlled peer exchange. The reviewed normalized
SHA-256 is `42d5e052227423a3afee42c352523ba4950fd34572b7a2f55dcc43e5cb20d509`.

For Rust, build before entering a private Linux namespace containing only
loopback. Run the following in that namespace. The [Verify workflow](../../.github/workflows/verify.yml)
runs the live comparison twice. Offline checks also reject changed flags,
wrong answers, missing glue, wrong peers, absent counters and lost replies.

```sh
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd q011
record=$(mktemp)
python3 -B tools/reference/replay_authority.py target/debug/tdnsd > "$record"
python3 -B tools/reference/compare_authority.py compare "$record"
rm "$record"
```

## Q037 resource measurements

These figures describe the 16 December baseline. The [17 December review](LIMITS.md#s03-early-002)
adds stalled writes through expiry, server resets and reuse on the same connection.

The [opt-in Linux probe](../../crates/tdns-transport/tests/encrypted/pressure.rs)
used one new process per listener, one global and one per-IP connection
slot, and a 200 ms request deadline. Each cycle held a response reader,
cancelled a separate pending request and checked an exact reply on a fresh
connection. DoT held the client open while the listener recovered the slot.
HTTP/2, DoQ and HTTP/3 used a 1024-byte receive window and held a synthetic
65535-byte response for 150 ms before resetting it.

The limits per process were 30 s elapsed, 5 s CPU, 96 MiB peak RSS,
16 MiB settled growth, at most 32 sampled runtime tasks, 2 s per cycle,
1 s to drain and zero live tasks after shutdown. The DoT pending request
had to expire and release within 1 s. The three stream resets had to release
within 100 ms and before expiry. Removing one release while preserving the
reply count failed the control.

Run `bash tools/transport/check_encrypted.sh` twice on an idle Linux worker
with the locked Cargo dependencies cached. Each row below covers 24 cycles.
CPU includes the synthetic client and server at 100 ticks per second. RSS
comes from procfs, with the last sample 250 ms after shutdown.

| Transport / run | CPU ms | Baseline / peak / settled KiB | Max sampled tasks | Max pending drop µs | Max cycle ms | Shutdown µs |
|---|---:|---|---:|---:|---:|---:|
| DoT 1 | 240 | 3656 / 7420 / 7420 | 2 | 207604 | 446 | 84 |
| DoT 2 | 230 | 3592 / 7672 / 7672 | 2 | 203820 | 456 | 672 |
| DoH/2 1 | 130 | 3464 / 7780 / 7780 | 4 | 51892 | 242 | 72 |
| DoH/2 2 | 110 | 3656 / 7676 / 7676 | 4 | 43380 | 231 | 170 |
| DoQ 1 | 200 | 3528 / 8412 / 8412 | 8 | 190 | 459 | 154 |
| DoQ 2 | 170 | 3656 / 8108 / 8108 | 8 | 105 | 413 | 679 |
| DoH/3 1 | 160 | 3528 / 8340 / 8340 | 9 | 52 | 348 | 669 |
| DoH/3 2 | 130 | 3504 / 8440 / 8440 | 8 | 81 | 358 | 301 |

All 192 cycles released the pending lookup and received the exact recovery
reply. Each process peaked at one pending lookup and drained to zero runtime
tasks. Both DoT runs dispatched 1056 of 2304 pipelined frames before reuse.
These short runs measured combined client and server resource use. They
preceded the independent write deadline and stream count checks. S07 UPDATE
replay and S15 sustained load remain open. No production capacity claim follows.
