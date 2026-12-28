# Q021 UDP size and SOA layout review

Codex reviewed Q021 r2 on 2026-12-15 UTC and resolved the S03 unsigned socket
scope at `11155a667b402f9464a8f5b73907bfa4d92f7b44`. Signed responses and IXFR
remain scheduled for the S07 rerun. This is the implementation agent's review.
S03 slice acceptance and critical decision coverage remain open.

| Case | Reviewed finding |
| --- | --- |
| S03-UDP-001 | Three C# writer and Rust socket layouts agreed on both SOA names, all five numeric fields and the following A RR. The uncompressed SOA used RDLENGTH 52. Both compressed input layouts used 38, one with the earlier question shifted. The Rust socket test reparsed both UDP and framed TCP replies. The independent boundary check rejected each shifted length. |
| S03-UDP-002 TXT | Eighteen raw UDP datagrams and their framed TCP responses matched the reference bytes exactly across absent EDNS and five advertised values. Each one-byte-over trial returned a minimal TC reply and the complete TXT record over TCP. The independent comparison rejected substituting the 513-byte full reply for a 512-byte UDP trial. |
| S03-UDP-002 service records | Eight MX, SRV, SVCB and HTTPS trials matched flags, OPT, answer data and section membership over UDP and TCP. Each small answer retained its record after glue removal and each oversized answer produced a minimal TC reply. TCP retained the full answer set and the 40 A glue records. |

The paired service comparison uses canonical record fields and ignores
compression layout and equal-priority RRset ordering. The recorded TCP lengths
can differ, including 1594 and 1615 bytes for the original and Rust oversized
MX case. Neither served a partial TCP answer. The 512-case deterministic TXT
probe broadened the Rust serialization check around each negotiated boundary.

## Current MI-006 replay

The newer [public encoder boundary replay](udp-boundaries/README.md) extends
the unsigned S03 comparison to 109 fixed synthetic wire cases and repeats each
case through UDP and TCP on two pinned original processes and Rust. All 109 TCP
responses are byte-identical. UDP has 80 exact matches and 29 explicitly
registered compatibility differences: 27 around EDE removal and two no-EDNS
glue cases. The replay's independent
fixture builder and socket regression retain the per-case bytes and boundary
semantics. The 27 EDE and two no-EDNS decisions remain pending independent
review; they do not close S03 acceptance or the S07 signed/transfer follow-up.
The [source-current requalification at `e982e839`](udp-boundaries/requalification-e982e839/README.md)
repeated this schedule and the 10,000-run MSRV and 100,000-run AddressSanitizer
campaigns against the current runtime source.
[Machine-readable comparison](udp-budget-comparison.json)

The pinned C# SOA reader returned a datagram even when the advertised
RDLENGTH was shortened by one byte. Rust rejects all three malformed fixtures.
The stricter behavior is scoped to the invalid record boundary and implements
the Q021 control. The original source reads fields using the record-specific
reader after reading RDLENGTH. Record-level alignment is validated against the
following wire offset before comparison.
[Pinned RDLENGTH and SOA code](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecordData.cs#L41-L50),
[pinned UDP response path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2035-L2099)

The original ran twice in fresh loopback-only kernel namespaces. The runner
checks the DnsServerCore and TechnitiumLibrary.Net binary digests against the
reviewed S00 build before starting the server. It disables recursion and DNSSEC
for these unsigned fixtures. The advisory-affected Microsoft.Bcl.Cryptography
package was absent from the runner output and the loaded inventory, with an
explicit load guard. The Rust tests and offline replay need no .NET runtime.
The verified target was Linux x86_64, Rust 1.99.1 and .NET 10.0.16 with the
isolated SDK 10.0.405. The first exploratory build failed because the original
log manager requires asynchronous disposal. The corrected captures completed.

GitHub Verify for `789f8dd` failed before query exchange when the UDP fixture
received a port that TCP already occupied. Classic DNS startup had the same
cross-protocol allocation race in reverse order. The fixtures and daemon now
share a binder that holds both sockets for the same endpoint. For port zero,
it tries up to 16 allocations on cross-protocol address collisions. A busy
fixed port still fails and releases the partial TCP listener.
[Failed CI observation](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49693633335/job/153073317989)

In an isolated loopback namespace with an ephemeral range of 41000–41031,
four reserved UDP ports caused 20 kernel-reported collisions across 14 of
24 trials. All 24 completed and passed the fixed-port cleanup and same-address
checks. A prior run with 18 contiguous reserved UDP ports reached the
16-attempt bound and returned the bind error. The socket traces remain in
the ignored reference run directory.

```sh
tools/reference/capture_udp_budget.sh
cargo +1.99.1 test -p tdns-transport --test udp_budget --locked --offline
cargo +1.99.1 test --workspace --locked --offline
```

Source revisions, file identities and the two process IDs are verified by the
harness. Raw observations stay in the ignored reference run directory.
Reopen the pair on changes to record serialization, truncation policy,
EDNS budgets, fixture layout or the pinned binaries.
