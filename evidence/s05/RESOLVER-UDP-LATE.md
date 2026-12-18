# Uncorrelated UDP packets during an original-server forwarder lookup

`S05-UDP-STALE-ID` and `S05-UDP-STALE-MALFORMED` belong to
`S05-SHARING-002` (Q026). The [frozen inputs](resolver-udp-late-inputs.json),
[standalone runner](../../tools/reference/ResolverUdpLate/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_udp_late.sh),
[comparator](../../tools/reference/compare_resolver_udp_late.py) and
[normalized original report](resolver-udp-late-reference.json) define this
observation. The .NET runner is development only. It starts the pinned original
server and a controlled peer inside a fresh loopback-only network namespace.

The corrected pair used source `c70ab93405d9f1a87e5b654b906088b6c0f92b0d`,
.NET SDK `10.0.405` and runtime `10.0.16`. The original `DnsServerCore`,
`TechnitiumLibrary.Net` and `DnsServerCore.ApplicationCommon` assemblies were
loaded at SHA-256 `7ad006125926ecd437bc4c6ba7ba1be5b9a293b22c0d75553c8c198198d31178`,
`222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f` and
`414ec1cae26154f247bed39a20f11eb3f492a67f0f7573de0687994ee87b45bc`,
respectively. The runner DLL SHA-256 was
`9dd26923fa632779b92485f461dfa04821a465ce20efc84497eb126bfb1ccf71`.
Independent server processes `4110541` and `4110599` agreed after only the
verified random peer transaction ID, loopback source port and bounded cache TTL
were normalized. The report SHA-256 is
`f98ddd29a93f359f79b2e0202d0822989db3b4f5cd2bae476bfbbe68f3213428`.

| Injection into one active UDP lookup | Before correlated release | Client result | Direct original cache record | Peer work |
| --- | --- | --- | --- | --- |
| Complete A response with preceding transaction ID | Client already answered; no additional peer query | SERVFAIL, EDE 0 with exact `query ID mismatch` diagnostic, plus EDE 13 | FailureCache, TTL 10, retains the same diagnostic | One query |
| Three-byte wrong-ID packet, then one-byte packet | No client answer or additional peer query | After the correlated peer reply: A `192.0.2.2`, TTL 60, no EDE | A `192.0.2.2`, TTL 60 | One query |

The comparator independently decodes the client and peer DNS wire, verifies
the wrong-ID relation, release order, loaded assembly SHA-256 values, source
and DLL provenance, cache records and distinct process IDs. It rejected eight
deliberate controls: a changed wrong-ID SERVFAIL diagnostic, removed malformed
injection, changed wrong-ID relation, removed early reply, extra peer work,
changed loaded assembly digest, changed runner source digest and reused
process ID. The committed report verifies offline with:

```sh
python3 -B tools/reference/compare_resolver_udp_late.py --report evidence/s05/resolver-udp-late-reference.json
```

The raw first-run and comparator-failure observations remain ignored
under `.reference/resolver-udp-late-runs/`. The prior paired report remains in
Git commit `19b7d86`. Independent review found that its RCODE-derived field
claimed an internal exception category and that one control changed packet
length as well as ID. The corrected report omits that field, and the control
changes only the three-byte packet ID.

The original's mismatch text is observable in both the EDNS diagnostic sent to
the client and the direct failure-cache record. Source inspection shows that
the pinned library throws `DnsClientResponseSpoofedException` for a mismatched response ID in
`TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs`, then
`DnsClient.cs` adds the resolver exception to the failure response and cache.
The capture does not directly observe the internal exception category.
The Rust choice to ignore the uncorrelated packet avoids this premature failure
and cache admission; the diagnostic is not emitted because the lookup remains
live. Pinned `DnsServer.cs` passes the final response to the optional query
log and statistics path; `LogManager.cs` formats its RCODE, question and
answer but does not print EDE options. This fixture observed the wire and
cache only, not a configured query log or persisted statistics. A Rust success
after ignoring the packet will therefore change the final RCODE those
reporting paths would count, while the original mismatch text is available
to the client through EDE and to a cache inspector through FailureCache. No
separate original spoof-attempt counter was established by this probe.
The existing Rust
[`sharing.rs`](../../crates/tdns-resolver/tests/sharing.rs) regressions passed
all three related MSRV tests: wrong-ID wait and recovery, malformed old-ID wait
and recovery, and malformed current-ID rejection without cache admission.

## Exact input through the Rust daemon

The [source-bound native runner](../../tools/reference/replay_native_udp_late.py)
and [capture wrapper](../../tools/reference/capture_native_udp_late.sh) replayed
the frozen client questions, peer response body and each injected packet through
two independent loopback-only Rust daemon processes. The randomized peer DNS ID
was rebound while preserving the original preceding-ID relation; the runner
checks the packet bodies against the pinned original report. Source
`3bcb8c693147d386cdea3bf1a8c7f8aee2e53fc2`, Rust 1.99.1 and daemon
SHA-256 `1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`
are recorded in [first](resolver-udp-late-native-a.json),
[second](resolver-udp-late-native-b.json) and
[paired](resolver-udp-late-native-pair.json) reports. Daemon process IDs
`386064` and `386176` were distinct. The reports have SHA-256
`be37f334aee9680320f04bd949d3815cb417da03ee52bfcdca166e9485230476`
and `32efeb40c1e46796ae3ec0e4dd7b75fdb98101c60bbe05ebe516ff3ae086369b`.

In both Rust runs, neither injected schedule produced a client reply or another
peer request during the 100 ms held observation. The correlated peer reply then
produced A `192.0.2.2` TTL 60; the warm query returned the same A with no new
peer request. For the complete preceding-ID reply, this differs from the
original early SERVFAIL and ten-second failure-cache record. The malformed
short-packet schedule matches the original observable client and peer outcome.
Four report mutations and two independence mutations were rejected, including
the daemon executable digest and process ID. Direct Rust cache metadata was
not observed. Raw packet traces and build logs remain ignored under
`.reference/native-udp-late-runs/capture.1QJk6X/`.

Reproduce the isolated capture and offline checks with:

```sh
bash tools/reference/capture_native_udp_late.sh
python3 -B tools/reference/replay_native_udp_late.py --report evidence/s05/resolver-udp-late-native-a.json
python3 -B tools/reference/replay_native_udp_late.py --report evidence/s05/resolver-udp-late-native-b.json
python3 -B tools/reference/replay_native_udp_late.py --compare evidence/s05/resolver-udp-late-native-a.json evidence/s05/resolver-udp-late-native-b.json
```

The injection comes from the controlled peer into an active query, with a
preceding ID. It does not reproduce an older transaction or kernel reuse of a
source port. The measurements establish this precise original-server boundary;
broader late-packet schedules and independent adjudication remain open. The
earlier Rust prechange test failure lacked an immutable run log. No S05 approval
is implied.
