# Uncorrelated UDP packets during an original-server forwarder lookup

`S05-UDP-STALE-ID` and `S05-UDP-STALE-MALFORMED` belong to
`S05-SHARING-002` (Q026). The [frozen inputs](resolver-udp-late-inputs.json),
[standalone runner](../../tools/reference/ResolverUdpLate/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_udp_late.sh),
[comparator](../../tools/reference/compare_resolver_udp_late.py) and
[normalized original report](resolver-udp-late-reference.json) define this
observation. The .NET runner is development only. It starts the pinned original
server and a controlled peer inside a fresh loopback-only network namespace.

The final pair used source `ff70c8a3e3608e9353daada6433bb984f3ecb522`,
.NET SDK `10.0.405` and runtime `10.0.16`. The original `DnsServerCore`,
`TechnitiumLibrary.Net` and `DnsServerCore.ApplicationCommon` assemblies were
loaded at SHA-256 `7ad006125926ecd437bc4c6ba7ba1be5b9a293b22c0d75553c8c198198d31178`,
`222f6b06851bf4c9a9f623af3d574a8b4e092a9f15f89839d06f57d02739663f` and
`414ec1cae26154f247bed39a20f11eb3f492a67f0f7573de0687994ee87b45bc`,
respectively. The runner DLL SHA-256 was
`2f5b44f091cf42f9ea9ed07048995222cef52ca75fe54a4e6b0c455208b0d595`.
Independent server processes `4105396` and `4105446` agreed after only the
verified random peer transaction ID, loopback source port and bounded cache TTL
were normalized. The report SHA-256 is
`4e441996a18eccc52c62c5f1ac47c7b62b7b3c6ff74e98003c1a40239fadc880`.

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
process ID. `python3 -B tools/reference/compare_resolver_udp_late.py --report
evidence/s05/resolver-udp-late-reference.json` verifies the committed report
offline. The raw first-run and comparator-failure observations remain ignored
under `.reference/resolver-udp-late-runs/`.

The original's mismatch text is observable in both the EDNS diagnostic sent to
the client and the direct failure-cache record. The pinned library throws
`DnsClientResponseSpoofedException` for a mismatched response ID in
`TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs`, then
`DnsClient.cs` adds the resolver exception to the failure response and cache.
The Rust choice to ignore the uncorrelated packet avoids this premature failure
and cache admission; the diagnostic is not emitted because the lookup remains
live. The existing Rust
[`sharing.rs`](../../crates/tdns-resolver/tests/sharing.rs) regressions passed
all three related MSRV tests: wrong-ID wait and recovery, malformed old-ID wait
and recovery, and malformed current-ID rejection without cache admission.
Those in-process trials have not yet been replayed against this exact frozen
input through the Rust daemon.

The injection comes from the controlled peer into an active query, with a
preceding ID. It does not reproduce an older transaction or kernel reuse of a
source port. The measurements establish this precise original-server boundary;
broader late-packet schedules and independent adjudication remain open. No
S05 approval is implied.
