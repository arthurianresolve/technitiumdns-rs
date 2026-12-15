# S03 ingress and controlled-dispatch review

Codex reviewed this partial S03 implementation on 2026-12-15 UTC.
The tested implementation is `e6a08b5c0d0b6058158e6001580cdf77bfb8bcab`
on Linux x86_64 with Rust 1.99.1 and the default workspace features. The
lockfile SHA-256 is `ba0c2b2877000ef4e3b08e4c2e96e32c0e54a7de5e3d7c43820ca1362235aafd`.
S03 remains open.

| Case or area | Observed implication |
| --- | --- |
| UDP admission | A real UDP peer saw the configured source address. Oversized input was denied before dispatch. The first client's pending handler occupied its per-IP slot, another address could proceed, and the timed-out handler released its slot. |
| TCP framing and lifecycle | A real socket accepted fragmented length prefixes and pipelined messages. A bad length and a partial frame past its deadline closed the connection and did not invoke the handler. Closing ingress cancelled its pending work. |
| S03-UDP-001 | Three SOA fixture layouts passed over both real UDP and TCP. The independent parse matched both names, all five numeric fields and the following A RR. The shifted RDLENGTH control failed. |
| S03-UDP-002 | Eighteen TXT sizes exercised absent EDNS and five advertised sizes around the 512-byte minimum and the 1232-byte cap. The actual UDP payload stayed within the limit. The one-byte-over case set TC and retained the question and OPT where applicable. A TCP retry returned the full response. Eight service-record cases exercised glue removal and minimal TC replies for MX, SRV, SVCB and HTTPS. |
| S03-RECURSE-001–004 | A controlled authority miss and a resolver entry recorder ran through the real loopback UDP listener. With RD and permission set the response was NOERROR and the recorder observed one resolver entry. Each other pair returned REFUSED and completed with zero resolver entries. RA matched the configured permission and RD was echoed. |
| Hook order and early validation | Tests observed controllers in registration order, short-circuiting on refusal or drop and postprocessors after routing. Malformed queries, unsupported EDNS versions, a TSIG question and response packets did not reach either lookup. |
| Daemon wiring | The process test enabled a disposable DNS address and received REFUSED on both UDP and TCP without configured authority or recursion. The administration address stayed loopback. The Linux package built and its executable started for a version check. |

The UDP shaping logic follows the unsigned reply paths of
[pinned DnsServer.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2035-L2089).
TCP reply framing uses a vectored write for the length and payload, with an
explicit loop for partial writes. [RFC 7766 section 8](https://www.rfc-editor.org/rfc/rfc7766.html#section-8)

The recursion observer recorded entry in the injected resolver independently
of the wire RCODE. The test resolver completes within the dispatcher and does
not spawn work, so reception of a reply plus the completed server run bounds
the observation window. The fixture uses synthetic lookups. The C# reference
branch at
[pinned DnsServer.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2934-L2950)
defines the planned comparison. No original server socket run or real upstream
resolution was observed for these cases. No S03 question is revised here.
Carry the Q009 observations forward to the S05 and S06 reruns and Q021 to S07.

Verification used the locked build, format check, strict Clippy and 36 passing
workspace tests. The offline reference and API checks passed. The transport
and engine introduce no new external runtime dependencies.

Remaining S03 work includes DoT, DoH and DoQ, trusted PROXY ingress, Q031
outbound address changes and connection reuse, paired C# execution for the
applicable socket cases, and decision attribution for the new dispatcher and
transport limits. Critical MC/DC is unmeasured. Signed response encoding and
IXFR behavior remain S07 obligations.
