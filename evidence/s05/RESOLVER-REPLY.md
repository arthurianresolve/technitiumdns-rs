# Original recursive reply behavior

`S05-FORWARD-002` now has a paired client-wire capture from the pinned
Technitium server. Each of the 54 cases sends a loopback UDP query through
the original DNS server. The harness supplies a completed normal and
checking-disabled result pair at the pending resolver-task boundary. The
server selects the reply, formats it and sends it through its normal client
path. Each process starts with a fresh cache. The test signatures are fixture
bytes for reply filtering. Validation, cache hits, encrypted handshakes and
upstream retries have separate prerequisites.
[Inputs](resolver-reply-inputs.json) · [Paired reference](resolver-reply-reference.json)

| Supplied result | Observed reply |
| --- | --- |
| Secure A with RRSIG | AD is set even for a plain query that sets neither AD nor DO. The response includes the RRSIG for DO when global validation is enabled. Disabling global validation clears DO and removes the signature, while the supplied secure record still produces AD. |
| Insecure A or validation bypass | The A record is returned with AD clear. |
| Secure CNAME followed by an insecure A RRset | The reply keeps both records and clears AD. |
| Secure A and insecure authority NS | The reply keeps the authority NS and sets AD. |
| Supplied secure NXDOMAIN with SOA and RRSIG | NXDOMAIN has AD set. The DO reply includes the signature in Authority. |
| Bogus result with an unchecked alternative | The checked reply is SERVFAIL with no answers. CD selects the supplied unchecked A result and keeps AD clear. DO also carries its RRSIG. The server echoes CD in both the EDNS and plain query cases. The injected EDE 6 appears only when the query carries EDNS. |
| Forwarding failure with injected EDE 22 | The supplied REFUSED is presented as SERVFAIL. The server keeps the injected diagnostic for EDNS clients and omits it for plain queries. |

The mixed-authority outcome differs from the authentication requirement for
AD in RFC 4035 §3.2.3. RFC 6840 §5.8 also recommends setting AD only when
the client sets AD or DO. The observed legacy behavior needs an explicit S05
compatibility disposition before it can guide the Rust client reply policy.
The injected diagnostics establish what the server preserves on the wire.
Actual DNSSEC diagnostics from the original validator remain a separate
integration test. [RFC 4035 §3.2.3](https://datatracker.ietf.org/doc/html/rfc4035#section-3.2.3) · [RFC 6840 §5.8](https://datatracker.ietf.org/doc/html/rfc6840#section-5.8)

The two initial complete captures ran in processes 817757 and 817802 with
.NET runtime 10.0.16 and the pinned server, common and network assemblies.
Both peer observers received a positive control datagram. The captures then
measured zero upstream requests through all replies and the final 50 ms window.
The comparator independently parses DNS headers, EDNS errors and sections in
both wire captures. It rejected a changed AD bit, a changed EDE observation,
a missing row and reuse of the same process. The Rust UDP codec round-trips
all 54 replies against the independent capture, including AD, CD, OPT, RRSIG
and EDE. Resolver state and response selection remain outside that Rust test.

```sh
bash tools/reference/capture_resolver_reply.sh
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram q033_original_recursive_replies
```
