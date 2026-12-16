# S04 Advanced Blocking serving

The pinned Advanced Blocking application imported three synthetic groups and
loaded four seeded cache files in each of two fresh processes, 365799 and
365814. The runner waited for the original app's loaded markers and called
its allow and block handlers. It serialized each reply and decoded the packet
again to check the record boundaries. The build rechecked the pinned source
commits and the process checked four loaded assembly digests. Both processes
used separate network namespaces and scratch directories.
[Case inputs](advanced-wire-inputs.json) · [Paired reference](advanced-wire-reference.json)

| Observed variation | Pinned result |
| --- | --- |
| Explicit block overlaps a hosts block | The explicit rule owns the report. |
| Hosts and Adblock feeds block the same name | The first matching hosts feed wins, even when Adblock is listed first and a second hosts feed has a different response mode. |
| Group-local domain or feed exceptions | An explicit allow, an Adblock exception, and a hosts allow feed each suppress a block. |
| Reporting disabled with the same blocked address | A replies retain the configured address and omit EDE. TXT receives a normal negative-data reply. |
| Per-feed response override | The selected feed can produce NXDOMAIN for a group with address responses as its default. An IPv4 override inherits the group's IPv6 addresses. |
| Unrelated or unscoped feed | The app returns no blocking response. |
| QTYPE and EDNS variation | A, AAAA, TXT, NS, SOA and MX preserve their response sections. EDE code 15 carries the winning source when reporting is enabled. The standalone TXT report omits OPT. |

All 22 replies or fallthrough observations matched across the original
processes. The comparator rejected a changed list label with the same address
answer and reuse of a process. The initial reference run stopped when a
feedless group omitted its optional member array. The reference translation
now supplies an empty array for that group. The first 21 captured packets
also matched when the address-family inheritance case was added.

The Rust daemon passed all 22 cases over UDP with three loopback client
addresses. Cases from the default loopback source also passed over TCP.
The comparator checks decoded packet fields, EDE independently of the address
records, and the complete TXT text. The fixtures fetch feeds from a controlled
HTTP peer with a private query string and supply the original synthetic
public label separately. Case 404 preserves the mixed-case question.
The first candidate run of case 422 returned an empty answer. The pinned app
returned `2001:db8::77`. The candidate now inherits each unconfigured address
family from its group and passes the same case.

The original app advertises recursion availability in cases 409 and 410.
The policy-only daemon has no recursive upstream and keeps RA clear. This
normalization is explicit in the test. The original handler falls through on
five cases. The daemon returns REFUSED for those cases because there is no
recursive backend. Listener and client group TXT attribution also matches
five cases from the independent [selector capture](ADVANCED-SELECT.md).
The full original server adds an empty OPT to a TXT report when the
client used EDNS. The daemon replay applies this finalization to the
standalone app fixture and still checks the complete TXT record and EDE.
[Full CNAME and direct TXT capture](CNAME-POLICY.md)

This evidence covers explicit domains, hosts and Adblock feeds, typed response
modes, and live attribution. A separate Advanced daemon test covers conditional
refresh, an unavailable or invalid response, restart, a corrupt cache, and a
cold unavailable peer. Its second group independently receives feed A without
receiving feed B after restart. The Rust last-valid retention difference is
described in the [original refresh comparison](LIST-REFRESH.md).
The [regex replay](ADVANCED-REGEX-REFERENCE.md) covers a separate set of
expressions and precedence cases. The [configuration impact replay](CONFIGURATION-IMPACT.md)
covers a group-local list exception alongside route and local-answer edits.
The S08 redaction rerun and S04 acceptance review remain open.

```sh
tools/reference/capture_policy_lists.sh --advanced-wire
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline
```
