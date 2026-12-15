# Q022 list parsing and membership

Codex reviewed the controlled `S04-LISTS-002` parser and membership observations
on 2026-12-15 UTC. The pinned original core and Advanced Blocking app read the
same synthetic feed bytes in two fresh .NET 10.0.16 processes in independent
network namespaces. The [comparison](list-parser-reference.json) records the
loaded assembly identities, digests, feed hashes, ordered parser output and
all membership observations. The [inputs](list-inputs.json) declare every
variant and tested name. The runner also checked the S00 core and networking
assembly digests before touching the files.

| Variant | Observation |
| --- | --- |
| Empty and wholly invalid | All three parser modes returned empty rule queues and each membership probe found no matching rule. |
| Mixed | Both hosts parsers accepted plain names and the first hosts alias. The core also accepted Adblock rules and exceptions. The Advanced Blocking Adblock parser handled that syntax in a separate mode. Both Adblock paths accepted the captured document and all modifiers and ignored the script and image examples. |
| Duplicate and child | Both hosts parsers retained duplicate entries in their queues. Published membership found the inherited parent rule for the controlled child names. The app returned the matching parent name. |
| Case | Core converted Adblock owners to lowercase. The Advanced Blocking Adblock parser preserved the mixed-case owner. Membership for that app matched the exact case and the matching-case child. |
| Hosts addresses | Core and Advanced Blocking accepted abbreviated, hexadecimal and octal IPv4 and a scoped IPv6 address in the hosts address field. A bare abbreviated IP was ignored. The invalid address-shaped `999.1` was parsed as a name. |

```sh
tools/reference/capture_policy_lists.sh
cmp evidence/s04/list-parser-reference.json .reference/policy-list-runs/run.XXXXXX/comparison.json
```

The completed reviewed runs used processes 281433 and 281474. The comparator
rejected a removed parsed marker and a reused process. An exploratory build
failed on two missing C# imports. The corrected build and both processes
completed cleanly. The runner stages the given bytes in each app's private
cache and invokes its real parser and list lookup. It invokes the original
core's parser, list publication and zone membership.

[Pinned core parser](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L333-L480)
· [Pinned Advanced Blocking hosts parser](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1375-L1489)
· [Pinned Advanced Blocking Adblock parser](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1612-L1723)

## Rust replay

`cargo +1.99.1 test -p tdns-policy --locked --offline` compares all captured
parser queues and 520 membership fields across four variants and 26 names.
The parser uses a caller-supplied byte limit and rejects an invalid UTF-8
feed before returning rules. Strict UTF-8 and numeric IPv6 scope parsing are
the current compatibility boundaries. Other original text encodings and
interface-name scopes remain unverified. `tdns-policy` uses the Rust standard
library in production. The daemon wiring is pending the combined policy cases.

The [original refresh review](LIST-REFRESH.md) records the HTTP, per-feed
cache and restart baseline. Q022 remains open for Rust refresh, persisted
state and integrated DNS comparison.
