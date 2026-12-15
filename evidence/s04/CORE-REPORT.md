# S04 original core source reports

For `S04-EXPLAIN-001`, two independent pinned-server processes used preloaded
local copies of two synthetic URL feeds and listened on loopback UDP and TCP.
Both feeds blocked `shared.lab.example.com`. Each process queried its child,
then removed only B from the configured sources and repeated the same queries.
[Input cases](core-report-inputs.json) · [Wire and attribution observations](core-report-reference.json)

| Request | A and B configured | Only A configured |
| --- | --- | --- |
| A without EDNS | NXDOMAIN with the same authority SOA and zero source reports | Identical after normalizing the query ID |
| A with EDNS | NXDOMAIN with two EDE Blocked options, ordered A then B | NXDOMAIN with one EDE Blocked option for A |
| TXT | NOERROR with two TXT answers, ordered A then B | NOERROR with one TXT answer for A |

Both EDNS repetitions were byte-identical after accounting for the query ID.
All three report shapes had TTL 30. The original source reports contain the
matching rule's domain and the configured URL. Reporting was enabled, so RA
stayed clear in these replies. The comparison rejected swapped source labels
with the packet and report count unchanged. It also rejected process reuse.
The retained original processes were 333159 and 333204. The test only observes
the warm feed snapshot. Resolver cache behavior and Advanced Blocking report
attribution remain separate observations.

```sh
tools/reference/capture_policy_lists.sh --core-report
python3 tools/reference/verify_evidence.py
```
