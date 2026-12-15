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

## Rust replay

The daemon integration enables reporting and configures the fixture's public
source labels. It replays all eight questions on UDP and TCP and matches the
decoded packets, including EDE option order and TXT source order. The test
replaces B's rule through HTTP while A retains its match and checks the updated
report in the same process. The ordinary A reply stays NXDOMAIN with the same
SOA. The original reference removes B through configuration.

When reporting uses its default feed-ID label, TXT and EDE source reports use
`feedId` in place of `blockListUrl`. This scoped difference protects configured
download URLs and their query strings. The test downloads from a URL with a
synthetic token and verifies the token is absent from the returned packet.
Configuring `report_url` selects the original field for that public label.
Reporting itself remains opt-in.

At a UDP budget of 512, an oversized EDE report is dropped and TC is set
while the NXDOMAIN's SOA remains. The same query over TCP returns the full
report. [RFC 8914 §3 and §4.16](https://www.rfc-editor.org/rfc/rfc8914.html#section-3)

This verifies the core source-count case in `S04-EXPLAIN-001`.
Advanced group, explicit domain and regex attribution under `S04-EXPLAIN-002`
and the S08 repeat remain open. No original resolver cache was exercised.

```sh
tools/reference/capture_policy_lists.sh --core-report
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline
```
