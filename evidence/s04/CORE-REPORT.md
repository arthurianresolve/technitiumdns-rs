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

## Reporting enabled and disabled

`S04-EXPLAIN-003` and `S04-EXPLAIN-004` each cross TXT and A, EDNS present and
absent, and reporting enabled and disabled. Core keeps both feeds and
the queried child fixed while the original server changes its reporting
setting. Advanced Blocking keeps the client, group, feed and address
response mode fixed while it creates a fresh app instance for each
reporting setting. [Core inputs](core-report-mode-inputs.json) · [Core reference](core-report-mode-reference.json) · [Advanced inputs](advanced-report-mode-inputs.json) · [Advanced reference](advanced-report-mode-reference.json)

| Request | Core | Advanced Blocking |
| --- | --- | --- |
| TXT with reporting | Two ordered TXT reports in NOERROR. With EDNS the OPT carries no report option. | One TXT report in NOERROR. The standalone app omits OPT. |
| TXT without reporting | NXDOMAIN with the authority SOA and no report. | NOERROR with the authority SOA and no report. |
| A with reporting | The NXDOMAIN and SOA are preserved. An EDNS request receives two ordered EDE 15 reports. | The configured address is preserved. An EDNS request receives one EDE 15 report. |
| A without reporting | The NXDOMAIN and SOA are preserved. No reporting option is present. | The configured address is preserved. No reporting option is present. |

The original Core captures agreed in processes 713346 and 713391, and
716130 and 716197 reproduced the comparison byte for byte. The original
Advanced Blocking captures agreed in 713943 and 713959, and 716451 and
716467 reproduced the comparison byte for byte. Each comparator rejected
three controls. This includes agreeing observations with an altered wire
source label. The previous Core and Advanced reporting captures also
reproduced byte for byte after the capture tooling changed.

The Rust wire formatter reproduced all 16 decoded responses. The daemon
replayed each of the 16 cases over both UDP and TCP. It checked the full
responses and the EDE options independently. The policy-only daemon uses
its established RA normalization. It adds empty OPT to the original
standalone Advanced Blocking TXT report for EDNS clients.

At `6f5fbaa`, the optional collector used nightly `2026-11-09` and LLVM
23.1.5 to reproduce all 16 paths and reject four negative controls. Each
TXT guard had two eligible pairs, one for QTYPE and one for the availability
of a report. Both components of the EDNS/report tuple share one compiler
branch. The collector observed that branch true and false, and recorded
zero invocations on the TXT report path. Replay reproduced the decision
record byte for byte. [Decision record](report-mode-decisions.json)

```sh
bash tools/reference/capture_policy_lists.sh --core-report-mode
bash tools/reference/capture_policy_lists.sh --advanced-report-mode
cargo +1.99.1 test -p tdns-wire --test blocking_report --locked --offline
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline report_mode
python3 tools/decision-coverage/s04_report.py
```

## Q023 review

Codex reviewed Q023 r2 on 2026-12-16 UTC for the controlled S04 wire
scope at `44022b536c8e77e9e7ea7137b366ae89198fd3d2` on Linux x86_64 with
Rust 1.99.1 and default features. The lockfile SHA-256 is
`99ffa34898b2638b92de61341372cbf0867d9e458be783710e0ea2c87c58570f`.
The warm core feed case counted two sources, then one, with the same
ordinary DNS answer. The [Advanced Blocking handoff](ADVANCED-DAEMON.md#winning-feed-removal)
changed the one winning source and kept the address fixed. The same
[wire cases](ADVANCED-DAEMON.md) vary the selected group, explicit and
list rule precedence, exceptions, reporting and QTYPE. The
[regex replay](ADVANCED-REGEX-REFERENCE.md) checks pattern and feed
attribution with the same address.

The scoped Rust disclosure rule uses `feedId` when no public report
label is configured. The candidate tests exercise both that default and
the explicit public label. The policy-only daemon keeps RA clear in the
reporting-disabled cases that advertise recursion in the original app
fixture. The full-server fixture establishes the empty OPT on an EDNS TXT
reply. These dispositions apply to the stated wire fields. No original
resolver cache was exercised.

Q023 is resolved for the controlled wire scope. The S08 owner must
repeat redaction through logs, counters and resolver-backed reports.
Reopen the review if rule precedence, public-label selection or TXT or
EDE encoding changes.

```sh
tools/reference/capture_policy_lists.sh --core-report
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline
```
