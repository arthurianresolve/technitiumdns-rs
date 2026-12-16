# S04 AdGuard Upstream import and reload

This capture prepares `S05-FORWARD-001` (Q033). The pinned Advanced Forwarding
app uses synthetic files in separate network namespaces. The runner waits
for the original app's load or error callback for each file before sending
the queries. The capture records the selected rule, ordered targets,
transport, validation flag, local-zone probes and visibility of public ECS.
There is no live forwarder in these cases.

[Locked inputs](forwarding-adguard-inputs.json) · [Paired reference](forwarding-adguard-reference.json)

| Case | Pinned behavior |
| --- | --- |
| Explicit route and multiple files | An explicit route takes precedence. The first file that selects a route wins, even when a later file has a more specific rule. |
| Default marker | `#` directly after the closing bracket refers to the entire default list, including later additions. A marker before any default or with leading whitespace fails the file load. |
| Loop checks | An upstream named in a domain rule prevents a match from that file when queried by name. A hostname used only by the default can still match a specific rule. The default excludes its own upstream hostnames when reached. |
| Invalid domain selection | Invalid domain members are skipped. The original still includes the rule's targets in its loop check, even if every domain member is invalid. |
| Endpoint formats | UDP, TCP, TLS, QUIC and HTTPS route intents retain target order and bootstrap addresses. A route with an `h3://` URI carries the original HTTPS transport discriminator. |
| Encodings | UTF-8, UTF-16 and UTF-32 byte-order marks in either supported byte order preserve the same routes. The fixture uses carriage-return line endings and a Unicode comment. |
| Cold rejection | Missing brackets, missing targets, misplaced default markers and an invalid port produce no active route from the file. |
| Warm rejection and repair | A rejected update retains the previous specific and default routes. A valid repair replaces both. |

All 64 observations agreed in processes 456091 and 456108. The preceding
47-, 51- and 61-case runs reproduced the common observations byte for byte
after normalization. The original 50-case forwarding fixture and the
eight-case single-label fixture also reproduced their submitted reports.
The comparison rejected a mutated retained route and reused process evidence.

The Rust dispatcher replays all 64 rows. A native regression exposed an
overly broad default-host exclusion in the initial selector. Another
rejected a valid file containing invalid domain members. The corrected
importer matches both sets of pinned observations. The first discrepancies
and the corrected outputs are kept with the ignored reference run logs.

The importer bounds each read and validates the whole candidate before
publication. A blocked reader test shows that active routes stay accessible
during a reload. Each selected route holds immutable target storage through
publication. Unchanged bytes keep the active storage. Read errors, the byte
limit, and invalid encodings preserve prior routes.

Endpoint URI handling uses the already locked `url` 2.5.9 crate. Its
manifest lists Rust 1.63 and MIT or Apache-2.0. The dependency becomes direct
for `tdns-policy` and the lock resolves the same set of packages.

The importer and dispatcher are available to the Rust resolver boundary.
Daemon configuration, production file watching, encrypted upstream
negotiation, proxy handling, and warm cache isolation remain open. The paired
rule-edge replay checks the file order and local-zone probe for a bare
catch-all and a one-character exact rule. Structural attribution for file
parsing and publication is unmeasured.
[Rule edges](ADVANCED-FORWARDING.md#additional-rule-edges)

```sh
tools/reference/capture_forwarding.sh --adguard
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-policy --test adguard_reload --locked --offline
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline
```
