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

## Endpoint scheme matrix

The original produced 43 matching observations in processes 555986 and
556002. Processes 561298 and 561314 reproduced the comparison byte for
byte. The prior 64 AdGuard observations also reproduced. The comparator
rejected a changed explicit TLS default port, an `Https3` discriminator
on the pinned H3 route, and reused process evidence.
[Inputs](forwarding-adguard-schemes-inputs.json) · [Paired reference](forwarding-adguard-schemes-reference.json)

The offline comparator checks the HTTPS discriminator for AdGuard `h3://`
routes and the endpoint text for the two fixtures with omitted and explicit
H3 ports. Both captures previously passed when the `h3://` scheme was replaced
with `https://` or the explicit port was dropped in both copies. Either copy
could also substitute `true` for a probe count of `1` or a number for a file
load boolean. CI exercises these regressions with disposable mutations of the
submitted observations. After the checks were added, reference processes
659793 and 659837 reproduced all 43 observations and the comparison file
byte for byte.
[Comparator tests](../../tools/reference/test_compare_forwarding.py)

At `c50d8ac`, the comparator also accepted a rewrite from `h3://` to `https://`
in both copies of `h3-uppercase/probe` and `formats/h3`. The same baseline
accepted integer and floating-point substitutes for both DNSSEC booleans in
explicit routes. The offline regressions now require the H3 scheme in both
fixture families and JSON booleans in every selected route. The two captures
for each of the base forwarding (749836/749849), AdGuard (749973/749993) and
scheme (750176/750198) fixtures reproduced all 50, 64 and 43 observations.
The old and corrected comparators emitted byte-identical reports from those
captures and both matched the committed reference reports.

The path mutation added during the S05 review passed in both capture copies
for nine of the eleven H3 routes before the comparator checked the complete
endpoint. It now rejects a changed path on every H3 row in both fixture
families. The scheme capture also rejects a substituted H3 authority while
keeping the scheme, port, path and protocol intact. Reference processes
826032 and 826048 reproduced all 43 scheme observations and rejected the
four controls. Only the input digest and the control list changed in the
report. Processes 826618 and 826634 reproduced the 64 base AdGuard observations.

| Variation | Observed selection |
| --- | --- |
| Unicode and case | A Unicode TLS host and its A-label produce the same ASCII target. Uppercase UDP, TLS and H3 URL hosts normalize to lowercase. HTTPS and H3 keep Unicode host spelling in the URI. |
| Explicit and omitted ports | TLS at 853 and HTTPS at 443 select the same formatted target as their respective omitted ports. H3 preserves the explicit 443 in the endpoint text. A non-default TLS port of 443 is retained. |
| Bootstrap IP | The non-DoH IPv4 literal and matching bootstrap reject the file in bare and TLS syntax. HTTPS and H3 elide a redundant bootstrap for the same numeric host. A differing TLS bootstrap port rejects the file. |
| Rooted domains and escapes | A bare address without a port removes the final dot. A bare address with both a final dot and a port rejects the file. A rooted HTTPS host retains the dot. The two escaped URL hosts and the TLS wildcard authority reject the file. |

The first Rust replay differed at `unicode-https / probe`. It returned an
A-label in the HTTPS endpoint text. The corrected parser retains the
Unicode URI and normalizes its separate host key. It also classifies opaque
IPv4 URL hosts before applying the bootstrap rule and normalizes DNS names
independently of URL numeric-host inference. The replay matches all file
load outcomes and reproduces 40 complete reference rows.

The implementation-side review retains a stricter loop exclusion for three
rows. The original selects its default DoH route when the question uses
the A-label for a configured Unicode HTTPS or H3 host, or the undotted form
of a rooted HTTPS host. It checks the local zone once. Rust uses the same
normalized identity for both forms and excludes that file with zero local
probes for the request. This prevents a different spelling from defeating
the file's self-host exclusion. Ordinary requests, as well as the ASCII
host exclusion controls, retain the pinned decisions. Recheck the stated
exceptions if resolver host resolution or file exclusion changes.

The parser uses `idna` 1.1.0 directly for scheme-independent DNS name
conversion. The crate was already locked through `url`, declares Rust
1.57 and is MIT or Apache-2.0. The dependency list adds no resolved package.

```sh
tools/reference/capture_forwarding.sh --adguard
tools/reference/capture_forwarding.sh --adguard-schemes
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-policy --test adguard_reload --locked --offline
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline
```
