# Native HTTPS FIN and corrected origin authority

At source `4320912140415d6e3301211c1f724cf86d815970`, four fresh pinned
Technitium processes completed before their normalized observations were
frozen. Eight fresh Rust processes then exercised managed and unpooled
Hickory forwarding, twice on each of TLS 1.2 and TLS 1.3. The
[execution record](execution.json), [reference manifest](reference.json) and
[comparison](comparison.json) preserve their individual producers and hashes.
Only synthetic normalized observations are committed; raw logs, keys and
reference/Rust binaries remain private.

All **84 client replies** compare with zero reply or diagnostic differences.
All implementations send `peer.lab.example.com:8854` as the HTTP authority.
This corrects the [earlier unpooled omission](../native-doh-fin-ca372bd6/README.md)
without rewriting that older observation. The source change and six live
TLS/identity regressions are described in [HTTPS origin authority](../DOH-ORIGIN-AUTHORITY.md).

| Field per seven-query run | Pinned Technitium | Managed Rust | Unpooled Hickory |
| --- | --- | --- | --- |
| POSTs | 4 | 4 | 5 |
| TCP FIN commands on incomplete HTTP responses | 1 | 1 | 2 |
| Upstream DO bit | false | true | true |
| Authority | `peer.lab.example.com:8854` | same | same |

The DO-bit and automatic FIN-replay differences remain open. The peer sends
complete DNS bytes inside HTTP DATA without END_STREAM, waits for an HTTP/2
PING acknowledgement, checks client silence, and issues TCP write shutdown
without TLS close_notify. Failed and warm queries, failure expiry, successful
recovery and shutdown ownership are checked separately. A matching client
reply does not dispose of upstream differences.

The [source qualification](../../material-improvements/verification-43209121-doh-origin.json)
records the ordinary fixture-root stock build, lockfile, compiler artifacts
and retained log hashes. The locked offline default-feature workspace run
passed **1,310 tests, zero failures, 16 ignored** across 101 result groups.
Workspace all-target Clippy and formatting passed. Standalone shared HTTP/2
and HTTP/3 URI controls passed with the separately retained development-only
vendored lockfile; they establish no HTTP/3 network interoperability result.

The verifier checks both the historical cohort and this current qualified
cohort. It additionally requires the non-default port in every original and
Rust comparison, rejecting empty authority measurements. Six new publication
tests preserve the old omission, all other findings, distinct processes and
frozen-reference rejection; the fourteen existing native FIN tests still pass.

```sh
python3 -B tools/reference/verify_native_doh_fin.py
python3 -B -m unittest discover -s tools/reference -p test_doh_origin_publication.py
python3 -B -m unittest discover -s tools/reference -p test_compare_native_doh_fin.py
```

Native conditional/named routes, other close/write boundaries, HTTP/1.1,
reset/trust reload, matched load, measured structural coverage and independent
review remain open. This comparison does not accept a slice or approve a
compatibility deviation.
