# S04 core DNS blocking in the daemon

`S04-LISTS-001` now runs through the configured Rust daemon with a separate
loopback HTTP peer. The process test loads a synthetic `--blocking-config`,
refreshes both feeds, queries the active UDP listener, and starts fresh daemon
processes against the durable cache. It observes old and new names for A and B
as well as their shared marker.

| Observation | Result |
| --- | --- |
| Original wire replay | All five [pinned core wire cases](CORE-WIRE.md) match decoded UDP and TCP responses after allowing the single RA bit difference. The test checks the original query name spelling separately. The original fixture can recurse. Rust policy-only mode leaves RA clear. |
| Policy placement | A controlled authority wins before filtering. The engine's instrumented resolver records zero calls for a blocked name and for queries denied by RD or client permission. It records an entry for a matching allow rule and for an ordinary miss. |
| Domain boundary | A literal period inside a single wire label cannot create a policy suffix. A valid parent rule still matches through the next real wire label boundary. The daemon serves a descendant of an allowed name through the unblocked path even when another feed blocks its ancestor. |
| Refresh and restart | A publishes its changed answer while B returns HTTP 503. An invalid HTTP 200 leaves B's prior DNS answer and conditional validator intact. A fresh daemon serves both accepted states from disk before its next scheduled check. |
| Cache damage | Truncating B's cache leaves A usable at startup. B retries without a validator and publishes its replacement after a successful fetch. |

The retained behavior difference remains scoped to unusable successful
responses in the [cache case matrix](LIST-CACHE.md). The closed observer
window after the ordinary restart recorded zero HTTP requests. The corrupted
cache run separately observed B's retry. These runs used only synthetic feeds
and disposable local listeners.

The daemon implements core NXDOMAIN policy when explicitly configured. The
current build has a controlled authority fixture in engine tests and a
policy-only daemon with no configured recursive backend. The [Q022
review](LIST-REFRESH.md#q022-review) covers both daemon modes. The
[Q023 review](CORE-REPORT.md#q023-review) and the [Q024 review](CONFIGURATION-IMPACT.md)
record the other controlled S04 policy decisions.

## Native configuration boundary

`tdns-config` reads the existing blocking JSON with a 128 KiB limit,
checks feed and group references, and resolves listener and network
selection keys. Core and Advanced Blocking defaults and per-family address
inheritance are covered by the native schema and daemon tests. The daemon
still validates feed URLs, builds the SOA, and compiles policy domains and
regexes before opening feed caches or starting workers. Structural errors
are now reported before component validation, so a document with multiple
invalid fields can surface a different first error.

The invalid-regex daemon test recorded a failed start, no readiness output,
no cache directory, and no accepted connection at its controlled loopback
feed endpoint after the daemon exited. Its diagnostic omitted the supplied
synthetic token. The live Q022 and Q023 tests repeat refresh, restart,
response and source-report behavior through the new loader.
[Schema tests](../../crates/tdns-config/tests/blocking.rs)

```sh
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-config --locked --offline
cargo +1.99.1 test -p tdnsd --test blocking --locked --offline
cargo +1.99.1 test -p tdns-engine --test feed_refresh --locked --offline
```
