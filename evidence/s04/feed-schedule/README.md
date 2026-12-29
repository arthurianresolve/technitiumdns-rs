# S04 real feed schedules and warm restart — pending review

Two original and two Rust daemon runs used a real one-hour interval. Neither
clock nor cache timestamp was changed. A separate original warm-restart pair
observed the unchanged startup timer. The [manifest](manifest.json) records each
producer, transitive Python capture inputs, host sources, frozen observation
hashes, executions, assembly-substitution controls and executable identities.
The [comparison](report.json) distinguishes the two observers and all findings.

| Observation | Original | Rust |
| --- | --- | --- |
| Configured periodic interval | 1 hour | 3,600 seconds |
| Measured waits, ms | 3,600,017 / 3,600,007 | 3,599,991 / 3,599,990 |
| Hourly processes, including restart | 4 | 4 |
| Waiting readbacks | 120 Core snapshots | 118 DNS/cache snapshots |
| Subject validators | none, OLD, NEW after manual restart refresh | none, OLD; no additional subject request |
| Canary validators | none, OLD, OLD | none, OLD, OLD |

Rust's wait begins after OLD becomes observable, a few milliseconds after its
schedule starts. Both held-periodic observations occur after 3,600 seconds from
collector startup. Initial publication polls and transient staging files remain
in the reports and are checked as transitions, rather than counted as accepted
publication. Both implementations retain OLD rules while waiting and while the
periodic response is held, publish CURRENT after its 200 completes, and restore
CURRENT on restart. The independent canary remains blocked. Ordering is checked
per HTTP source; concurrent sources need not have the same interleaving.

Original expectations use exact synthetic body hashes and Last-Modified values.
Rust persists a different serialized cache format containing publication time,
checksums and content. Its file digests must stay unchanged while waiting and
across restart, change for the new subject, and remain stable for the canary.
DNS probes and HTTP validators separately establish membership and fetch work.
No cross-format byte equality or complete DNS-wire parity is claimed: original
readbacks come from the settings API/Core, while Rust is observed over DNS.

The original elapsed-hour producer is `24721e78`; its four processes are frozen
before the separately produced Rust observations. The Rust collector producer
is `6b3716d9`, using the retained stock binary actually built at `43209121`.
The [build record](rust-build.json) preserves that distinction. These are
recorded-producer observations. The later DoH repair changes the current whole
runtime, so current whole-slice integration is not inferred from this archive.

## Aggregate clock and automatic warm restart

Both original hourly runs reset the Core aggregate `last_updated_on_utc` to
`0001-01-01T00:00:00.0000000` on restart, despite recovering rules, bytes and
validators. Their final manual 304 advances the aggregate clock. A follow-up
pair at `94f01b3e` used another four original processes, with no manual refresh.
The real startup timer sent NEW after 4,658 / 4,665 ms; the pre-response clock
was still zero and the automatic 304 advanced it without changing cached bytes.
This measures the **Core aggregate** clock. It does not expose an original
internal per-feed check clock or make it equivalent to Rust publication time.
Q022-CHECK-TIME remains open.

## Restart observer gap and control

The complete Rust hourly traces contain **five** requests each, including an
extra canary 304. The first collector took its silence baseline after restart
readiness. Its original scope text says “without early HTTP”; that statement
is too broad. The frozen observations are preserved unchanged, and the offline
comparison explicitly retains this limitation. Those hourly traces do not
locate the extra request relative to process readiness.

The collector now records counts before starting the replacement daemon, at
readiness, and after the observation. Two short reproductions at `0daf5ba8`
used another four Rust processes. Both measured **4 before start, 5 at readiness,
5 after observation**; request five is the canary carrying OLD. The subject,
which had just published CURRENT, is not fetched again. The canary's 304 retained
its older publication timestamp; its restored publication is already due. These
short runs use a five-second interval and receive **no elapsed-hour credit**.
They identify the startup behavior in their own executions and do not invent
missing boundary measurements for the historical hourly runs. The production
clock distinctions remain intact.

## Checks and remaining work

The offline checker verifies all 16 distinct processes: eight original, four
hourly Rust and four short-control Rust. It validates pinned assembly and binary
identities, committed producer inputs, UTC/monotonic consistency, elapsed bounds,
minute snapshots, membership, cache stability, validator sequences and restart
clock behavior. Twenty tests challenge isolation/process and assembly identity,
shortened timers, clock mutation, early publication, changed cache, erased HTTP
work, staging identity and the readiness-baseline error.

```sh
python3 -B tools/reference/verify_feed_schedule.py
python3 -B -m unittest discover -s tools/reference -p test_compare_feed_schedule.py
```

Only normalized synthetic observations are committed. Raw state directories
contain credentials and remain private with the binaries and logs. A substituted
assembly was rejected before startup with empty stdout in both original groups.

This establishes plain periodic-expiry baselines. It does not exercise a
configuration edit across a held periodic request, repeated fifteen-minute
polls beyond this hour, S09 group/removal/concurrent writers/durable transactions,
whole-slice current integration, structural coverage or independent disposition.
The earlier manual-URL approval is unchanged. S04 and Q047 remain open.
