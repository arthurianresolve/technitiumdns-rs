# Explicit-route active TCP FIN comparison

Twelve fresh isolated processes compare the pinned original with Rust default
and opt-in explicit DoH reuse, twice per mode and TLS version (1.2 and 1.3).
The [original manifest](../doh-fin-original-72762412/reference.json) and four
original records were frozen at `74dd6c9e` before the eight Rust captures.
The comparator reads that manifest from its full immutable Git SHA, rather
than deriving expectations from Rust output.

The controlled peer sends valid NEW DNS DATA without HTTP END_STREAM,
observes a PING acknowledgement and a 50 ms window without a client reply,
then calls raw TCP `shutdown(SHUT_WR)` while retaining and draining its read
owner. No TLS shutdown or HTTP/2 reset is sent at this boundary. There is no
packet-level classification of subsequent FIN/RST traffic.

[Comparison](comparison.json) verifies 72 parsed client replies, 48 complete
POSTs, 12 FIN commands and 24 silent warm reads. All modes withhold the partial
NEW answer, return SERVFAIL before the 2,000 ms bound and recover OLD answers
on an independent name and a failed-key refetch. A common 10.2 s wait precedes
the latter, accounting for the original's 10 s failure TTL. Each process retains
three positive cache entries; peer owners reach measured zero after exit.
Rust shutdown samples also show zero active/queued/waiter work, flights and
managed reservations.

| Mode | POST connection sequence | TLS connections | FIN connection |
| --- | --- | ---: | ---: |
| Original | 1, 1, 2, 2 | 2 | 1 |
| Rust default | 1, 2, 3, 4 | 4 | 2 |
| Rust reuse | 1, 1, 2, 2 | 2 | 1 |

Handshake resumption observations are retained per run and protocol. The
original shows Full then Resumed for both TLS versions. This fixture does
not establish which TLS 1.2 resumption mechanism the original used.

## Open diagnostic finding

All four original FIN failures include EDE 0 with
`Resolver exception for held.fin.example. A IN: Error while copying content to a stream.`
and EDE 13 with `held.fin.example. A IN`. Both Rust modes return an empty EDE
list in all eight candidate processes. The comparator reports each difference
separately. Functional assertions passing does not make these complete replies
compatible. No intended diagnostic behavior, production fix, approved deviation
or independent review is claimed. This finding belongs to Q033 /
`S05-FORWARD-003` and supports `S05-FAILURE-001`; it does not change the separate
`S05-DOH-REUSE` sequential connection-count exception.

## Provenance and replay

[Execution metadata](execution.json) pins every normalized record, source,
runner, daemon, log digest, environment and the no-FIN rejection controls.
Capture source is `74dd6c9e`; daemon build source is `89252587`. Their complete
runtime snapshot objects match. The [existing Rust qualification](../doh-tcp-fin-89252587.json)
provides the previously executed 1,500 repeated DoH tests and 1,290 workspace
passes with 16 ignores. No new Rust build or workspace test execution is claimed.
Incoming runtime-source checker edits are tooling changes and do not change
that daemon. Raw logs, keys and certificates remain outside Git.

```sh
python3 -B tools/reference/verify_doh_fin_comparison.py
python3 -B -m unittest discover -s tools/reference -p test_compare_doh_fin.py
```

The eight comparator tests cover incomplete inventories, independent original
hashes and immutable manifests, extra work, false zero samples and diagnostic
visibility. Exploratory controls that remove only the FIN operation fail the
before-deadline assertion in both original and reuse modes; their exact early
source/artifact hashes were not recorded and they carry no final-artifact credit.

Native default/conditional/named original FIN counterparts, resets, trust
reload, other close/write boundaries, ECS/cross-view variants, matched load,
MC/DC, independent review and slice acceptance remain open. MI-009 concerns
client-side FIN, which this upstream FIN cohort does not measure. Historical
`60218123` and `f6bb6db6` unlogged receive outcomes remain unclassified.
