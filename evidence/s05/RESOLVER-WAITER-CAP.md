# S05-WAITER-CAP: bounded original same-key observation

Status: **paired original and exact-packet Rust daemon captures passed;
original saturation and approval remain open**. The [frozen synthetic input](resolver-waiter-cap-inputs.json),
[development-only runner](../../tools/reference/ResolverWaiterCap/Program.cs),
[capture wrapper](../../tools/reference/capture_resolver_waiter_cap.sh),
[comparator](../../tools/reference/compare_resolver_waiter_cap.py) and
[normalized report](resolver-waiter-cap-reference.json) hold one UDP forwarder
response for 150 ms while three loopback clients send the same A question.
The network namespaces contained only loopback, with no route to production
DNS infrastructure.

The pair used committed source `510b17b69160a9919f5b00cfe009fe5d9c5c7478`,
SDK 10.0.405 and runtime 10.0.16. Distinct process IDs `215771` and `215804`
used separate network namespaces. The executed runner DLL SHA-256 was
`47b14f3fed8cf29d4b2fcb0f6d810bf7130eb3e7e6172622a551ad7db431789e`;
the report SHA-256 is
`d2c035cee18573d3da2ad289a4d118b80556132c1d3cb008f588753340280002`.
Each process verified the loaded `DnsServerCore`, `TechnitiumLibrary.Net` and
`DnsServerCore.ApplicationCommon` assembly identities and SHA-256 digests
against the pinned S00/S04 reference. The comparator checked exact client
queries, peer request/response, typed client results, source blobs and seven
deliberate mutations. Raw packets, per-process settings and build logs remain
ignored under `.reference/resolver-waiter-cap-runs/run.TEbiox/`.

At the held observation, the original task map contained **one** entry, the
worker queue contained **zero**, all **three** client sockets had no reply,
and the peer had seen **one** request with no additional datagram. After the
held peer returned A `192.0.2.73`, all three clients received that A. A fourth
warm client received the same A, with **zero** later peer requests; the direct
cache count was **one**. Both processes agreed on these normalized values.

This establishes a bounded shared outcome for three same-key callers under
this schedule. It does **not** show when each caller attached to the internal
task, and a socket without a reply could still have been unprocessed until
the peer returned. The original maximum waiter count and its behavior at
saturation were not measured. The Rust [admission review](RESOLVER-ADMISSION.md)
has separate queue and waiter-cap regressions. `S05-WAITER-CAP` remains
pending independent adjudication and current integrated S05 acceptance.

## Current default-worker schedule

The [32-process deadline comparison](waiter-deadlines-c354f47f/report.json)
uses an explicit 6,000 ms worker budget. The separate
[retry comparison](waiter-retry-deadlines/README.md#twelve-second-worker-replay)
omits that override and observes the 12,000 ms default. Its 48 deadline trials
and eight controls matched all 56 paired client replies. The upstream DO bit
differed in 18 comparisons. Both reports remain pending independent review.

## Exact packet replay through the Rust daemon

The [frozen native input](resolver-waiter-cap-native-inputs.json) contains the
four original client datagrams and the original peer reply body. During
preparation, both ignored original JSONL files were rehashed and all four
datagrams, peer query body and peer reply body were checked independently
against the fixture. The committed offline checker verifies the fixture,
original normalized report and packet-body digests; it cannot reprove that
preparation-time comparison with ignored raw files on another checkout.

The first Rust attempt at source `5a06014` was rejected before readiness:
`client_ms=3000` exceeds the Rust resolver-config maximum of **2900 ms**.
Its failed raw run and build log remain ignored under
`.reference/native-waiter-cap-runs/capture.wDp07u/` and `run.71gxli9w/`.
The corrected [first](resolver-waiter-cap-native-a.json),
[second](resolver-waiter-cap-native-b.json) and
[pair](resolver-waiter-cap-native-pair.json) pin source
`75c9fc8c1125aa15b5d0171436c08965702105c2`, daemon SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`,
daemon PIDs `372972` and `373080` and separate runner PIDs `372958` and
`373066`. They use the exact four client packets and peer reply body and
hold the peer for the same **150 ms**. The Rust candidate client deadline is
**2900 ms**, while the original setting was **3000 ms**; both values are
checked in each report. This comparison therefore covers the bounded
150 ms schedule, not timeout-edge behavior.

Both Rust processes saw one peer request, three client sockets without
replies at the held observation, three A `192.0.2.73` replies at TTL 60,
and a warm A at TTL 60 with zero later peer requests. The four client queries
and peer query/response bodies match the frozen original input after the
randomized peer DNS ID is rebound. Seven mutation controls were rejected,
including outcome, peer work, answer, source digest, binary digest and
process reuse. A/B report
SHA-256 values are `77fde586ffe19a4ac4f01c3901a81409cdb93af5884a32cdc8b0ac738c3cfa06`
and `68620faa8a9b12b5e1a9af30010d0e5ac9b63d27e229cfc4d39c4515eea78d25`.
Raw packets and build logs are ignored under
`.reference/native-waiter-cap-runs/capture.ngPwV9/` and its two child runs;
only its generated Cargo target was cleaned after verification. Rust direct
task-map, waiter attachment and cache-record state were not observed, so the
matched bounded outcome does not establish an independent original or Rust
waiter saturation threshold.

The later [native library lifecycle campaign](native-waiter-lifecycle/README.md)
supplies actual receiver attachment, task/cache state, configured limits
1/2/4/512, cancellation and separate deadlines in 26 fresh test processes.
The [counter-runtime refresh](native-waiter-lifecycle-counter-refresh/README.md)
repeats all 26 at `7f9d550e`, matching every one of the 2,128 snapshots after
excluding process IDs. This requalifies library source freshness for that
recorded runtime.
Its stock/observer controls repeat queue joining, worker timeout and authority
publication. The [original continuation campaign](original-waiter-lifecycle/README.md)
then observes 1/2/3/4/512/513 actual pending callers on unchanged reference
assemblies, with fourteen fresh processes and matching legacy/observer controls.
The later [paired daemon deadline matrix](waiter-deadlines/README.md) aligns
2,000 ms client limits across all four UDP/TCP pairings with a 6,000 ms native
worker budget and matches 32 original/stock reply bytes. Original capacity
beyond 513, other caller/worker expiry schedules, daemon socket cancellation,
representative mixed load and independent approval remain open.

The [transport-counter refresh](waiter-deadlines-counter-refresh/README.md)
repeats the deadline matrix at `bd76b9df`: 32 fresh processes and 104 client
reply records matching the frozen campaign exactly. Library waiter-limit and
cancellation evidence is supplied separately by the counter-runtime refresh.

The [historical retry matrix](waiter-retry-deadlines/README.md#historical-capture) adds 56 fresh
processes at `3db346c4`, including both late-EDNS response orders and all four
UDP/TCP caller pairings. Default-worker trials omit `worker_ms` and directly
observe 4,000 ms. Fifty-six paired replies match byte-for-byte; the survivor
and warm lookup retain the plain answer. Broader expiry and cancellation,
daemon saturation, load and independent acceptance remain open.

The subsequent [library](native-waiter-lifecycle-pool-refresh/README.md) and
[paired deadline](waiter-deadlines-pool-refresh/README.md) replays at `451cb1b8`
include the `d66c0185` connection-pool runtime. The [default-worker replay](waiter-retry-deadlines-pool-refresh/README.md)
at `5525917f` pins those native builds and adds 56 qualified processes.
The `0929a981` DoQ and `fceaca8f` native DoT/DoH lifecycle changes invalidate
current-source credit for all three; their recorded observations remain
historical evidence. Freshness, remaining schedules and independent approval stay open.

The [encrypted-runtime library](native-waiter-lifecycle-encrypted-refresh/README.md),
[paired deadline](waiter-deadlines-encrypted-refresh/README.md) and
[default-worker retry](waiter-retry-deadlines-encrypted-refresh/README.md)
replays qualified their recorded runtime scopes in 26, 32 and 56 fresh
processes. Native builds are at `6948d1ba`; the retry producer `b9c7f5c5` pins
the new paired report as its build parent. These UDP-peer/library campaigns
include the new encrypted implementation in their source snapshot without
claiming coverage of its lifecycle behavior. Other schedules, integrated
replay, structural coverage, representative load and independent review remain
open.

Reproduce in the isolated development environment:

```sh
bash tools/reference/capture_resolver_waiter_cap.sh
python3 -B tools/reference/compare_resolver_waiter_cap.py \
  --report evidence/s05/resolver-waiter-cap-reference.json
bash tools/reference/capture_native_waiter_cap.sh
python3 -B tools/reference/replay_native_waiter_cap.py \
  --compare evidence/s05/resolver-waiter-cap-native-a.json evidence/s05/resolver-waiter-cap-native-b.json
```

The [client-admission native-library refresh](native-waiter-lifecycle-client-admission-refresh/README.md)
at `1c88bd37` restores that declared library scope with 26 fresh processes and
2,128 snapshots. A separate replication at `5ab8d138` matches its binaries and
non-PID observations. The [paired deadline refresh](waiter-deadlines-admission-refresh/README.md)
at `9dc5d471` and [default-worker retry refresh](waiter-retry-deadlines-admission-refresh/README.md)
at `8f9330b9` restore their declared daemon scopes in 32 and 56 fresh processes.
All raw artifacts pass audit; historical groups remain immutable. The
[stock-build correction](STOCK-BUILD-ISOLATION.md) retains the rejected attempt
and its complete corrected replay. Original capacity beyond 513, other expiry
schedules, physical socket cancellation, representative load, measured structural
coverage, independent review and integrated acceptance remain open.
