# EtchDNS forwarding trials

The useful ideas in EtchDNS at `eba1f57` were to protect frequently reused answers during a scan, remember which peer failed a particular question, and normalize DNS question names for shared work. The Rust changes at `1847d55` use the existing bounded cache, explicit-forwarder scheduler and response renderer. The reference for client-visible behavior is Technitium DNS Server 15.6.2. [EtchDNS cache](https://github.com/dnscrypt/etchdns/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/cache.rs) · [Failure cache](https://github.com/dnscrypt/etchdns/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/failure_cache.rs) · [Question key](https://github.com/dnscrypt/etchdns/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/dns_key.rs)

## Integrated replay after S05-A

The [replay at `a7330b6f`](integrated-forwarder-a7330b6f/README.md) repeated
all 57 release tests. The first encrypted ECS run used a different executable
and was excluded. After a clean rebuild matched the signed daemon digest,
the six repeated schedules produced 512 replies and 256 observed selections.

The [combined replay at `06127c1f`](integrated-forwarder-06127c1f/README.md)
includes explicit forwarding, signed authority, encrypted ECS and denial
checks. See [source freshness](COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
before reusing the result.

The [earlier replay](integrated-forwarder-8c282fed/README.md) reproduced
the release cache and retry outcomes below. It checked 57 forwarding tests,
signed routes with a co-hosted authority, both scoped TTL-zero denial schedules
and all six signed encrypted ECS profiles. The earlier capture below remains
bound to its own release build.

## Release replay at `056dcffc`

On 24 December 2026 [run A](forwarder-trials-056dcffc/run-a.json) and
[run B](forwarder-trials-056dcffc/run-b.json) each exercised four alternating
FIFO/SIEVE pairs and two seven-step backoff schedules. Each run used a fresh
loopback-only Linux namespace. The [build record](forwarder-trials-056dcffc/build.json)
binds the default release daemon, runtime tree, collector, fixtures and
locked Rust 1.99.1 build. The compiler stream showed fresh compilation of
all 12 project and vendored targets in an empty target directory.

| Observation per schedule | FIFO or backoff off | SIEVE or backoff on |
| --- | ---: | ---: |
| Hot-name peer queries under pressure | 736 | 0 |
| Unique-name peer queries under pressure | 1,024 | 1,024 |
| Hot-name peer queries in recovery | 32 | 0 |
| Sends to the failed peer on the repeated question | 1 | 0 |

All cache phases and ordered retry observations matched the [earlier Rust
schedule](forwarder-trials-f81a7e3-same-binary.json). The [offline check](../../tools/reference/verify_forwarder_trials.py)
also validates the [first](forwarder-trials-reference-a.json) and
[second](forwarder-trials-reference-b.json) frozen Technitium runs.
Technitium retained 1,056 entries before maintenance and sent to both peers
on all seven steps. The Rust opt-in differences remain under review for
`S05-CACHE-LIVE-EVICTION` and `S05-PEER-HEALTH`. The collector still uses the
default DNS readiness prefix after the helper gained a listener parameter.
Timing and memory samples are diagnostic only. Other builds ran concurrently.

Four `S05-SHARING-001` integration tests passed in a separate namespace
using the test build's own daemon. They cover mixed case, normalized EDNS
payloads, private-client separation and reuse after the first caller times
out. The test build replaced the executable in the release output path
after both cache runs. Its distinct digest is recorded separately.

These checks refresh the explicit-forwarder schedules only. The
[broader integrated replay](COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
required additional source-matched evidence for schedules such as
[scoped TTL-zero denials](RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9)
and [validated ECS](RESOLVER-DOT-ECS-CANDIDATE.md). Structural coverage,
load qualification and independent decisions remain open.

```sh
set -eu
mkdir -p .reference
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/.reference/forwarder-build.XXXXXXXX")"
cargo +1.99.1 build --release --locked --offline -p tdnsd --message-format=json > "$CARGO_TARGET_DIR/build.jsonl"
for pass in a b
do
    unshare -Urn sh -ec 'ip link set lo up; exec python3 -B tools/perf/forwarder_trials.py --binary "$1"' sh \
        "$CARGO_TARGET_DIR/release/tdnsd" > "$CARGO_TARGET_DIR/run-$pass.json"
done
unshare -Urn sh -ec 'ip link set lo up; exec cargo +1.99.1 test --release --locked --offline -p tdnsd --test forwarding_config s05_sharing_001_multi_target_daemon -- --test-threads=1'
python3 -B tools/reference/verify_forwarder_trials.py
```

The last command checks the committed reports. Preserve generated reports
separately for comparison before publishing any refresh.

## S05-CACHE-ADMISSION-001

`--forwarder-cache-sieve` marks fresh hits. At `7d5d2f89`, the [bounded scan](sieve-pressure-7d5d2f89/README.md) gives at most 256 second chances across all live victims of one admission, then uses FIFO for further victims. It resumes at the saved cursor. The previous scan could clear the entire cache under the lock. Both [release replays](integrated-forwarder-7d5d2f89/README.md) preserved the peer counts below. Entry and byte budgets still apply. FIFO remains the default.

Four alternating pairs of release-daemon runs used a 64-entry cache, a 16 MiB byte budget, 32 hot names and one new name every fourth request. All answers passed the wire checks. Each cell below gives peer queries per run.

| Phase | FIFO at `c6810ee` | SIEVE at `1847d55` | Pinned C# (two runs) |
| --- | ---: | ---: | ---: |
| Prime 32 hot names | 32 | 32 | 32 |
| Pressure, 3,072 hot requests | 736 | 0 | 0 |
| Pressure, 1,024 unique requests | 1,024 | 1,024 | 1,024 |
| Recovery, 128 hot requests | 32 | 0 | 0 |

Technitium retained 1,056 entries before maintenance with MaximumEntries set to 64. SIEVE kept the hot names within the Rust admission limit. A second four-pair comparison toggled the feature on the same candidate executable. Both experiments agreed on peer counts. Shared-host pressure p99 ranged from 346 to 3,235 µs for baseline FIFO and 374 to 510 µs for candidate SIEVE in the first experiment. These timings do not establish a production latency benefit. Representative working sets, eviction lock occupancy and independent review are pending. [Baseline and candidate](forwarder-trials-1847d55.json) · [Same executable](forwarder-trials-1847d55-same-binary.json) · [Original A](forwarder-trials-reference-a.json) · [Original B](forwarder-trials-reference-b.json)

## S05-FAILURE-001 and S05-FORWARD-002

`--forwarder-question-backoff` applies to explicit multi-target races. After a validated SERVFAIL, or a confirmed post-send UDP, TCP, DoT, DoH/2 or DoQ timeout, the scheduler remembers the peer and question for one second. Repeated failures double that interval up to 30 seconds. A qualifying successful answer clears the history. The key includes the encoded question apart from ID, resolver namespace, transport and endpoint identity. Each history holds at most 1,024 keys and skips keys above its 1,024-byte dynamic-data budget.

DoH/2 records a timeout only after the POST has flushed through TLS; DoQ records one only after the peer acknowledges the finished request stream. Setup deadlines, queued writes and cancellation by another winning peer leave question history unchanged. The real encrypted-peer controls in [`health/encrypted.rs`](../../crates/tdns-resolver/src/health/encrypted.rs) cover both backoff settings, pooled and one-shot connections, confirmed timeouts, cancellation, fallback and recovery. These are candidate regressions; the pinned-original timeout comparison and independent review remain open.

When another candidate is ready and more than 100 ms remain, the impaired peer starts 50 ms later. With a tight deadline or every candidate impaired, the race starts immediately. Cancellation and local admission pressure do not add failures. Existing endpoint health and its flag remain independent. Both scheduling options default off.

The synthetic peer returned SERVFAIL and then recovered. Both original runs sent to both peers in all seven steps. Candidate backoff saved one send to the previously failing peer on the repeated question. Another question and another view still reached it. With the sibling silent it won after 55.6 ms, then resumed immediate eligibility. Original client A replies carried TTL 30 on peer TTL 0. Both Rust modes returned TTL 0. The tradeoff is observable in peer work, fallback delay and client TTL. Original confirmed-timeout timing, representative load and independent review are pending. [Seven-step results](forwarder-trials-1847d55.json)

## S05-SHARING-001

Eligible multi-target unsigned A lookups share a worker across question-name case and transaction ID. Each caller gets its own ID and original spelling. The existing private client, route, policy and normalized EDNS boundaries still govern eligibility. In paired C# runs a second same-address caller survived the first caller's timeout, with one request per peer. Different client addresses produced two requests per peer. The same-address warm lookup needed zero peer requests. The original different-address schedule ended after the second reply. The daemon regression using this fixture failed on `c6810ee` at the extra upstream request assertion. At `1847d55` it passes for both client address schedules, checking the exact question case in timeout, surviving and warm replies. [Original observations](resolver-mixed-case-reference.json) · [Fixture](resolver-mixed-case-inputs.json) · [Daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)

## Downstream DoH

Retain `Cache-Control: no-store`. EtchDNS can emit public freshness from response TTL or retry state. An HTTP intermediary can see the same URL for clients assigned to different forwarding views. Enabling shared HTTP caching would need a demonstrated partition for every client-dependent answer. Internal DNS cache admission and upstream HTTP Age handling already have separate tests. [EtchDNS DoH](https://github.com/dnscrypt/etchdns/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/doh.rs) · [Rust DoH responder](../../crates/tdns-transport/src/doh.rs)

## Reproduction and review

Build the baseline and candidate separately with `cargo +1.99.1 build --release --locked -p tdnsd`. From the candidate checkout run the trial in a fresh loopback-only namespace, supplying absolute executable paths.

```sh
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B tools/perf/forwarder_trials.py "$@"' sh \
  --baseline /path/to/baseline/tdnsd --binary /path/to/candidate/tdnsd
cargo +1.99.1 test --locked -p tdnsd --test forwarding_config s05_sharing_001_multi_target_daemon
```

For the independent reference, run `bash tools/reference/capture_resolver_views.sh --mixed-case` with the pinned reference snapshots installed. Pass its built ResolverViews.dll and the outer namespace identity to the reference runner twice in fresh namespaces.

```sh
outer=$(readlink /proc/self/ns/net)
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B tools/reference/capture_forwarder_trials.py "$@"' sh \
  /path/to/ResolverViews.dll "$outer"
```

Locked Rust 1.99.1 workspace runs passed 980 tests with default features and 985 with DNSCrypt. Both configurations passed strict all-target Clippy. A further 37 existing forwarding daemon cases passed when launched with SIEVE for explicit peers and both flags for explicit routes, including IPv4/IPv6 ECS expiry, stale refresh, disconnects and mixed-case sharing. The existing encrypted transport regression asserts the downstream no-store header. [DoH header regression](../../crates/tdns-transport/tests/encrypted.rs)

The cache, scheduling and sharing decisions still need occurrence-level MC/DC evidence and independent compatibility review. The paired schedules establish the stated answers and work counts. S05 and S15 acceptance remain open.

The locked workspace suites on the integrated runtime passed 986 default and 991 DNSCrypt-enabled tests. One optional run under concurrent builds missed the one-second peer deadline in the existing future-signature ECS test. The focused case passed and the full optional suite passed with four test threads. The 37 opt-in daemon regressions and strict all-target Clippy also passed on the integrated runtime.

The integrated wildcard-UDP and indexed-forwarding runtime at `f81a7e3` repeated all four FIFO/SIEVE pairs with the same executable. Each pair reproduced 736 versus zero repeat hot queries and 1,024 one-off fills. The seven-step backoff schedule again saved one repeat send and the fallback answered after 55.5 ms. [Integrated daemon run](forwarder-trials-f81a7e3-same-binary.json)

| Decision requiring structural review | Cases exercised | Open evidence |
| --- | --- | --- |
| Live eviction and hit marking in `ScopedCache` | Fresh hits, entry/byte pressure, oversized insert, an all-visited scan and TTL expiry | Condition-level observations for the cursor and stale or dead reclamation paths |
| `health::schedule` and post-exchange recording | Repeated SERVFAIL, different question, different view, recovered peer, retry expiry and bounded history | Independent condition pairs for remaining-time threshold, endpoint-health interaction, confirmed send and all peers impaired |
| Multi-target sharing key and response rebinding | Case variants, distinct client IPs, normalized EDNS, caller timeout and warm reply spelling | Independent condition pairs for key eligibility, private scope, signed requests and reply rebinding |

The full resolver regressions include [admission cache states](resolver-admission-cache-f81a7e3.json), [stale recovery](resolver-stale-referral-recovery-f81a7e3.json), [signed ECS overlap](resolver-signed-ecs-dot-overlap-f81a7e3.json), [BIND](pq-dnssec-bind-ipv6-f81a7e3.json), [PowerDNS](pq-dnssec-powerdns-recursor-f81a7e3.json) and [MTL rollover](pq-dnssec-mtl-rollover-f81a7e3.json). The standalone resolver peer required the locked dependencies of the integrated UDP transport. The lockfile-only correction at `726bd27` supplied the peer for the [iterative negative pair](resolver-iterative-nxdomain-f81a7e3-a.json), [matched pre-fix failure](resolver-iterative-nxdomain-before-eca6ffa-peer-f81a7e3.json), [algorithm](pq-dnssec-algorithms-726bd27.json) and [policy](pq-dnssec-policy-726bd27.json) replays. The candidate reports identify their measured source and executable.

Two simultaneous cross-zone comparator runs produced identical typed answers but differed by one background root NS query from the PowerDNS Recursor. The recorded repetitions ran sequentially in distinct namespaces with the same authority, resolver executable and libraries. Both matched on typed answers and peer work. [First repetition](pq-dnssec-cross-zone-f81a7e3-a.json) · [Second repetition](pq-dnssec-cross-zone-f81a7e3-b.json)
