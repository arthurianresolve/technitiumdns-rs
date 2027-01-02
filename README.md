# technitiumdns-rs

Rust-native reimplementation project for Technitium DNS Server.

The project targets Rust 2024 with MSRV 1.99.1. The [migration guide](technitiumdns-rs/README.md)
links the design, verification guides and evidence. The [slice gates](technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
record S00 and S02 as accepted. [S01 is accepted for its original scope](evidence/s01/ACCEPTANCE.md);
its Q046 resource-report extension remains open. S03–S06 remain open for transport,
policy, resolver and authority review. S07–S15 are planned.

The [resolver and authority handoff](technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff)
summarises the tested builds and remaining comparisons. Complete the integrated
S05/S06 review before starting [S07 updates and transfers](technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery).

The [optional DNSCrypt v2 guide](technitiumdns-rs/Technitium-Rust-DNSCrypt.md) covers Rust listeners, forwarding, stamp import, key rotation and the opt-in loopback panel. The [verification report](evidence/dnscrypt/REVIEW.md) records signed forwarding, transport measurements and open release gates.

The [S00 review](evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes the
reference TTL observations. The Rust workspace builds on Linux with
`cargo +1.99.1 build --workspace --locked` and runs its checks with
`python3 -B tools/run_workspace_tests.py`. This runs locked offline tests on
Rust 1.99.1 with a private temporary directory under `/var/tmp`, cleaned after
success or failure. Its short canonical path avoids Linux Unix-socket path
limits in deep checkouts or inherited `TMPDIR` paths. Add Cargo test arguments after `--` for
a focused run. CI uses `python3 -B tools/run_parallel_workspace_tests.py` for the
default workspace. It builds once, runs two Cargo selections with separate
temporary directories and checks documentation tests. The current daemon exposes a local
readiness endpoint. Run `cargo +1.99.1 run -p tdnsd -- --admin-listen 127.0.0.1:0`
to start it on a disposable port. Add `--dns-listen 127.0.0.1:0` to enable a
loopback DNS listener on UDP and TCP. Recursion starts disabled. Local zones and blocking
policies can still answer locally. Other ordinary queries return REFUSED
until a resolver is configured.

For [optional allocator and LTO experiments](tools/perf/Q042.md#compare-allocator-and-lto-builds),
build `tdnsd` with `cargo +1.99.1 build --locked -p tdnsd --profile release-optimized --features mimalloc`.
This puts the binary in `target/release-optimized/`. The ordinary release and
packages continue to use the system allocator and default release profile.

To serve a small unsigned primary zone, save this as `zones.json` and add
`--authority-config zones.json` to a DNS listener. A matching primary zone answers before
recursive policy and cache lookup. Its NXDOMAIN also ends the lookup.

```json
{
  "generation": 1,
  "zones": [{
    "origin": "lab.example.com.",
    "primary": "ns.lab.example.com.",
    "serial": 1,
    "records": [
      {"name": "ns.lab.example.com.", "type": "A", "value": "192.0.2.1", "ttl": 60},
      {"name": "www.lab.example.com.", "type": "A", "value": "192.0.2.2", "ttl": 60}
    ]
  }]
}
```

With only the input file the zone stays fixed until restart. Add
`--authority-state ./zone-state` to persist accepted generations in a dedicated
local directory. Replace the input file atomically and send SIGHUP to reload.
Increase the generation for each change and advance the SOA serial of every
changed zone. **Omitted zones are removed.** For recovery, start with the state
directory alone. Read the [format, limits and recovery rules](evidence/s06/AUTHORITY.md#operator-contract)
before enabling persistence.

For a reviewed offline publication, stop `tdnsd` while the authority state
directory is locked. Run `tdnsd authority preview --state ./zone-state
--manifest zones.json` to inspect the generation, RRset changes, manifest digest
and any removed zones. Add `--resolver-config resolver.json` when the manifest
uses forwarding zones. Approve the exact reviewed bytes with the printed
`--sha256` and `--base-generation` values. Include one `--confirm-remove
ZONE.` for every removed zone. For example,

```sh
tdnsd authority approve --state ./zone-state --manifest zones.json \
  --sha256 REVIEWED_SHA256 --base-generation REVIEWED_GENERATION
```

The approval fails if the manifest bytes or active generation changed after
preview. The DNS process must be restarted after approval to serve the new
generation.

Before upgrading a deployment that uses `catalogue`, check both the input
and the committed manifest. A catalogue identifier that matches any served
origin now fails validation, including during recovery. Follow the
[catalogue upgrade check](evidence/s06/AUTHORITY.md#catalogue-upgrade-check)
if the names overlap.

For a native forwarding zone, replace `primary` with `"forwarder": "branch"`
and define a target named `branch` in each resolver view. A local RRset wins.
Missing names and types use that view's target after recursion and blocking
checks. Rust requires both RD and recursion permission for native forwarding.
See the [paired example and reload rules](evidence/s06/AUTHORITY.md#native-forwarder-zones).

Delegated children return NS referrals by default. To complete a lookup for
an eligible recursive client, add an explicit [child binding](evidence/s06/AUTHORITY.md#delegated-child-lookups)
to that client's resolver view. The child zone and peer IP must match the
local parent and its glue. See the [two replay profiles](evidence/s06/EXIT.md#referral-and-permission-differences).

To opt into local service for special names such as `localhost.` and private
reverse zones, set `"locally_served_zones": true` beside `generation`.
This setting applies to eligible recursive queries and defaults to false.

For opt-in resolution, add `--resolver-config resolver.json` with at least one DNS
listener. This example requires a synthetic upstream listening on loopback.
It opts out of DNSSEC validation for this unsigned test peer.

For native DoT/DoH routes, add `--tls-require-hybrid` to require
X25519MLKEM768 with TLS 1.3. This also covers conditional and named encrypted
routes and their DoT/DoH ECS variants; certificate and hostname verification remain
required. See the [TLS policy](technitiumdns-rs/Technitium-Rust-TLS-PQ.md)
for scope, fallback and candidate evidence.

For native DNSSEC validation, a view may set `"require_pq_dnssec": true`.
Every route in that view must enable `validate`. An authenticated usable PQ
DS, or an explicit PQ trust anchor, then requires a valid PQ path instead of
accepting a classical-only fallback. The default retains ordinary DNSSEC
behavior. See the [policy candidate](evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md)
for CD semantics, algorithms 18/19, evidence and remaining qualification.

```json
{
  "views": [
    {
      "clients": "127.0.0.1/32",
      "default": { "mode": "udp", "address": "127.0.0.1:8854", "validate": false }
    }
  ],
  "limits": { "workers": 64, "queue": 0, "waiters": 512, "entries": 4096,
              "cache_bytes": 16777216, "failure_secs": 10,
              "stale_retry_secs": 10,
              "client_ms": 10000, "worker_ms": 12000,
              "stale_secs": 0, "stale_wait_ms": 500,
              "prefetch_eligibility": 60, "prefetch_trigger": 0 }
}
```

The example shows the default limits. Select the most specific client prefix.
With blocking enabled a client must be allowed by both configurations. Each
view has an independent default route. Add `rules` to a view as a list of
objects with `domains` and `target`. The latter has the same fields as a
forwarding default. Exact names, suffixes and wildcards follow the existing
forwarding policy. Each route and validation mode has its own cache identity.
When a view validates by default and a conditional target sets `"validate": false`,
its EDNS clients receive EDE 33 (`NegativeTrustAnchor`), including on cached
replies. Disabling validation for the entire view generates no such diagnostic.

Use `udp`, `tcp`, `tls` or `https` with a literal socket address. Encrypted
targets also require `tls_name` for platform certificate verification. HTTPS
uses HTTP/2 at `/dns-query`. An iterative default requires `"mode":"iterative"`
and a nonempty `roots` list of literal IPs in place of `address`. Supply
`validate` explicitly on every target. An optional `source` selects the local
IP. The tested DoT connector verifies the certificate name without sending SNI. Use an endpoint that does not depend on SNI. Reload by restarting the daemon. The cache is in memory only.

The explicit-peer cache charges retained query and reply bytes plus estimated
entry, index and key metadata. It evicts the oldest entry when a cacheable
answer reaches the entry or byte limit, while oversized answers leave the cache
intact. Its expiry indexes remove only entries due at the supplied monotonic
time. The native resolver pool reserves encoded answer bytes plus parsed record,
query, key and entry storage and has a separate bounded failure cache. Neither
limit equals process RSS: allocator overhead, transport buffers and backend
state also consume memory. The [S05 cache budget review](evidence/s05/RESOLVER-CACHE-BUDGET.md)
records the correction and its limits.
Stale serving and prefetch are off by default. See the [S05 exit review](evidence/s05/EXIT.md)
for test coverage and remaining limits before using the development build.
Cold upstream and DNSSEC validation failures are cached for `failure_secs`
(1–300 seconds, default 10) per route, question and checking mode. The failure
cache retains at most 1,024 entries or the configured answer-entry limit,
whichever is smaller. Local admission and client deadline failures are not cached.
Failed refreshes of retained answers use `stale_retry_secs` (10–300 seconds,
default 10). Set it explicitly if a previous configuration used `failure_secs`
to control stale retry timing; cold failure caching still uses `failure_secs`.
The [pinned original](evidence/s05/RESOLVER-SIGNED-STALE.md) permits stale
recheck intervals through 900 seconds;
this implementation caps them at five minutes under RFC 8767 section 6.
`client_ms` and `worker_ms` accept values from 1 through 30,000 ms; their
defaults are 10,000 and 12,000 ms. Each client's effective wait is also
bounded by the DNS listener request timeout, which defaults to 10 seconds and
can be set with `--dns-request-timeout-ms`.
The upstream exchange receives at most `worker_ms` minus the smaller of 250 ms
and one quarter of `worker_ms`. The remaining worker budget lets the adapter
classify and publish a peer timeout before the absolute worker deadline.
For an unsigned UDP forwarder with at least two seconds of peer budget, that
budget is split between one EDNS attempt and one plain-DNS retry after an EDNS
timeout. Shorter budgets and validated, iterative or encrypted routes keep
their existing behavior without this plain fallback. The [paired fallback observation](evidence/s05/FAILURE-CACHE-REVIEW.md#edns-timeout-recovery)
records the upstream transaction-ID difference.

The offline TTL reader is available through
`cargo +1.99.1 run -p tdns-testkit -- path/to/observed.jsonl`.

Run `tools/check_rust_advisories.sh` with `cargo-audit` 0.23.0 on PATH to
check the committed Rust lockfile against current RustSec advisories. The
check requires network access and treats advisory warnings as failures.

The [Rust dependency advisory workflow](.github/workflows/rust-advisory.yml)
runs the same script in GitHub Actions. It starts on pull requests and pushes
to `dev` that change `Cargo.lock` or the workflow. The Monday 07:23 UTC run
against `dev` and manual dispatch become available once the workflow is on
the default branch. The workflow downloads the pinned `cargo-audit` 0.23.0
release and verifies its SHA-256 digest before use. The check stays separate
from the `Verify` workflow's MSRV build.

Encrypted listeners are opt-in. Configure `--dot-listen`, `--doh2-listen`,
`--doh3-listen` or `--doq-listen` with a concrete `IP:PORT` and provide a PEM
certificate chain and matching private key with `--tls-cert` and `--tls-key`.
The DoH listeners accept GET and POST at `/dns-query` using DNS wire messages.
DoH3 and DoQ use separate UDP endpoints. Keys and certificates are loaded at
startup, and readiness is reported after every configured listener is bound.

A dedicated reverse proxy endpoint can be configured with
`--proxy-udp-listen IP:PORT` or `--proxy-tcp-listen IP:PORT`. Supply each
proxy rule with `--proxy-trust IP_OR_PREFIX`. A rule prefixed by `!` denies
matching peers. The first matching rule applies and unmatched peers are
denied. TCP accepts PROXY v1 and v2. UDP requires a PROXY v2 header on every datagram and sends plain DNS
replies to the immediate proxy. The dispatcher sees the forwarded client
while transport admission and UDP routing use the kernel peer.

These optional controls are disabled by default.

* With a trusted proxy listener, `--proxy-client-waiters N` permits 1 to 127 pending recursive
  requests per canonical client IP across proxy listeners. Choose a value below
  `--dns-slots-per-peer` (default 16). Excess requests receive no DNS reply.
  This leaves the kernel-peer cap in place. Direct traffic and local answers use their existing paths.
* With `--forwarding-config`, `--forwarder-health` delays a repeatedly failing target
  by 50 ms when a sibling can start immediately. A recovering target can take longer
  to win. See the [loopback results and limitations](evidence/s05/ROUTE-AND-CACHE-TRIALS.md).
* With `--forwarding-config`, `--forwarder-question-backoff` delays a peer that
  recently failed this question in the same resolver namespace. The retry window
  doubles from 1 to 30 seconds. When a sibling can start and more than 100 ms
  remain, the impaired peer starts 50 ms later. All peers start immediately
  if all are impaired. [Resolver trials](evidence/s05/ETCHDNS-FORWARDING.md)
* With `--forwarding-config`, `--forwarder-doh-reuse` keeps a bounded idle HTTP/2
  connection for explicit HTTPS forwarders. It shares sessions across matched domains
  within one policy view and isolates views, peer identity, TLS name, trust and source
  binding. The option is off by default; the [candidate profile](evidence/s05/DOH-CONNECTION-PROFILE.md)
  records the current loopback test and open original-server comparison.
* With `--forwarding-config`, enable `--forwarder-doq-reuse` to send concurrent
queries on separate streams of one authenticated QUIC connection. Reuse is off by
default. Each explicit forwarder keeps up to 16 reusable slots, separates views and
source bindings, and retires a slot after 60 seconds at the next checkout. Active
streams can finish after their slot is retired. Size the upstream peer’s
per-source connection allowance for active views and connections still closing.
A peer that accepts only one connection can refuse a second view while the first
continues to resolve. [Admission and recovery trial](evidence/s03/DOQ-CACHE-RELEASE.md)
* With `--forwarding-config`, `--forwarder-edns-padding` opts explicit DoT and
  DoH forwarders into 128-byte DNS query padding when EDNS is present and the
  padded message fits the advertised size. These forwarders discard unsigned reply
  padding before cache admission and client delivery even with the flag off. [Candidate evidence](evidence/s05/EDNS-PADDING.md)

With `--resolver-config`, a native cache admission under entry or byte pressure
examines up to 16 entries at the FIFO head for answers past their TTL and permitted
stale window. It falls back to FIFO for the remaining space. [Peer work and admission cost](evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md)

Core list blocking is opt-in. Add `--blocking-config policy.json` alongside a
DNS listener. The following example uses a disposable loopback HTTP feed.

```json
{
  "cache_directory": "feed-cache",
  "server_name": "fixture.example",
  "ttl": 30,
  "refresh_seconds": 86400,
  "clients": ["127.0.0.0/8", "::1/128"],
  "feeds": [
    { "id": "example", "url": "http://127.0.0.1:8081/hosts", "mode": "block" }
  ]
}
```

Relative cache paths resolve beside the JSON file. Feed IDs are unique. Feed
mode can be `block` or `allow` and defaults to `block`. The example values for
TTL, refresh period and client scope are the defaults. Clients must request
recursion to receive a synthesized NXDOMAIN. Allow rules take precedence.
RA stays clear until a resolver is configured. The daemon serves saved valid
rules while individual feeds are unavailable or return unusable content.
[Core DNS replay](evidence/s04/CORE-DAEMON.md)

An explicit UDP upstream can be enabled with `--upstream-udp IP:PORT`. With no
blocking configuration, only loopback clients may recurse; when a blocking
configuration is present, its `clients` list remains the recursion access
list. The default positive A cache is bounded to 4096 entries and 16 MiB of
declared retained bytes, with 64 active upstream requests and 256 waiters.
`--resolver-active 1..64` and `--resolver-waiters 1..256` lower those two
independent limits for a configured peer. `--forwarder-cache-entries 1..1048576`
sets the explicit-peer answer limit. By default, admission evicts the oldest
retained live entry when the cache is full. Use `--forwarder-cache-sieve` to give
recently reused fresh entries a second chance under the same entry and byte limits.
Each active slot permits up to 50
queued distinct lookup keys. Warm cache hits bypass both limits. A full work
queue or waiter limit drops a new cold request without a DNS reply.
`--dns-request-timeout-ms 100..60000` sets each DNS client's deadline across
UDP, TCP and encrypted listeners; the default is 10,000 ms to match the
pinned original. Native resolver work defaults to a 10,000 ms client deadline
and a 12,000 ms shared-worker deadline, with a short peer-I/O cleanup margin.
`--dns-slots-per-peer 1..128` sets the concurrent ingress request limit for one
source address; the default is 16. The overall listener limit remains 128.
Outgoing ECS source lengths are capped at IPv4 `/24` and IPv6 `/56`. This
explicit-peer path uses one UDP upstream, including for DNS requests arriving
over TCP, and retries a truncated upstream UDP answer over TCP to that peer.
The opt-in `--resolver-config` path above implements iterative resolution,
DNSSEC validation, negative and failure caching, and configurable stale
serving and prefetch. For multi-target explicit forwarding use
`--forwarding-config` in a separate configuration. The [CLI](crates/tdnsd/src/main.rs#L354-L373)
rejects combining it with `--resolver-config`, `--authority-config` or
`--authority-state`. For a native forwarding zone, use a named target in
the resolver view as described in the [zone guide](evidence/s06/AUTHORITY.md#native-forwarder-zones).
These paths still need the integrated S05/S06 review. The opt-in DoH/2 pool
and existing DoT pool have separate evidence; neither has completed original
connection-count comparison or release workload review. The [DoT profile](evidence/s05/DOT-CONNECTION-PROFILE.md)
and [DoH profile](evidence/s05/DOH-CONNECTION-PROFILE.md) record their tested scopes.
The native `--resolver-config` path supports opt-in ECS on UDP, TCP, DoT and HTTP/2 DoH forwarders,
with scoped cache entries, bounded source prefixes and private-source
suppression. Its [pinned private-source capture](evidence/s05/RESOLVER-ECS-PRIVATE.md)
and [matched Rust UDP daemon replay](evidence/s05/resolver-ecs-private-daemon-candidate.json)
agree on one cold and zero warm peer requests across three inputs. Rust keeps
scope-zero ECS on warm explicit-private replies where the original omits it,
and suppresses inferred TEST-NET ECS that the original sends upstream. The initial
UDP runs lacked a cache observer. The [later observer runs](technitiumdns-rs/Technitium-Rust-DNS-Checks.md#unsolicited-ecs-and-private-sources)
verified unscoped publication and warm selection for private inputs across
the tested forwarding routes. Q043 remains open for other special-use
addresses, scope and view combinations, and independent review. Iterative
and DNSCrypt routes reject opt-in ECS.
The explicit-peer path has separate scoped ECS cache and replay evidence.
The [daemon packet run](evidence/s05/DAEMON-FORWARDING.md) uses a disposable
loopback peer.

Encrypted listeners share independent per-client connection, request and resolver-
waiter limits, defaulting to 16, 16 and 8. Configure them with
`--encrypted-connections-per-client`, `--encrypted-streams-per-client` and
`--encrypted-resolver-waiters-per-client` (each 1..128). Clients behind the same
NAT address share a budget. Warm answers do not consume resolver waiters.
Send SIGUSR2 for aggregate admission counts on stderr; addresses are omitted.
See [client admission](evidence/s03/CLIENT-FAIRNESS.md) for scope and diagnostics.


Set `"reporting": true` to enable core TXT and EDNS blocking reports for
the configured clients. Reports use the feed ID by default. A feed may supply
an explicit `report_url` to use the Technitium URL field for that public label.
Report URLs must use HTTP or HTTPS and omit credentials, fragments and query
strings. The download URL is kept separate. [Core report replay](evidence/s04/CORE-REPORT.md)

Add an `advanced` section to the same file for group-specific explicit rules
and feeds. List listeners in priority order, using a socket address or a
hostname and port. A zero port matches any port. If no listener matches, the
longest client network selects the group. The top-level `clients` list still
controls which clients can enter policy evaluation.

```json
{
  "cache_directory": "feed-cache",
  "feeds": [
    { "id": "hosts", "url": "http://127.0.0.1:8081/hosts", "format": "advanced_hosts" }
  ],
  "advanced": {
    "listeners": [
      { "endpoint": { "host": "filter.example", "port": 853 }, "group": "filtered" }
    ],
    "networks": [
      { "network": "127.0.0.0/8", "group": "filtered" }
    ],
    "groups": [
      {
        "name": "filtered",
        "allow": ["safe.blocked.example"],
        "block": ["blocked.example"],
        "reporting": true,
        "response": { "kind": "nx_domain" },
        "feeds": [{ "id": "hosts" }]
      }
    ]
  }
}
```

The `advanced_hosts` format uses separate allow and block feeds.
`advanced_adblock` supports domain rules and exceptions in one feed. List
membership and response overrides are configured per group. An
`addresses` response can include `ipv4` and `ipv6` arrays. A feed override
inherits its group's addresses for each family left empty. A group defaults
to empty address arrays and enables TXT and EDE reporting only when
`reporting` is set. [Advanced Blocking replay](evidence/s04/ADVANCED-DAEMON.md)

Use `allow_regex` and `block_regex` arrays for group expressions, or
`advanced_regex` feeds for one expression per line. Matching uses bounded
Rust regular expressions. Unsupported syntax such as lookaround rejects an
update so the daemon can keep serving the previous valid feed.
[Regex replay and limits](evidence/s04/ADVANCED-REGEX-REFERENCE.md)

### Check a saved filtering policy

```sh
tdnsd policy check --blocking-config policy.json \
  --client 127.0.0.1 --listener 127.0.0.1:853 \
  --transport dot --listener-name filter.example \
  --name child.blocked.example --type A --edns
```

The command evaluates one recursive IN question against the blocking file and
its saved feeds. It assumes local authority returned a miss. It uses the
blocking file's client list and the serving dispatcher's rule selection.
It does not load a separate resolver ACL, consult live authority, read the
DNS answer cache, refresh feeds, send a DNS query or change saved state.
The result describes the files read during this invocation. A running daemon
may already have another version in memory.

Use the destination address and port for `--listener`. Transport defaults to
`udp`. Use `--listener-name` for the TLS server name on `dot` or `doq`, or
the HTTPS authority on `doh2` or `doh3` (default port 443). Omit it for
`udp`, `tcp` or an absent name. Query names use ASCII labels. Supply up to
16 `--cname TARGET` arguments in answer order to model the leading aliases of
an unsigned reply. An allow or block ends the check at that name.

The version 1 JSON result distinguishes `client_denied`, UDP ANY `truncate`,
`pass` (no matching rule), `allow` (explicit exception) and `block`.
`selector` describes the Advanced Blocking group consulted. `rule_source`
identifies the winning rule, including a core rule that beat an Advanced
block. `block` reports the synthesized RCODE, answer count and EDE count
before adding aliases or fitting the reply to a transport. A saved feed due
for refresh remains usable and is counted in `feeds_due_for_refresh`.
Missing or rejected feeds fail the command with no verdict.

Default output omits query names, addresses, group names, rule text and feed
IDs. Add `--show-rule` only for private inspection of the group, matching
rule and ordered feed IDs. Neither mode emits download or reporting URLs.
Command-line arguments can be visible in shell history and process listings.

### Client-specific authority and online approval

The authority manifest supports optional client- and destination-prefix views. Destination prefix is compared first, then client prefix; omitting destinations applies a view to every local listener address. Wildcard UDP selection uses each packet's received destination, and wildcard QUIC uses the connection's local address when available. Add `--authority-control` with a private durable authority directory to enable local online review. Use `tdnsd authority preview --online` and `tdnsd authority approve --online` with the reviewed digest and base generation. [Configuration, examples and implementation limits](technitiumdns-rs/Technitium-Material-Improvements.md). These extensions await independent review.

## Verification and migration

See Q001 in the [behaviour questions](technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv). It checks the reference binaries. Q002–Q007 group all 24 TTL inputs by the behaviour they test. The [verification rules](technitiumdns-rs/Technitium-Rust-Architecture.md#evidence-for-each-assertion) explain how to handle incomplete observations.

Use the [decision coverage plan](technitiumdns-rs/Technitium-Rust-Decision-Coverage.md) and [source-linked test areas](technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv) to design tests. The [S03 exit review](evidence/s03/EXIT.md) tracks the measured paths and remaining coverage gaps.

The plan includes [operational resilience cases](technitiumdns-rs/Technitium-Rust-Operational-Resilience.md) for Q029–Q033. Use them to test listener rollback, cluster recovery, outbound address changes, DHCP reservations and conditional forwarding.

The [DNS policy and resolver cases](technitiumdns-rs/Technitium-Rust-DNS-Checks.md) for Q021–Q028 and Q043 cover packet sizing, list updates, policy explanations, configuration changes, overload, shared requests, stale cache recovery, ECS selection and blocked-answer attribution. The operator preview is optional.

For S09, use the [287 management API cases](technitiumdns-rs/Technitium-Rust-API-Contracts.tsv) and [eight regression scenarios](technitiumdns-rs/Technitium-Rust-API-Checks.md). Run `python3 tools/check_api_plan.py` from the repository root to check the API matrix and scenario links. [Compare local upstream sources](technitiumdns-rs/Technitium-Rust-API-Checks.md#offline-drift-check) before accepting a new baseline. Runtime compatibility remains unverified.
