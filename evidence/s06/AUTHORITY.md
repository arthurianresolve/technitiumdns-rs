# Native authority and transport checks

**Current-source review remains open.** The
[routing/referral refresh](native-integration-admission-refresh/README.md) at
`8f9330b9` repeats that scope after shared client admission, with retained raw
audit and current-source checks. Other integrated comparisons, measured coverage
and independent disposition remain open. The historical subset decision retains
its recorded scope.

The [earlier routing/referral snapshot](native-integration-lifecycle/README.md)
repeats the matrices in 38 daemons at `5ab366b5`, using stock build `6948d1ba`.
The six forwarding refusals and two unbound child referrals now have explicit
pending entries in the compatibility register. This adds traceability without
replacing the historical subset decision or approving the current runtime.

17 December 2026. **[S06 accepted for the reviewed scope](EXIT.md)** on the Rust 1.99.1 workspace. This record
covers primary and forwarding zones against the [revision 0.10 cases](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md).
The [S05 acceptance boundary](../s05/EXIT.md) remains in place. The [paired replay and resource measurements](REPLAY.md) cover 21 client queries
and two short release runs per encrypted transport. Q011 is resolved for the
tested UDP sequence. The [zone review](ZONES.md) covers Q034 publication and
Q035 legacy delegation. The [limits review](LIMITS.md) covers Q036 decoding
and Q037 encrypted response deadlines. MC/DC independence pairs remain
unmeasured here.

## Operator contract

Use the [README example](../../README.md) with a DNS listener. Authority is off
unless explicitly configured. The same dispatcher handles every listener.
Authority is global across clients. Recursion eligibility controls RA and
fallback for names outside all served zones. An eligible recursive client can
use a [configured child binding](#delegated-child-lookups). Other clients
receive referrals. A referral with RD clear also clears RA. A non-root zone cannot answer its own apex DS query. A hosted
parent can answer at the corresponding delegation. Otherwise the request
continues through normal policy and recursion eligibility. Restrict listener reachability
appropriately for the data in the manifest.

| Arguments | Startup and reload |
|---|---|
| `--authority-config FILE` | Read a static manifest at startup without a state directory. |
| `--authority-config FILE --authority-state DIR` | Recover state, validate FILE and publish before announcing readiness. SIGHUP rereads FILE on a blocking worker. Replace FILE atomically outside DIR. |
| `--authority-state DIR` | Require an existing committed generation. Recover it without consulting the candidate file. |

Use SIGHUP for authority reload only with both authority flags; the daemon
registers that handler only in this mode. The legacy `--forwarding-config`
mode also uses SIGHUP to reload forwarding policy, but the CLI currently
rejects combining that option with native resolver or authority settings. A
single daemon therefore reloads the active mode's configuration on SIGHUP.
Durable candidate publication has a five-second cooperative
deadline from submission through the last pre-rename check. Shutdown cancels
pending validation and joins the writer. Once admitted, the rename and sync
complete even during shutdown. A single filesystem call or JSON decode can
outlast the deadline. Use a private
local directory on a filesystem supporting file locks, atomic rename and
directory sync. A single daemon locks DIR. The writer stages and syncs a
complete file, renames it to `authority.json`, syncs DIR and then switches
readers. Queries already in flight may finish on the previous snapshot.
Pending files are ignored on restart. A failed validation does not commit
the rejected input. A directory sync failure after rename leaves the durable
outcome uncertain. The error identifies the renamed generation and the
generation still serving. A subsequent publication retries the outstanding
sync before validating the next input. If that sync succeeds, the earlier
generation becomes active even when the new input is rejected. Restart reads
the complete final file present on disk.

The committed JSON is the export. Copy that file to a separate input location
for import. A byte-identical replay is a no-op. Every other replacement needs
a greater positive 64-bit generation. Roll back by publishing the old content
under a fresh generation and advancing each changed zone serial using RFC 1982
arithmetic. Changes to RR order or TTL also require a serial increase.
The input replaces **all** zones. A missing zone is removed and its names may
then follow recursive policy. The optional absolute `catalogue` field identifies
the owner. A duplicate origin or direct change of owner rejects the entire
candidate. This is a trusted local configuration interface. There is no
remote catalogue ingestion, zone signing, dynamic UPDATE or transfer service.

- Use absolute ASCII DNS names and a 32-bit serial. For a primary the loader supplies apex NS
  from `primary` and an SOA with hostmaster mailbox, refresh 14400, retry 3600,
  expire 604800, TTL and negative minimum 300 seconds.
- Each record has `name`, `type`, `value` and `ttl`. Use A, AAAA, NS, PTR,
  CNAME, one TXT string up to 255 bytes, or DS at a child NS delegation.
  DS accepts decimal key tag, algorithm, digest type 2 or 4 and hex digest.
  Use the same TTL within an RRset, up to 2147483647 seconds.
- DELEG (61440), DELEGPARAM (54) and other supported unknown `TYPE<number>`
  records carry up to 4096 bytes of hexadecimal RDATA. See [temporary assignments
  and review trigger](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q035-delegation-compatibility).
  Only NS establishes a delegation. The experimental records have no resolver
  semantics. Private policy types are excluded from this interface.
- The [loader](../../crates/tdns-authority/src/zone.rs) limits input to 8 MiB,
  4096 zones, 65536 owners including empty nonterminals and 64 records per
  owner. It checks conservative uncompressed owner and referral budgets of
  40000 and 50000 bytes. Apex NS replies can include local A and AAAA RRsets
  from the same snapshot. They omit data below delegation cuts and skip whole
  optional RRsets that would exceed the 50000-byte NS budget. Local alias chasing stops after 16 links. A loop or
  longer chain returns SERVFAIL. An external target ends at the CNAME.

## Catalogue upgrade check

A catalogue identifies a separate zone role. Its absolute name must differ
from **every** primary and forwarder origin in this manifest, including the
member itself. Comparison is case-insensitive. Multiple members may identify
the same external catalogue. The loader does not contact that catalogue.

Check both `--authority-config` and the existing `DIR/authority.json` before
upgrading. A conflicting committed file blocks recovery before the daemon
can consider a corrected candidate. If an old manifest contains a collision,
keep a copy of the complete original input and state for rollback. Prepare
a corrected full export with the intended ownership in a separate location.
Validate it with the new binary on isolated loopback and import into a fresh
private state directory. Check all zones and serials, then restart using that
directory alone before switching service. Do not edit the live committed
file. The manifest cannot transfer a member to a new owner by reload.

## Native forwarder zones

A zone has exactly one `primary` or `forwarder`. The latter identifies a named
target in each resolver view. This example uses synthetic loopback servers.
The local A record answers directly. A query for an absent address type or
another name in the zone selects port 8855. Port 8854 serves the default route.

`--authority-config zones.json`

```json
{
  "generation": 1,
  "zones": [{
    "origin": "lab.example.com.",
    "serial": 1,
    "forwarder": "branch",
    "records": [
      {"name": "local.lab.example.com.", "type": "A", "value": "192.0.2.10", "ttl": 60}
    ]
  }]
}
```

`--resolver-config resolver.json`

```json
{
  "views": [{
    "clients": "127.0.0.1/32",
    "default": {"mode": "udp", "address": "127.0.0.1:8854", "validate": false},
    "forwarders": [{
      "name": "branch",
      "target": {"mode": "udp", "address": "127.0.0.1:8855", "validate": false}
    }]
  }]
}
```

Names are case-sensitive and use 1 to 64 ASCII letters, digits, underscores
or hyphens. Each view binds a name at most once. Defaults, application rules
and named targets share the existing 64-route limit. Named targets use the
same UDP, TCP, TLS or HTTPS settings and validation choices as conditional
rules. An iterative target is invalid here. Configure target definitions at
startup. SIGHUP changes the manifest and can select a different existing
target. Increment the zone serial when changing the name.

A name missing from any configured view rejects startup, recovery or a reload
that references it. A native zone selects the most specific admitted client
view. The selected target takes precedence over application rules, including
an exact match. An unavailable target cannot silently fall back to another
route. RD, recursion ACLs, blocking and CNAME policy remain in effect. The
backend index separates cached and in-flight work by view and target. An
unchanged backend can reuse a still-valid cache entry across generations.

A forwarder zone has no synthetic apex SOA or NS. Child NS cuts and more
specific primary zones still apply. A CNAME whose target needs remote data
returns the local chain for the client to follow. Combined local and remote
CNAME completion remains open. See the pinned [authority
ordering](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3921-L3974)
and [forwarder fallback](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L3958-L3986).
The [paired comparison](EXIT.md#referral-and-permission-differences) records
the stricter Rust permission check and both child routing profiles.

## Delegated child lookups

Each resolver view can opt into one authoritative hop for a local cut.
For an unsigned loopback test, put these records in the primary zone
`lab.example.com.` in the authority manifest.

```json
[
  {"name":"child.lab.example.com.","type":"NS","value":"ns.child.lab.example.com.","ttl":60},
  {"name":"ns.child.lab.example.com.","type":"A","value":"127.0.0.19","ttl":60}
]
```

In the resolver configuration, the following view permits that peer.
The synthetic default and child must listen on their respective addresses.

```json
{
  "views": [{
    "clients": "127.0.0.1/32",
    "default": {"mode":"udp","address":"127.0.0.1:8854","validate":false},
    "delegations": [
      {"zone":"child.lab.example.com.","address":"127.0.0.19:53","validate":false}
    ]
  }]
}
```

- Restart to change the resolver configuration. Each binding counts towards
  the 64-route budget. Use one literal socket address per absolute, non-root
  child name per view. Optional `source` selects a local IP of the same family.
- RD and recursion permission are required. The most specific client view must
  bind the exact cut to an IP from an in-bailiwick NS target in the same parent
  snapshot. Missing bindings or mismatched glue retain the direct referral.
  UDP ANY stays truncated. The parent still answers DS at the cut.
- Blocking precedes child traffic. Only the configured socket receives the
  RD-clear lookup. The daemon requires an authoritative terminal response.
  Neither a forwarding rule nor the default resolver handles a child failure.
  A new parent generation separates cached answers and in-flight work, even
  if a previously removed binding becomes usable again.
- For a signed child set `validate` to true and supply `trust_anchor` as one
  DNSKEY RDATA string in presentation format (flags 256 or 257, protocol 3,
  algorithm number and Base64 public key). A validating default requires
  validating children. The local pin anchors the child independently of the
  public root. When the parent publishes DS, at least one key tag, algorithm
  and digest must match the pin before any lookup, including CD requests.
  Missing or mismatched trust with DS returns SERVFAIL. Unchecked answers
  cannot satisfy checked requests.

The [verification record](EXIT.md#referral-and-permission-differences) covers
one child authority and one active signing key. Additional delegations,
remote alias walks, multi-key rotation and signed denial proofs remain
outside this comparison. Removing the binding and restarting restores
direct referrals without changing the parent zone.

## Special zones

In the authority manifest, `"locally_served_zones": true` enables [101 built-in
zones and four negative suffixes](../../crates/tdns-authority/src/special.rs).
Use an empty `zones` array if no custom zones are needed. This is opt-in to
preserve existing Rust deployments. The pinned [special zone
manager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/SpecialZoneManager.cs#L36-L234)
uses local service by default in the original server.

The Rust dispatcher checks RD and recursion availability. An explicit non-root
zone takes precedence. Otherwise a matching special zone wins over a root
zone and a bare catch-all. A more specific forwarding policy may override a
built-in answer. The resolver can still apply its own special-use rules,
including loopback answers for localhost. The peer test uses
`router.home.arpa.` so the observed override involves a real upstream.

The four negative suffixes are `test.`, `invalid.`, `local.` and `onion.`.
DS at a built-in apex and DS under those four suffixes bypass the built-in
answer. Default SOA, NS and address or PTR TTLs are 900, 14400 and 3600
seconds respectively. Configurable SOA contact and TTLs, EDNS EXPIRE and
application precedence when an explicit non-root zone also exists still
need comparison.

## Test evidence and remaining work

| Case | Observation | Remaining work |
|---|---|---|
| Q011, Q025 | The [dispatcher counter](../../crates/tdnsd/src/authority.rs) observed zero resolver entries for local positive, negative and referral answers across both RD values and two recursion policies. An eligible external control entered once. The [daemon test](../../crates/tdnsd/tests/authority.rs) checked cold and warm lookup, local override, recovery with an empty cache and a held resolver worker. | [Q011 review](REPLAY.md#q011-review) covers cold, warm and local replies. The [Q025 paired check](EXIT.md#q025-admission) covers the held miss, warm answer and native UDP/TCP replies. |
| Q024, Q033 | [Daemon overlays](../../crates/tdnsd/tests/authority/forwarder_zone.rs) compare two overlapping views, both orders of application rules, identical reply bytes from different peers, a single local edit and a late old-route answer. Missing bindings rejected the candidate before durable replacement. The previous generation survived restart. | [Paired queries 41012–41015](REPLAY.md#client-and-peer-comparison) cover the native route. The [Q024 and Q033 comparison](EXIT.md#q024-and-q033-routing) covers both application orders and the native overrides. |
| S06-PUBLISH-001/002 | [Store tests](../../crates/tdns-authority/src/store.rs) exercise a pinned reader, exclusive writer, stale candidate, sync failure, abandoned staging file and restart. [Zone tests](../../crates/tdns-authority/tests/zone.rs) compare alias target, address, serial, catalogue collision and neighbouring membership changes. | [Q034 review](ZONES.md#q034-publication-and-ownership) includes live DNS, durable state and failed sync recovery. Power loss, live catalogue replication and transfer concurrency remain open. |
| S06-DELEG-001/002 | [Zone tests](../../crates/tdns-authority/tests/zone.rs) and [wire tests](../../crates/tdns-wire/tests/authority_wire.rs) cover opaque bytes, reload, unchanged NS referrals, glue, parent DS, child authority and independent unknown types. | [Q035 review](ZONES.md#q035-legacy-delegation) includes seven paired phases. AXFR, IXFR, signing and experimental interpretation remain outside this check. |
| S02-DECODE-001/002 | The [Q036 review](LIMITS.md#q036-bounded-decoding) covers eight original layouts, 22 work traces and 16 allocation cases. Both UDP and TCP rejected 20 invalid requests each, with no controller, authority, resolver or postprocessor calls. Each local and resolver control then succeeded. The committed zone survived reopening. | The work estimate can reject large valid inputs. The budget rejection used a reduced threshold in the wire test. Allocation limits apply to the measured fixtures. Repeat when the codec or limits change. |
| S03-EARLY-001/002 | The [Q037 review](LIMITS.md#q037-encrypted-listeners) covers actual early offers, stalled replies, stream resets, task counts, cancellation and reconnection. All 192 recovery cycles completed. Each listener drained to zero tasks. | Repeat with UPDATE in S07 and with sustained traffic in S15. The short runs time groups of 16 stalled streams, including both client and server. |
| S07-UPDATE-001 | An ordinary listener returns NOTIMP for an unsigned UPDATE. The [read-only control](../../crates/tdnsd/tests/authority.rs) compares committed bytes and answers before and after restart. | S07 still owns TSIG authentication, authorisation, transfer recovery and refresh scheduling (Q038–Q039). S10 owns key retention and recovery (Q041). |

Run from the repository root with locked dependencies available locally.

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
```

## Forwarding and transport reproduction

The two UDP orderings and both views were replayed twice. Controls used
distinct upstream sockets that return equal addresses. Swapping the peer
observations was rejected. The DoT replay also checked the selected source,
certificate name mismatch, CD and DO, the warm answer and fallback silence.
The signed daemon matrix in the resolver trial repeats the validation cases
over native DoT and DoH/2 targets with a competing exact application rule.
The original S05 assertions for source, transport, cold and warm traffic, AD,
CD, EDE, no-EDNS replies and peer counts apply to both route types.

```sh
# Use a test environment with loopback only and OpenSSL for disposable certificates.
python3 -B tools/reference/replay_authority_forwarding.py target/debug/tdnsd
cargo +1.99.1 test --locked --offline -p tdns-engine --test decode_ingress -- --ignored --exact q036_decode_peak_rss --nocapture
cargo +1.99.1 test --locked --offline -p tdns-transport --lib early_data
```

The early-data controls use ephemeral ticket stores. Each ALPN has five
connections covering an issuing handshake, accepted control, rejected offer,
normal resumption and fresh client. TLS tests use fixture-managed handshakes
and the production DNS stream handlers. QUIC tests observe transmission
before server acceptance and a rejected early stream. Quinn's resumption
check uses peer identity across a certificate rotation, with a fresh-client
control. DoQ and HTTP/3 each released 16 held requests on two disconnects
and another 15 at shutdown. A successful request preceded the final hold.
No early-data tickets are enabled in production.

## Q040 independent validation

Use a disposable Python environment with `dnspython[dnssec]==2.9.2`. The
local run used cryptography 51.0.1. The [fixture](../../tools/reference/independent_dnssec.py)
generates an ephemeral Ed25519 chain, checks the synthetic anchor and every
delegation, and compares with the reviewed S05 cases. Live runs choose one
validation time per run. Offline controls use a fixed clock.

```sh
python3 -B tools/reference/independent_dnssec.py
python3 -B tools/reference/independent_dnssec_controls.py
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
python3 -B tools/reference/independent_dnssec.py target/debug/tdnsd
python3 -B tools/reference/independent_dnssec.py target/debug/tdnsd --native-forwarder
```

Two runs matched the cold, warm, checking-disabled and checked-again assertions
in all three cases. Two native UDP forwarder runs reproduced these results
with a competing application rule and a verified fallback observer. With the leaf signature and DNSKEY held constant, the
matching and mismatching parent DS produced secure and bogus verdicts. Both
used eight peer queries, matching the reference. Authenticated absence of DS
produced an insecure verdict with nine peer requests versus seven in the
reference, preserving the [S05 difference](../s05/EXIT.md). Three independent
controls passed. Signed negative replies, rollover and optional kdig comparison
remain open. Keep the fixture-root build out of production.

## Q042 portable UDP

The [held-handler test](../../crates/tdns-transport/tests/admission.rs)
observes actual concurrent admission and same-source recovery. The separate
[loopback harness](../../tools/transport/measure_udp.py) launches a private
daemon, offers bounded bursts and matches responses by identity and answer.
Use an isolated loopback environment. Run the normal release binary.

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd
python3 -B tools/transport/measure_udp.py --self-test
python3 -B tools/transport/measure_udp.py target/release/tdnsd
```

| Sources | Offered | Held handlers admitted | Matching replies in each of three release runs |
|---|---|---|---|
| 1 | 15 / 16 / 17 | 15 / 16 / 16 | 15 / 16 / 16 |
| 9 | 127 / 128 / 129 | 127 / 128 / 128 | 127 / 128 / 129 |

Each release run matched 435 of 436 offers including two baseline and two
recovery queries. No incorrect, duplicate or unexpected replies were seen.
One reply in the 17-offer burst was missing at the 100 ms deadline. Free-running
handlers can finish before the last request arrives. The admission test holds
each handler, which explains how total replies can exceed the concurrency limit.
These are functional loopback observations. The physical NIC, sustained
throughput, CPU cost, loss attribution and batching remain unmeasured.
Keep portable sockets and defer AF_XDP pending the [S15 criteria](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration).
