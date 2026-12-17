# S05 resolver hot path and Knot comparison

17 December 2026. Candidate before this change: `935a0e9`. The three supplied
reviews read only part of the resolver and transport; their comparisons are leads, not
reference observations. This review covers the native `--resolver-config`
path and distinguishes the separate explicit-peer forwarding path.

## Corrections to the supplied reviews

| Claim | Current source and evidence |
| --- | --- |
| A poisoned diagnostics trace lock panics | `backend.rs::Connection::send` already uses `if let Ok(mut trace) = trace.lock()`. |
| Validated negative answers cannot be secure | `reply.rs::signed_negative_proof` and `Answer::new` admit complete checked SOA plus NSEC/NSEC3 proof. The paired [negative proof review](NEGATIVE-PROOF-REVIEW.md) checks client replies; peer-work differences keep Q040 open. RFC 8198 reuse across *other* names is a separate, unfinished capability. |
| Replies force RD | `reply.rs::render` copies the request RD bit; unit tests exercise both values. RA is set because this entry path offers recursion. |
| No multi-target forwarding | Native `Target` has one address. The separate `--forwarding-config` path supports multiple targets and has paired [multi-target evidence](RESOLVER-MULTI-TARGET.md). It does not supply an RTT-based shared selector to native routes. |
| QNAME minimization is unknown | Pinned Hickory 0.26.4 `RecursorOptions` defaults to `QNameMinimization::Strict`. Its UDP case randomization default is `false`; UDP binding uses an ephemeral source port when no fixed port is supplied. These are distinct mechanisms and need separate compatibility observations before policy changes. |
| Knot's lower TTL bound should be copied | [Knot's current cache documentation](https://www.knot-resolver.cz/documentation/latest/config-cache.html) says its 5-second lower bound can violate DNS standards. The pinned Technitium TTL behavior and DNSSEC proof lifetimes must govern any future clamp. |
| A full failure queue can spin on an empty order index | `pool.rs` mutates the map and order under one mutex; `remove_failure`, capacity eviction and publication maintain their correspondence. An empty index with a full map is not reachable through normal admission. Add a recovery branch if an observed invariant break or new mutation path appears. |
| `ScopedCache` would automatically solve native ECS and lock contention | The explicit-peer cache stores ECS scopes and has its own key and invalidation rules; the native pool stores checked/CD partitioned `Answer` objects and in-flight work. Moving it to `ScopedCache` is a behavior change and leaves worker admission and lock contention unmeasured. |
| `Busy` should return SERVFAIL/EDE 23 | Native `Service` intentionally drops this result. The pinned [admission comparison](RESOLVER-ADMISSION.md) includes saturated queues and retries. Changing the wire outcome requires a separate compatibility decision. |

[Knot's forwarding documentation](https://www.knot-resolver.cz/documentation/latest/config-forward.html)
does support selecting among several configured addresses based on performance.
Its persistent cache and RFC 8198 synthesis are useful comparison targets, but
do not establish compatibility requirements for this project's native routes.
[RFC 8198](https://www.rfc-editor.org/rfc/rfc8198.html) describes synthesis
from validated denial proofs; exact-query negative caching alone is not that.

## Narrow changes

1. `reply.rs` now allows a directly covered, validated AAAA RRset through the
   same signed stale path as A. The existing signature validity and stale
   window checks still apply; CNAME chains and negative proofs remain outside
   this path. A synthetic unit regression checks A and AAAA eligibility, AD,
   returned address and RRSIG, and bounded stale TTL. The original signed
   [initial reference](RESOLVER-SIGNED-STALE.md) tested A only. The later
   [AAAA capture and daemon replay](RESOLVER-SIGNED-STALE.md#signed-aaaa-stale-refresh-17-december-2026)
   matched twelve client replies across three schedules in each of two
   independent runs. Independent review remains outstanding.
2. `pool.rs` now uses `limits.failure_secs` for failed stale refreshes, as it
   already does for failed cold lookups. The default remains 10 seconds, which
   is the interval in the pinned signed-stale observation. A unit regression
   exercises nondefault one- and 25-second intervals. The later original
   15-second capture and daemon replay matched the failed-refresh TTL; the
   differing configuration bounds remain a potential deviation.

The [subsequent separation](RESOLVER-SIGNED-STALE.md#separate-stale-retry-interval-17-december-2026)
introduced `stale_retry_secs` for failed refreshes while `failure_secs` still
governs cold failures. The native stale setting accepts 10–300 seconds;
301–900 seconds remains a deliberate standards-oriented difference from the
original setter. The earlier one- and 25-second test described above records
the historical candidate, not the current configuration.

The two cases are `S05-STALE-001` and `S05-STALE-002` under Q027. Their
pending dispositions are recorded in the [compatibility register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
and [adjudication queue](COMPATIBILITY-ADJUDICATION.md). Neither unit test
is an independent DNSSEC validation or an original-server comparison.

The subsequent [15-second original capture and daemon replay](RESOLVER-SIGNED-STALE.md#nondefault-failed-refresh-interval-17-december-2026)
now measures the nondefault retry interval. Both bogus-refresh schedules
returned the retained signed answer with TTL 15 after failure, matching the
native daemon. The original rejected a 5-second setting before query, while
the Rust configuration accepts it. The later AAAA capture also matched the
daemon's client replies. Q027 remains open for the configuration-bound
decision, measured backend peer-work differences and independent review.

## Server-comparison proposal assessed against this repository

The supplied comparison describes other DNS servers but expressly did not
inspect this code. Its architecture and performance claims are not measured
against `tdnsd`. The following dispositions use the current code and plan:

| Proposal | Current state and disposition |
| --- | --- |
| Immutable authority snapshots and separate control plane | `tdns-authority::Store` already publishes `Arc<Snapshot>` behind a short `RwLock`; `tdnsd` separates authority dispatch from storage. `arc-swap` is a possible measured optimization, not a prerequisite. S09 owns the management interface. |
| Per-core `SO_REUSEPORT` workers and a shared sharded cache | `tdns-resolver::Pool` uses a bounded semaphore and mutex. No matched throughput, tail-latency, or contention result identifies this as the bottleneck; changing admission and cache ownership now would disturb S05 evidence. |
| Finished-wire packet cache | The existing caches partition by view, ECS, validation, route and request context. A packet cache would need an exact key, TTL and signature ageing, EDE/flag rewriting and invalidation proof before it could bypass these stages. No insertion is justified by the supplied comparison. |
| Trait middleware, Lua or Wasm core | The architecture requires explicit ordered DNS decisions and narrow adapters. A generic middleware chain or scripting runtime has no demonstrated missing behavior here; S12 governs app extensibility. |
| dnsdist-style front end | Ingress admission, client policy and forwarding already have separate components and S05/S06 comparisons. A new process or layer needs a specific failing route, rate-limit or health-check case. |
| Unbound-style validation, NSEC, stale, minimization and work limits | Hickory validation and minimization, project-owned negative/stale caches and bounded workers already cover parts of this. Cross-name RFC 8198 synthesis and validation peer-work parity remain open. The nondefault stale retry is now measured above. |
| Pluggable file, SQLite and remote zone backends | S06 has immutable zone snapshots and a durable publisher. No second backend or required contract is evidenced; S09/S13 storage decisions should precede a new trait. |
| Fuzzing and conformance | Workspace lint forbids unsafe code; bounded mutation regressions exist for `tdns-wire`. An [isolated datagram fuzz target](../s02/WIRE-ROBUSTNESS-FOLLOWUP.md) now supports bounded local runs. Sustained fuzzing and comparative conformance remain S15 work; no coverage claim follows from the supplied comparison. |

The concrete implementation from this review is the nondefault stale retry
and AAAA captures, frozen offline checks and matched daemon replay. It changes no
production Rust dependency or architecture. Performance and safety proposals
remain candidates until a workload or failing case identifies a specific
change.

## Deferred until the governing evidence exists

- Raising Hickory's 64-entry name-server/validation caches, sharing checked
  and CD clients, sharding `Pool`, changing FIFO eviction, storing patchable
  wire replies, enabling prefetch, or persisting cache state requires a
  controlled latency/memory/hit-rate workload and any affected peer-work
  comparison (Q040, Q042). The response cache remains project-owned and
  bounded; no performance gain is claimed here.
- `doh_client.rs` currently creates and closes an authenticated TLS/HTTP
  connection for each request. HTTP/2 pooling would require an owned driver,
  stream admission, key partition by trust and source, cancellation, GOAWAY
  recovery and a measured latency/connection baseline. The HTTP/1.1 and HTTP/2
  parity in [DoH evidence](RESOLVER-DOH.md) must survive any such change.
  Content-Length preallocation and typed errors are separate smaller changes;
  no allocation or failure-classification baseline supports them yet.
- Adding native multi-address failover and RTT selection changes route schema,
  DNSSEC trust partition, peer ordering and failure traffic. The separate
  explicit-peer implementation provides behavioral reference points. Capture
  matched native route failures before choosing an algorithm.
- Adding TTL minimum/maximum or negative TTL caps changes observable answers
  and proof lifetimes. RFC 8198 synthesis needs a separately reviewed denial
  proof and zone/cut lifetime model. Do not equate exact negative caching with
  synthesis.
- Changing case randomization, per-name minimization switches, or upstream
  source-port selection changes observed peer queries. Record pinned behavior
  and interoperability outcomes before selecting policy.

This is a candidate review, not S05 acceptance. The broad integrated rerun
at `188c501` predates these two edits, so a current candidate rerun is still
needed before the slice can advance.

## Candidate verification

Code and test commit: `67ddf8c3b7604d2235a864b7da62a6c3f24bdd09`,
based on `935a0e9`; the code commit worktree was clean before this evidence
update. `rustc +1.99.1 --version` reported
`rustc 1.99.1 (58cf8f9c3 2026-10-13)`. `Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`.
The frozen signed-stale reference SHA-256 remained
`653101f7f26b012959c000a06492f40f5c61d68a24366f7b6e00993c0a24d9c4`;
the daemon replay script SHA-256 was
`1ca3b153d6379cc8acf3c45f722118c18389aed45370d87ce9f1fb989da28a91`.

| Command | Observed result |
| --- | --- |
| `cargo +1.99.1 fmt --all -- --check` | Passed. |
| `cargo +1.99.1 build --workspace --locked` | Passed. |
| `cargo +1.99.1 test --workspace --locked` | Passed; specialist tests marked ignored by the suite were not run. |
| `cargo +1.99.1 clippy --workspace --all-targets --locked -- -D warnings` | Passed. |
| `cargo +1.99.1 test -p tdns-resolver --features dnscrypt --locked` and matching all-target Clippy | Passed; 33 resolver unit tests passed with the feature. |
| `python3 -B tools/reference/verify_evidence.py` | Passed 204 evidence tests and both new register/adjudication rows; grants no approval. |
| `python3 -B tools/check_api_plan.py` | Passed 287 plan pairs; upstream/client source comparisons were not requested. |
| Two independent `unshare --user --map-root-user --net` processes running `replay_daemon_dnssec.py` against fixture-roots `tdnsd` and the pinned resolver spike | Both exited zero. Each matched 33 client paths and the existing signed A stale schedules; 20 peer counts matched and 13 differed as previously recorded. Each emitted 16 signed-stale phase lines. The synthetic TLS peers printed close-notify EOF messages; these did not fail the replay. |
| `python3 -B tools/decision-coverage/dnscrypt.py --freshness` | Initially rejected both stale source-input digests after the resolver change. After a full `--release` capture and separate disposable `--release --check`, it passed. The 57 protocol and 18 admin site maps and event digests did not change; only source and linked admin executable digests changed. No MC/DC credit was added. |

The two new unit regressions passed on the default and optional resolver
feature builds. They do not measure original AAAA behavior, a nondefault
original retry schedule, or daemon AAAA stale behavior. Q027 therefore remains
open, and this result does not advance S07.

The later [current-candidate integration rerun](INTEGRATION-2026-12-17-B93C94E.md)
uses original AAAA and 15-second retry captures and two daemon replays for
each. Its CI and focused Q043 checks passed. This historical unit-test
limitation is now resolved for those measured schedules; Q027 and merged
S05/S06 acceptance remain open for the independent decisions listed there.
