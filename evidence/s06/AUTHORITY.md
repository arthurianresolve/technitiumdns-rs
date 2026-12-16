# Native authority and transport checks

16 December 2026. **S06 in progress** on the Rust 1.99.1 workspace. This record
covers the first implementation against the [revision 0.10 cases](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md).
The [S05 acceptance boundary](../s05/EXIT.md) remains in place. No new
Technitium captures or MC/DC independence pairs were measured for this change.

## Operator contract

Use the [README example](../../README.md) with a DNS listener. Authority is off
unless explicitly configured. The same dispatcher handles every listener.
Authority is global across clients. Recursion eligibility controls RA and
fallback for names outside all served zones. Restrict listener reachability
appropriately for the data in the manifest.

| Arguments | Startup and reload |
|---|---|
| `--authority-config FILE` | Read a static manifest at startup without a state directory. |
| `--authority-config FILE --authority-state DIR` | Recover state, validate FILE and publish before announcing readiness. SIGHUP rereads FILE on a blocking worker. Replace FILE atomically outside DIR. |
| `--authority-state DIR` | Require an existing committed generation. Recover it without consulting the candidate file. |

Use SIGHUP only with both flags. The daemon registers its reload handler only
in that mode. Shutdown joins a publication already in progress. Use a private
local directory on a filesystem supporting file locks, atomic rename and
directory sync. A single daemon locks DIR. The writer stages and syncs a
complete file, renames it to `authority.json`, syncs DIR and then switches
readers. Queries already in flight may finish on the previous snapshot.
Pending files are ignored on restart. A validation failure leaves the live and
persisted generation unchanged. If directory sync fails after rename, the
durable outcome is uncertain. Live reads stay on the old snapshot until sync
succeeds. Restart reads the complete final file present on disk.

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

- Use absolute ASCII DNS names and a 32-bit serial. The loader supplies apex NS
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
  40000 and 50000 bytes. Local alias chasing stops after 16 links. A loop or
  longer chain returns SERVFAIL. An external target ends at the CNAME.

## Test evidence and remaining work

| Case | Observation | Remaining work |
|---|---|---|
| Q011, Q025 | The [dispatcher counter](../../crates/tdnsd/src/authority.rs) observed zero resolver entries for local positive, negative and referral answers across both RD values and two recursion policies. An eligible external control entered once. The [daemon test](../../crates/tdnsd/tests/authority.rs) checked cold and warm lookup, local override, recovery with an empty cache and a held resolver worker. | Separately capture reference parity, Q024 configuration transitions and Q033 forwarding zones. |
| S06-PUBLISH-001/002 | [Store tests](../../crates/tdns-authority/src/store.rs) exercise a pinned reader, exclusive writer, stale candidate, sync failure, abandoned staging file and restart. [Zone tests](../../crates/tdns-authority/tests/zone.rs) compare alias target, address, serial, catalogue collision and neighbouring membership changes. | Timed validation cancellation, interruption at every persistence boundary, live catalogue replication and transfer concurrency. |
| S06-DELEG-001/002 | [Zone tests](../../crates/tdns-authority/tests/zone.rs) and [wire tests](../../crates/tdns-wire/tests/authority_wire.rs) cover opaque bytes, reload, unchanged NS referrals, glue, parent DS, child authority and independent unknown types. | AXFR, IXFR, signing and any experimental interpretation. |
| S02-DECODE-001/002 | The [decoder](../../crates/tdns-wire/src/datagram.rs) checks minimum section sizes before allocation, limits frames to 65535 bytes and uses one section pass including empty opaque records. Hickory bounds expanded names to 255 bytes. Tests vary the compression budget and check exact consumption. | The 4194304 pointer-work budget is a conservative upper bound. Large valid payloads with many apparent pointer spans may be rejected. Measure heap and dispatch across the full transport corpus. |
| S03-EARLY-001/002 | [TLS tests](../../crates/tdns-transport/src/tls.rs) check all four ALPN policies, a positive early-data control, a resumed offer rejected with the production policy and a stalled write. The [DoT listener test](../../crates/tdns-transport/tests/encrypted.rs) reuses the sole permit after timeout. | Live offers per transport, cancellation under sustained load, CPU and peak/settled memory. |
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
```

Two runs matched the cold, warm, checking-disabled and checked-again assertions
in all three cases. With the leaf signature and DNSKEY held constant, the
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
