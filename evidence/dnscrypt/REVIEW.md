# DNSCrypt extension review, 17 December 2026

**Release held.** The functional checks below cover the optional Linux transport in [60fcb21](https://github.com/arthurianresolve/technitiumdns-rs/commit/60fcb2163d701228196b74655dd45264b1e889dc). This is a Rust-only extension. No Technitium API contract, migration slice or live configuration changes status here. Follow the [case register and reproduction commands](../../technitiumdns-rs/Technitium-Rust-DNSCrypt.md#verification-plan).

## Functional results

Linux x86_64, Rust 1.99.1, Go 1.27.5, Python 3.12.16 and Node 24.24.0. The locked default workspace passed 245 tests. The DNSCrypt workspace passed 248. Each had 11 ignored development probes. Both Clippy runs used all targets and denied warnings. Formatting, API plan consistency, evidence replay and the locked advisory scan passed. The API check excluded upstream drift. Only the private-root tests enabled fixture roots.

| Case | Independent input and required result | Observation |
|---|---|---|
| S03-DC-001 to 003 | Published protocol packet, altered and expired records, overlapping keys, replay and fixed storage bounds | Protocol tests passed. The 8,193rd distinct nonce evicted the oldest, and the key cache retained 512 entries. No claim about replay after restart. |
| S03-DC-004, Q021 | Independently signed large answer via AdGuard client and server. Require retained question and ID, empty TC over encrypted UDP, then AD, all 48 distinct A records and RRSIG over encrypted TCP | Passed in all eight combinations twice. The Rust packet test separately compared encrypted length with the request budget. |
| S03-DC-005 | dnscrypt-proxy 2.1.8 using default or forced TCP to tdnsd with dnsdist 1.9.16 or Unbound 1.26.2 upstream | Four combinations returned 192.0.2.9 twice. |
| S04-DC-001, S05-DC-001 | Invalid stamp, conflicting route and failed certificate discovery | Rust tests passed for atomic import and provider-only discovery. |
| S05-DC-002, Q031 | AdGuard client and server, IPv4 and IPv6, XChaCha20 and XSalsa20 upstream, UDP and TCP ingress and encrypted upstream retry | Two passes with explicit source and serial assertions. See the separate namespace check below. |
| S05-DC-002, Q033 | Go signs an Ed25519 root and A set, then changes one address after signing. The two views use different validation policies. The first is queried again after the second. | Two fresh runs of 256 responses and 96 ordered peer observations each. Both families, both suites and direct UDP or forced TCP retry passed. |
| S09-DC-001 | No access file, invalid permissions and role pairs, wrong host or origin, invalid credentials, read, denied write, rejected and successful reload | Two daemon passes. Only public schedule fields, stamp and reload permission were returned. Audit contained the role and outcome. Node ran the shipped script against a DOM substitute, including confirmation, status errors and clearing old data. No visual browser sign-off. |
| S14-DC-001 | Publish 1, reject malformed replacement, overlap 1+2, withdraw 1, restart with 2, expire 2, restore 1 | Two passes. DNS TXT discovery and management state agreed. The real expiry timer removed the last entry. Discovery timed out until recovery. The Rust clock-step test covered signed boundaries, forward pruning and rollback without reviving retired entries. |

The signed driver compared successful and bogus replies over UDP and TCP, including cached replies and UDP checking-disabled controls. Checked bogus queries returned SERVFAIL with no AD or answers, EDE 6 with EDNS and no OPT without EDNS. A CD query could return altered data without AD. The next checked query still failed. The validating view set AD on valid DO queries. The other view never asserted AD. The observer checked source, protocol, owner, type, CD, DO and the complete ordered upstream sequence. A valid DNSKEY response and a successful lookup at each peer serve as positive controls. No production trust anchor or DNS service was used.

### Q031 namespace replay

The [implementation run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49944258989/job/153939845735) is the source of the Q031 verdict. Require two successful DNSCrypt peer replays in the final step. The local workspace denied netlink access, so local controls exercised available and absent sources separately. The workflow uses a disposable Linux network namespace to add, remove and restore documentation addresses. Each family has a pinned source route and an automatic control. Expect SERVFAIL with no upstream application query while the pinned address is absent, successful automatic queries throughout and restored UDP and TCP sources after re-addition. This tests live binding on new exchanges. It does not cover the future Technitium settings API or physical interfaces.

## S15-DC-001 transport measurements

The [24 per-process samples](benchmark.jsonl) cover three rotated passes on a shared Linux x86_64 environment reporting AMD EPYC 9V74. Each row is a new process with a fresh identity. The direct driver uses AdGuardTeam/dnscrypt v0.0.3 with UDP discovery even when the data leg uses TCP. Each direct cold query rediscovers the certificate. Warm queries reuse key material. The proxy uses its own session with caching off and a local plaintext UDP driver. Its link column describes the encrypted leg to tdnsd. The client checked ID, result code and 192.0.2.9. The servers used a local zone, static data or a spoof rule. These are transport measurements with different server internals.

Times are microseconds for successful responses. Columns show the median of three per-run statistics, except total losses and maximum resident high-water mark. CPU is process time across the sample from Linux clock ticks. Proxy rows show tdnsd resource use, with separate proxy counters in the JSON. Direct phases per pass were 40 cold, 500 warm, 800 at four workers, 800 at eight, 256 at 32 and 150 sequential recovery requests. Proxy samples omit cold. Each exchange had a 300 ms deadline. Pooled loss denominators are 2,400, 2,400 and 768.

| Server | Link | Cold p50 | Warm p50/p95/p99 | 8 workers QPS | Lost at 4/8/32 | Recovery p95 | CPU ms | Peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| dnsdist | tcp | 500 | 158/268/408 | 23020 | 0/0/0 | 270 | 310 | 17048 |
| dnsdist | udp | 439 | 100/220/366 | 18751 | 0/0/0 | 143 | 130 | 16688 |
| proxy-tdnsd | tcp | n/a | 262/537/1238 | 17889 | 0/0/13 | 297 | 150 | 7088 |
| proxy-tdnsd | udp | n/a | 170/363/723 | 21832 | 0/0/22 | 380 | 70 | 7096 |
| tdnsd | tcp | 479 | 82/197/301 | 27467 | 0/0/54 | 120 | 100 | 7104 |
| tdnsd | udp | 552 | 61/135/253 | 52345 | 0/0/48 | 84 | 50 | 7044 |
| unbound | tcp | 422 | 68/214/290 | 35466 | 0/0/0 | 130 | 60 | 8816 |
| unbound | udp | 376 | 45/151/294 | 71499 | 0/0/0 | 137 | 20 | 8776 |

All cold, warm and recovery windows had zero losses. The [pre-change direct samples](before.jsonl) had 53 TCP failures at eight workers and 583 at 32. After one scheduler yield and a bounded drain of completed tasks before refusing a full peer, the corresponding counts were 0 and 54. This change affects the shared TCP accept loop. The live-slot regression verifies refusal while a slot is held and subsequent reuse. Limits remained 16 per IP and 128 total. UDP still lost 48 of 768 burst requests. No evidence here identifies a need to shard the replay cache.

The first exploratory dnsdist TCP run failed during direct TCP certificate discovery. The comparison uses the same UDP discovery path for all three servers. Fresh discovery over TCP against dnsdist is outside these results. The proxy chain and AdGuard-to-tdnsd TCP discovery are separate checks.

**Open performance decision.** No dedicated host, agreed operating load or matched internal listener limits were available for all products. Repeat the [release protocol](../../technitiumdns-rs/Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks) with fixed CPU allocation, mixed names and cache states, sustained load, queue and allocation observations and an agreed loss and recovery budget. The burst results cannot support an unrestricted capacity claim.

## Decision evidence

[DC-TRACE-1](decisions.json) records 29 condition toggles across 14 protocol decisions and six across three management decisions. Each section identifies the compiler, test binary, observer, inputs and event digest. The [observer](../../tools/decision-coverage/dnscrypt.py) wraps exact source expressions in temporary copies, preserving short circuit order. It executes one named test per binary with one test thread. Each row starts with a neutral case followed by one toggle per operand in order. A suffix such as @2 selects the second evaluation in that case. T and F are observed, a hyphen is a short-circuited operand, and the trailing value is the decision result. The driver checks the ordered prefix, length, outcome, expected path and application assertions. Negative observer controls reject missing and reordered operands, a changed outcome and an incomplete test. Replay compares the compiler, source and event digests and case paths. Temporary paths may change binary hashes.

| Cases | What stays fixed when a later operand is skipped |
|---|---|
| prefix, interval, size | The 123-byte prefix test retains DNSC. The empty interval retains a non-reserved magic. A partial record is below the eight-entry cap. |
| binding, header | Changing ID preserves the question. A 60-byte frame still carries the complete fixed header. Other variants change only the indicated bytes. |
| bundle | The zero prefix and PQResume variants are mutually exclusive. Both preserve the signed interval and resolver key. The long interval preserves the key. Each of these and the mismatched secret is the first record, so the prior-entry set is empty. The collision case uses the second record. |
| collision | Two signed entries share only magic, only public key or only suite and serial. The valid comparison uses distinct values. |
| select, admission | The second suite comparison uses the same certificate and time. The short packet uses the same valid instant and magic. |
| role, authorization, permission | Distinct tokens cannot match both roles. Duplicating the reader header leaves the first token valid. The read and denied write both use the reader. |
| suite, retry, active, retirement, replay | Single Boolean observations. The replay case repeats the admitted packet. The TC case preserves ID and question. |

**Release MC/DC remains unmeasured.** These are candidate independence pairs in instrumented release-profile tests. Independent review of skipped-input proofs and mapping to the shipped configuration remains open. Do not combine the two binaries into a coverage percentage. Outstanding sites include stamp and public-key checks, cache eviction and retention, timed session refresh and fallback, error propagation, admission and reload dispatch, access-file and HTTP validation, and shared policy, cache and DNSSEC decisions. Keep timed or state-dependent skipped operands unresolved. Complete the critical inventory and apply the [release review rule](../../technitiumdns-rs/Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks) before acceptance.
