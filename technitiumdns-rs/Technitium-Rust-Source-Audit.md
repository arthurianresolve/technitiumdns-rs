# Technitium DNS Server source audit for the Rust port

The **original audit** covers the snapshots pinned on 15 December 2026. The comparative source index dates from 19 December. Supplements cover [Pi-hole releases](#pi-hole-stable-release-supplement--20-december-2026) on 20 December and [OxiDNS](#oxidns-source-supplement--22-december-2026) and [EtchDNS](#etchdns-source-supplement--22-december-2026) on 22 December. The [Xray-core supplement](#xray-core-source-supplement--23-december-2026) follows on 23 December. The [architecture plan](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) tracks implementation and acceptance. The [comparative matrix](Technitium-Comparative-Matrix.md) contains feature comparisons and improvement recommendations.

## 1. Scope and provenance

| Repository | Pinned default-branch commit | Tracked files | Byte-verified | Main language files / physical lines |
|---|---|---:|---:|---:|
| [DnsServer](https://github.com/TechnitiumSoftware/DnsServer/tree/9c16176002f17d88a255180d2668169411dc39e7) | 9c16176002f17d88a255180d2668169411dc39e7 | 380 | 380 | 193 C# / 92,491 |
| [TechnitiumLibrary](https://github.com/TechnitiumSoftware/TechnitiumLibrary/tree/e977ca5c56e0eda080b17fcd6eb4291c108be7db) | e977ca5c56e0eda080b17fcd6eb4291c108be7db | 196 | 196 | 176 C# / 49,708 |
| [Hickory DNS](https://github.com/hickory-dns/hickory-dns/tree/cf46406b24eea0c056d1689e73117c09d01edb80) | cf46406b24eea0c056d1689e73117c09d01edb80 | 539 | 537 | 372 Rust / 139,424 |
| Total | | **1,115** | **1,113** | |

The two Technitium repositories contain 369 C# files and 142,199 physical C# lines, including comments, blank lines and generated files. These counts do not estimate implementation effort. DnsServerCore accounts for 114 C# files and 70,912 lines. The Apps subprojects account for 50 C# files and 17,097 lines. DnsServerCore targets .NET 10 and declares version 15.6.2. TechnitiumLibrary.Net declares version 15.2.1. The repositories were fetched independently. The server project references local DLL artifacts without identifying a library Git commit. The later [S00 build and assembly review](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) established the source and loaded-assembly pairing used by the reference harness. The pairing of published DLL packages remains unverified.

At the audit date, Hickory's main branch declared version 0.27.0-alpha.1, MSRV 1.88, edition 2021 and MIT OR Apache-2.0 licensing. The latest GitHub release then was [v0.26.4](https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.4), published 24 November 2026. Six release source files or manifests were spot-checked, including the recursor and record type. The full Hickory ledger covers the pinned main-branch commit. Both Technitium repositories identify GPL-3.0 licensing, and principal source headers allow version 3 or later. The [S00 licence inventory](../evidence/s00/licenses.json) and later dependency reviews supply separate evidence for the Rust build. Legal clearance of the port and its dependencies remains outside this audit.

### Audit method and limits

- GitHub repository metadata and recursive Git trees were read through the GitHub connector. None of the three trees reported truncation.
- All 1,115 tracked paths at the pinned revisions were fetched and inventoried. Recomputing Git blob SHA-1 from the recovered bytes matched 1,113 tree entries, including all 576 Technitium files. Two Hickory fixtures, `crates/proto/tests/test-data/rfc4034-2.3.key` and `rfc4034-5.4.key`, returned 191 and 192 bytes through file retrieval although their expected blobs are 130 bytes. Direct blob retrieval also failed to recover the expected bytes. The byte-verification claim excludes these two paths.
- All 1,078 hash-verified text files received whole-file line scanning and classification. C#, Rust, JavaScript and project or Cargo manifests also received automated lexical analysis. The 35 hash-verified binary assets were inventoried without code inspection. Selected regions of 32 files were read directly. The [file ledger](Technitium-Rust-File-Audit.tsv) distinguishes these review depths.
- The lexical extractor records declarations, imports and token indicators where supported. It can miss declarations or count comments and strings. Its output is neither a compiler AST nor a call graph, data-flow proof or vulnerability scan. Each port disposition is a proposal.
- API registrations and the upstream supported-RFC list were extracted separately. Their presence does not establish endpoint behavior or standards conformance.
- This original static audit did not build sources, run suites, review CVEs or benchmark code. Subsequent build, replay and implementation results belong to the [slice evidence](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates).

## 1A. Comparative DNS implementations

The index below pins the source snapshots selected on 19 December 2026. It covers each project's role and the files inspected for the comparison. The [comparative matrix](Technitium-Comparative-Matrix.md) holds the feature-level findings and recommendations. “BLIND9” in the original request is interpreted as BIND 9.

| Product | Pinned source and inspected files | Role at this snapshot |
|---|---|---|
| BIND 9 | [9e83bfb](https://github.com/isc-projects/bind9/tree/9e83bfb09a11aea51eb66212809548f5c0a7fb0d) · [README](https://github.com/isc-projects/bind9/blob/9e83bfb09a11aea51eb66212809548f5c0a7fb0d/README.md) · [views](https://github.com/isc-projects/bind9/blob/9e83bfb09a11aea51eb66212809548f5c0a7fb0d/doc/arm/reference.rst#L6744-L6765) | `named` can serve authoritative data, recurse and forward in one server. |
| NLnet Labs NSD | [7aa0fa7](https://github.com/NLnetLabs/nsd/tree/7aa0fa79b24e800d8044fab38e35aa349269fe07) · [README](https://github.com/NLnetLabs/nsd/blob/7aa0fa79b24e800d8044fab38e35aa349269fe07/README.md) · [transfer daemon](https://github.com/NLnetLabs/nsd/blob/7aa0fa79b24e800d8044fab38e35aa349269fe07/xfrd.c#L1167-L1210) | Authoritative name server with secondary transfer handling. |
| NLnet Labs Unbound | [590098f](https://github.com/NLnetLabs/unbound/tree/590098ff82767b2216e1c267ec100aa4f5772830) · [README](https://github.com/NLnetLabs/unbound/blob/590098ff82767b2216e1c267ec100aa4f5772830/README.md) · [query mesh](https://github.com/NLnetLabs/unbound/blob/590098ff82767b2216e1c267ec100aa4f5772830/services/mesh.c#L465-L495) | Validating, recursive, caching resolver. |
| PowerDNS Authoritative | [3c04673](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns) · [zone API](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/docs/http-api/zone.rst#L132-L183) | Authoritative server in the PowerDNS monorepo. |
| PowerDNS Recursor | [3c04673](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns/recursordist) · [cache](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/recursordist/recursor_cache.cc#L321-L375) | Recursive resolver in the same repository. |
| PowerDNS dnsdist | [3c04673](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns/dnsdistdist) · [README](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/dnsdistdist/README.md) · [backend checks](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/dnsdistdist/docs/guides/downstreams.rst#L75-L101) | DNS traffic distributor and proxy. |
| CoreDNS | [88909a5](https://github.com/coredns/coredns/tree/88909a5c95b4d43d50d2cd13cc6117158286cf3a) · [README](https://github.com/coredns/coredns/blob/88909a5c95b4d43d50d2cd13cc6117158286cf3a/README.md) · [forward plugin](https://github.com/coredns/coredns/blob/88909a5c95b4d43d50d2cd13cc6117158286cf3a/plugin/forward/README.md#L92-L98) | DNS server and forwarder assembled from plugins. |
| AdGuard Home | [88eee12](https://github.com/AdguardTeam/AdGuardHome/tree/88eee124514adcaf7d4515f61125977edc8a2bdd) · [README](https://github.com/AdguardTeam/AdGuardHome/blob/88eee124514adcaf7d4515f61125977edc8a2bdd/README.md) · [filtering API](https://github.com/AdguardTeam/AdGuardHome/blob/88eee124514adcaf7d4515f61125977edc8a2bdd/openapi/openapi.yaml#L683-L715) | DNS filtering server with management API and UI. |
| Pi-hole FTL | [2a0fcb7](https://github.com/pi-hole/FTL/tree/2a0fcb7421d84d065f4501eb226d2775d3767011) · [README](https://github.com/pi-hole/FTL/blob/2a0fcb7421d84d065f4501eb226d2775d3767011/README.md) · [query API](https://github.com/pi-hole/FTL/blob/2a0fcb7421d84d065f4501eb226d2775d3767011/src/api/docs/content/specs/queries.yaml#L189-L236) | Pi-hole's dnsmasq-based DNS runtime, statistics and API. |
| dnsmasq | [cf08eee](https://github.com/imp/dnsmasq/tree/cf08eeee12b0f76a1259736c7795bfae82e08d2c) · [manual](https://github.com/imp/dnsmasq/blob/cf08eeee12b0f76a1259736c7795bfae82e08d2c/man/dnsmasq.8) · [leases](https://github.com/imp/dnsmasq/blob/cf08eeee12b0f76a1259736c7795bfae82e08d2c/src/lease.c#L556-L612) | DNS cache and forwarder with local authority, DHCP and TFTP support. |
| Knot DNS | [7e5ed9d](https://github.com/CZ-NIC/knot/tree/7e5ed9de7be5a74515e08a7715acc5bc29fa5beb) · [introduction](https://github.com/CZ-NIC/knot/blob/7e5ed9de7be5a74515e08a7715acc5bc29fa5beb/doc/introduction.rst) · [zone transactions](https://github.com/CZ-NIC/knot/blob/7e5ed9de7be5a74515e08a7715acc5bc29fa5beb/doc/man_knotc.rst#L266-L286) | Authoritative name server. |
| Knot Resolver | [11d7c72](https://github.com/CZ-NIC/knot-resolver/tree/11d7c72794a534b0169a20834b65aedf63326ef7) · [manager architecture](https://github.com/CZ-NIC/knot-resolver/blob/11d7c72794a534b0169a20834b65aedf63326ef7/ARCHITECTURE.md) · [cache storage](https://github.com/CZ-NIC/knot-resolver/blob/11d7c72794a534b0169a20834b65aedf63326ef7/lib/cache/README.rst#L28-L46) | Recursive resolver with modules and a configuration manager. |

These twelve products come from ten repositories. The three PowerDNS products share one commit. The Pi-hole row covers FTL only. The dnsmasq row uses the `imp/dnsmasq` GitHub mirror, whose relationship to current upstream release packaging was not checked. These comparative sources were sampled without a full file ledger, byte verification, build, runtime trial or security review. Their roles do not establish feature parity with Technitium.

### OxiDNS source supplement — 22 December 2026

[OxiDNS main at `c9daa98`](https://github.com/svenshi/oxidns/tree/c9daa98df0c7e82a8077446d2e883634eea1cd74), following the `v1.7.1` tag at `acc6155`, was inspected selectively for [UDP destination-aware replies](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/src/infra/network/udp_socket/mod.rs), [domain-set indexing](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/src/core/rule_matcher/domain.rs), and [warm-cache benchmark validation](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/benchmarks/run_publishable_compare.py). The repository declares GPL-3.0-or-later licensing. OxiDNS is a policy-oriented DNS server with a configurable plugin pipeline. This supplement is a selected-file review and does not add OxiDNS to the byte-verified inventory above. [OxiDNS comparison](Technitium-Comparative-Matrix.md#oxidns-supplement)

The Rust implementation at `17e82a9` added [Linux UDP destination handling](../crates/tdns-transport/src/udp_destination.rs), an [immutable forwarding index](../crates/tdns-policy/src/forwarding/index.rs) and a [warm-cache peer counter](../tools/perf/check_warm_cache.py). The [Q045 runtime comparison](../evidence/s03/WILDCARD-UDP.md) records the pinned server’s link-local bind failure and the resulting reply source. [Q033](../evidence/s05/FORWARDING-INDEX.md) requires integrated rule, peer and cache comparisons. The [warm-cache trial](../evidence/s15/WARM-CACHE-PEER.md) measured positive and negative reads separately on the Rust daemon.

### EtchDNS source supplement — 22 December 2026

[EtchDNS at `eba1f57`](https://github.com/DNSCrypt/EtchDNS/tree/eba1f57f4be875387703a071334fd3e0c36c2e97) informed the review of [cache eviction](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/cache.rs), [failure history](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/failure_cache.rs), [question keys](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/dns_key.rs) and [downstream DoH caching](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/doh.rs). This selected-file review leaves the original byte-verified inventory unchanged.

The [Rust implementation](Technitium-Comparative-Matrix.md#etchdns-forwarding-comparison) added two options, SIEVE eviction and per-question backoff. Eligible mixed-case unsigned A queries to multiple targets share work automatically. Downstream DoH retains `Cache-Control: no-store`. The [trials](../evidence/s05/ETCHDNS-FORWARDING.md) measured Rust configurations and pinned Technitium. EtchDNS supplied design ideas only.

### Xray-core source supplement — 23 December 2026

At [`cb0b20e`](https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349), the [QUIC nameserver](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/nameserver_quic.go#L241-L309) reuses an active connection and opens a stream for each exchange. The [cache controller](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/cache_controller.go#L53-L112) schedules periodic cleanup and accounts for the stale window when collecting expired entries. This selected-file review leaves the original audit totals unchanged.

Rust uses [view-specific DoQ connections](../crates/tdns-transport/src/doq_client.rs) on the explicit forwarding path and [bounded reclamation on admission](../crates/tdns-resolver/src/pool.rs) on the native path. The [compatibility trials](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md) used pinned Technitium. The [performance comparisons](../evidence/s15/doq-cache-qualification/README.md) measured Rust configurations. Xray-core supplied design ideas only.

### Pi-hole stable-release supplement — 20 December 2026

The latest stable releases checked on 20 December 2026 are Core 6.7, FTL 6.9.1 and Web 6.6.2. The original index above remains the 19 December FTL-only snapshot. This supplement expands Pi-hole coverage to its three components; it adds no files to the original byte-verified ledger or source totals.

| Component | Release and immutable source | Inspected responsibility |
|---|---|---|
| Core | [6.7](https://github.com/pi-hole/pi-hole/releases/tag/v6.7) · [`f961c0b`](https://github.com/pi-hole/pi-hole/tree/f961c0b318cbfdb2e3e628e2f60c35952a915968) · [Gravity publisher lock](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/gravity.sh#L1198) · [publication reconciliation](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/advanced/Templates/gravity_resync.sql#L15) | Installation and administration scripts, list refresh, preservation of concurrent group/client/list edits, and empty-download fallback. |
| FTL | [6.9.1](https://github.com/pi-hole/FTL/releases/tag/v6.9.1) · [`c7990ff`](https://github.com/pi-hole/FTL/tree/c7990ff1a8668670d64315e00875e6111fb554fa) · [query API](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/api/docs/content/specs/queries.yaml#L178) · [configuration flags](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/api/config.c#L578) · [privacy at persistence](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/database/query-table.c#L2451) · [memory pressure](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/gc.c#L456) · [DNSSEC selector](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/dnsmasq/crypto.c#L446) | DNS filtering and dnsmasq integration, query history, attribution, configuration, privacy, and conditional DNSSEC capabilities. The release includes bundled dnsmasq 2.93+73. |
| Web | [6.6.2](https://github.com/pi-hole/web/releases/tag/v6.6.2) · [`4680a25`](https://github.com/pi-hole/web/tree/4680a252bcc1a7be4eb3de66069e8dac3eccc2f3) · [administration and groups](https://github.com/pi-hole/web/blob/4680a252bcc1a7be4eb3de66069e8dac3eccc2f3/README.md#L150) | Operator interface to the FTL API, including group management. Web functionality does not establish a separate DNS transport or verifier capability. |

Release metadata and these tagged source paths were inspected; no Pi-hole build, installed-binary trial, interoperability run or common performance benchmark was executed. The inspected source and API cover history, client/group management, DHCP and backup/restore while the corresponding Rust S08, S09 and S11 work remains planned. This supports operational recommendations for individual tasks in the [matrix](Technitium-Comparative-Matrix.md#filtering-and-operations), rather than a general resolver or security ranking.

Core 6.7 supplies concrete list-publication ideas for the S09 rerun of Q022. FTL 6.9.1 supplies attribution and bounded-history ideas for Q028, and operator metadata for Q029. These are future verification inputs. They neither replace the pinned Technitium oracle nor extend earlier slice acceptance. Rust's retain-last-valid feed behavior remains supported by its own S04 evidence.

The FTL DNSSEC selector has no algorithm 18 or 19 implementation. Ed448 (16) is present behind the Nettle 3.6 build gate; package capability and independent valid/invalid signature results remain unmeasured. Persistent query history is distinct from a persistent DNS answer cache. Keep web TLS, DNS transport and DNSSEC verdicts separate.

### Runtime patch supplement — 20 December 2026

The original Hickory ledger above remains an audit of its pinned development
snapshot. The earlier runtime candidate `fc8a9ac` instead uses release `0.26.4` with
two project-maintained patch sets, both based on upstream
[`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`](https://github.com/hickory-dns/hickory-dns/tree/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa).
The workspace manifests and lockfile identify their consumers. Candidate
`63f278f` retains these same vendored patch sets; the later dual-signature
reply-admission correction is project-owned code in
[`crates/tdns-resolver/src/reply.rs`](../crates/tdns-resolver/src/reply.rs).
Its [candidate record](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md) and
[decision scope](Technitium-Rust-Decision-Coverage.md#reply-admission-and-dual-signature-scope)
remain separate from the historical upstream audit.

The later `db8a27e` network patch authenticates a non-root DNSKEY RRset
with a configured named anchor before seeking parent DS records. The
[patch notes](../vendor/hickory-net/PATCHES.md) retain both corrections and
the standalone test-support boundary. Its [KSK-anchored route](../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md),
[signed parent-DS adapter controls](../evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md)
and [live BIND parent-DS scenarios](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md)
are separate evidence at their recorded builds. Runtime `e2b7d5e` retains
these changes. The [later BIND reproduction](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#ipv6-encrypted-forwarding-and-pinned-bind-reproduction) pins the measured build. Independent review remains open.

| Local source | Change and retained provenance | Verification boundary |
|---|---|---|
| [`vendor/hickory-proto`](../vendor/hickory-proto/PATCHES.md) | Algorithm-18 parsing, advertisement, DNSKEY decoding and ML-DSA-44 verification using locked RustCrypto `ml-dsa` 0.1.3; upstream MIT/Apache-2.0 notices retained | Candidate adapter and daemon checks, [PowerDNS/BIND vectors](../evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md) and [BIND signed-zone wire](../evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md) pass; KSK-anchored and signed parent-DS BIND routes are recorded above; the [PowerDNS Authoritative replay](../evidence/s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md) adds live algorithm-18 signing and served-zone interoperability after this snapshot; Rust signing and release qualification remain open; the [MTL candidate](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md) adds independent vectors and response integration after this snapshot |
| [`vendor/hickory-net`](../vendor/hickory-net/PATCHES.md) | Shared DNSKEY RRset validation and named trust-anchor/parent-DS selection corrections, affecting classical and algorithm-18 chains; upstream MIT/Apache-2.0 notices retained | The [26-workload candidate replay](../evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md) covers DNSKEY/leaf expiry and denial outcomes. The later named-anchor red/green controls and live BIND routes above cover the second correction. Broader integration, independent review and compatibility disposition remain open |
| [`vendor/hickory-resolver`](../vendor/hickory-resolver/PATCHES.md) | Later 0.26.4 patch exposing per-view advertised-PQ policy hooks | [Policy cases](Technitium-Rust-PQ-DNSSEC.md#optional-advertised-pq-policy) cover forwarding, iteration and encrypted routes. Integrated replay and independent review remain open. |

The [workspace patches](../Cargo.toml) now select all three vendored packages.
The 1,115-file ledger describes the original audited snapshots. Project-owned changes remain in
[critical decision scope](Technitium-Rust-Decision-Coverage.md#project-owned-vendored-changes);
unchanged upstream implementation stays outside the project-owned denominator.

The subsequent network patch at `b1b459e` uses the authenticated CNAME target for signed denial. Later patches reuse [authenticated DS signals within a request](../evidence/s05/PQ-DNSSEC-DS-SIGNAL-999407E.md) and [authenticated DNSKEY responses within a reply](../evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md). The [PowerDNS Recursor comparison](../evidence/s05/PQ-DNSSEC-POWERDNS-RECURSOR.md) records the pre-fix failure and the corrected NSEC and NSEC3 outcomes. At `647fc959`, the project patch also limits cached DNSSEC verdicts to received RRset and selected-signature lifetimes and rechecks wall-clock validity on reuse. The [paired lifetime record](../evidence/s05/denial-corpus-647fc959/README.md) shows the before/after TTL and zero-lifetime controls. The subsequent [exact-expiration replay](../evidence/s05/denial-corpus-8564f04e/README.md) reproduced and corrected the fresh denial failure. The [integrated replay](../evidence/README.md#current-runtime-qualification) passed after both corrections. The [outage replay](../evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) withheld cached denials and stale addresses at exact expiry. The [pinned lifetime and outage comparison](../evidence/s05/signed-original-90402015/README.md) records different behavior at equality. Technitium served fresh denials twice at TTL 60, while Rust returned TTL zero and refetched. The DS and DNSKEY controls used different eviction conditions. Independent review remains open.

### MTL runtime supplement — 21 December 2026

Runtime `e55fb8f` adds algorithm-19 draft-07 verification in the project-owned
Hickory patches. It uses RustCrypto ML-DSA-44 and cSHAKE128, resolver-owned
bounded ladder caches, response-wide ladder selection and complete proof
serving. The [candidate record](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md)
links independent VeriSign vectors, OpenSSL/PyCryptodome DNS wire fixtures,
the response-order before/after regression and two passing 42-workload daemon
runs at `cd5aa23`, with unchanged earlier outcomes. The same source has two
55-scenario advertised-PQ policy runs across five routes, including hybrid
DoT and ECS. Source-bound operational replays include the full vendored runtime.
The [live fork comparison](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-verisign-fork-comparison) now covers MTL-LDNS signing, NSD serving and independent Rust and Unbound validation. At `72ac421`, the [native reply renderer](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) preserves complete cached proofs and deduplicates identical authenticated ladders on output. The integrated daemon at `68700e9` repeated [ZSK rollover](../evidence/s05/pq-dnssec-mtl-rollover-68700e9.json) and [KSK and parent-DS changes](../evidence/s05/pq-dnssec-mtl-ksk-68700e9.json). Rust authoritative signing and key lifecycle remain S10 work.

The [MTL fork replay at `a7330b6f`](../evidence/s05/pq-dnssec-mtl-forks-a7330b6.json) verified 60 direct and 24 downstream replies. The [42 algorithm workloads and 55 policy scenarios](../evidence/s05/PQ-DNSSEC-REFRESH-EFBA5055.md) each passed twice at `efba5055`. The [S05 handoff](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) tracks remaining comparisons, MC/DC and independent review.

## 2. Source-to-port findings

The links below point to immutable revisions. Findings describe inspected code, while the recommendations and impact statements are design proposals.

### A01. The server is a coupled orchestration layer, not a pure resolver

**Evidence:** [DnsServer.cs (constructor/configuration)](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L309-L652), [request dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2769-L2983), [recursive orchestration](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L5094). One source file owns configuration, listener lifecycle, transport processing, rate controls, app hooks, query dispatch, recursive coalescing, prefetch and timeout behavior. The library's `DnsClient.cs` implements actual iterative resolution and validation; see [resolver entry and DNSSEC methods](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs#L380).

**Design implication:** Split orchestration, transport, policy, authority, resolution, cache and persistence. Preserve observable precedence, not C# class topology.

**Verification:** trace every ingress protocol through malformed/unsigned/signed/opcode paths; instrument decision trace in baseline and candidate.

### A02. Query processing order is a compatibility contract

**Evidence:** `ProcessRequestAsync` runs request-controller apps, handles parse/name validity, checks TSIG, handles EDNS version on the unsigned branch, dispatches and runs postprocessors. `ProcessQueryAsync` dispatches opcode; standard queries consult authoritative resolution before recursion permission/referral/recursive fallback. `ProcessAuthoritativeQueryAsync` handles CNAME, ANAME/ALIAS, NS, FWD and APP outcomes ([source](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3838-L3993)). Recursive path evaluates allow/block first; then resolves using cache/upstream; then checks CNAME cloaking when not allowed ([source](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L4861)).

**Design implication:** A generic early blocklist middleware is not equivalent. Implement explicit bounded phases and typed authoritative outcomes. Preserve where policy is invoked, app exceptions are handled and TSIG response signature is applied.

**Verification:** Compare local authority plus a blocked domain, RD off, referral, APP/FWD, allowed CNAME target, blocked CNAME target, app postprocessor/drop, signed and unsigned EDNS, UDP ANY, and zone transfer.

### A03. Advanced group routing is implemented in first-party plugins

**Evidence:** [AdvancedBlockingApp](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L290-L355) derives a group from listener metadata or longest matching source IP prefix. Its group config and multiple list types are handled later in the file; [block/allow callbacks](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L564-L715). [AdvancedForwardingApp](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L217) performs longest prefix matching, resolves group-specific forwarding rules, avoids wildcard forwarding of locally served zones, sets a shadow ECS group network, and returns private FWD records.

**Design implication:** Provide these modules natively in the first useful home-network release. Preserve independent blocking and forwarding group maps, listeners, rule specificity and JSON import. Distinguish internal group identity from public ECS.

**Verification:** overlapping CIDR, IPv6, listener precedence, multiple forwarding groups with different upstream answers, local zones, regex/list exceptions, refresh failures and the fate of preceding rules, and no cross-group result leakage.

### A04. Wire representations differ, including an actual numeric conflict

**Evidence:** [Technitium record codes](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecord.cs#L105-L129) define NXNAME=128, ANAME=65280, FWD=65281, APP=65282, CHILD_NS=65283, PARENT_NS=65284, ALIAS=65357. [Hickory main](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/proto/src/rr/record_type.rs#L265-L309) maps ANAME to 65305 and uses Unknown for unrecognized values. [v0.26.4](https://github.com/hickory-dns/hickory-dns/blob/v0.26.4/crates/proto/src/rr/record_type.rs#L265-L310) has the same 65305 code. [Hickory EDNS](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/proto/src/rr/rdata/opt.rs#L357-L556) has typed ECS and unknown-option handling, but exact Technitium option semantics need tests. Technitium's [DnsDatagram codec](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsDatagram.cs#L205) implements wire, stream and TSIG handling.

**Design implication:** Do not translate records by enum name alone. Use an owned record model or a tightly wrapped Hickory RecordType with exact opaque bytes. Private routing metadata must not escape onto external wire except where explicitly supported.

**Verification:** byte-exact private record round trips, RFC3597 unknown payloads, compression, RDATA length bounds, IDNA/case behavior, EDNS/EDE and signed messages.

### A05. Recursion, authoritative data and cache are tightly linked

**Evidence:** [ResolverDnsCache.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ResolverDnsCache.cs#L44-L233) integrates local authority, conditional forwarding, cached delegations and cache writes. [CacheZoneManager.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L105-L176) persists cache. [DnsServer.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4862-L5094) queries cache, coalesces in-flight resolutions, uses a resolver work pool and stale response fallback; [GetResolverQueryKey](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5937-L5944) uses the question and effective ECS. Hickory's [ResponseCache](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/src/cache.rs#L27-L114) accepts Query and time on insert/get; the recursor includes NS and response caches.

**Design implication:** A full Hickory recursor must not silently bypass Technitium's cache/local-authority contract. The adapter must establish view and validation isolation, underlying cache visibility and stale semantics. The upstream deliberately uses shadow ECS. Its task key alone does not establish a vulnerability.

**Verification:** referral cuts, local delegation, concurrency, persistent warm restart, expiry/stale, prefetch, failure caching, CD/DO, negative trust anchors, ECS and upstream changes.

### A06. Recursive DNSSEC validation and authoritative signing are different systems

**Evidence:** [DnsClient.cs validation and sanitization](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs#L2842-L3973) checks signatures, DNSKEY, DS and denial of existence. [PrimaryZone.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/PrimaryZone.cs#L1042-L1844) implements key generation, activation, rollover, retirement and RRset signing. DNSSEC key subclasses are under `DnsServerCore/Dns/Dnssec/`.

**Design implication:** Reuse verifier and cryptographic primitives only with equivalent algorithm/denial/validation semantics; separately implement signing/key lifecycle state machine. Rust memory safety is not DNSSEC correctness.

**Verification:** root trust bootstrap, forged referral rejection, signed/unsigned/bogus/insecure, NSEC/NSEC3 wildcard and opt-out, time and algorithm rollover, backup sign-state round trip.

### A07. Authority is a multi-zone-type product

**Evidence:** [AuthZoneInfo.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/AuthZoneInfo.cs#L34-L43) distinguishes primary, secondary, stub, forwarder, secondary forwarder, catalog and secondary catalog zones. AuthZoneManager and specialized zone classes are separate files. [DomainTree](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Trees/DomainTree.cs#L26) extends TechnitiumLibrary.ByteTree. `ProcessUpdateQueryAsync`, `ProcessNotifyQueryAsync`, `ProcessZoneTransferQueryAsync` are dedicated handlers.

**Design implication:** Own a suffix/zone tree and typed record metadata, transfer/update and secondary lifecycle. Use Hickory server as an implementation reference/conformance peer, not the default server engine. An ordinary authoritative store does not represent every zone type or transfer contract.

**Verification:** delegations, wildcard/empty non-terminal, zone access, serial arithmetic, NOTIFY, AXFR/IXFR/TSIG, updates/prerequisites, DNSSEC and catalog membership.

### A08. Legacy binary state is extensive and versioned

**Evidence:** The inspected writers use these markers and versions.

| Artifact | Magic/version at snapshot | Source |
|---|---|---|
| dns.config | DC/7; reader accepts 1–7 | [reader](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L652-L670), [writer](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L1226-L1233) |
| webservice.config | WC/4 | [DnsWebService.cs:595](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L595-L605) |
| auth.config | AS/4 | [AuthManager.cs:809](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Auth/AuthManager.cs#L809-L810) |
| cluster.config | CL/1 | [ClusterManager.cs:390](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L390-L391) |
| zone | DZ/4 | [AuthZoneManager.cs:587](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L587-L588) |
| cache | CZ/1 | [CacheZoneManager.cs:166](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L166-L167) |
| DHCP scope | SC/10 | [Scope.cs:1605](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/Scope.cs#L1605-L1606) |
| log.config | LS/2 | [LogManager.cs:373](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/LogManager.cs#L373-L374) |

Additional resources include allowed/blocked/blocklist data, application data, certificates, root hints/anchors, stats, and backup archives; see [DnsWebService backup operations](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L649-L885). Nested zone/record/user structures have independent serialization. 

**Design implication:** Treat legacy decoding as a separate hostile-input parser, not the runtime storage model. Never modify originals; report unsupported fields/versions explicitly. Defer byte-for-byte export until a proven roundtrip contract.

**Verification:** synthetic fixtures for each reader branch; truncated/count overflow, old versions, keys/certs, archive path confinement, rollback and power-failure injection; exact legacy export if claimed.

### A09. API compatibility is a protocol, not a UI clone

**Evidence:** [DnsWebService.cs registrations](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L2090-L2262): 142 GET-and-POST, 3 POST-only, and 1 fallback registration in the extracted ledger. The individual WebService*Api classes implement endpoints. [User.cs:293](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Auth/User.cs#L293-L294) uses PBKDF2-SHA256 with stored salt/iterations. AuthManager, LDAP, token/session and permissions files are separate; project references OIDC and LDAP packages.

**Design implication:** Separate compatibility HTTP adapter and internal typed management commands. Retain routes, parameter encoding, permissions, status/JSON conventions, pagination and upload/download contract where in scope. Use a distinct Rust-port UI. Existing PBKDF2 hashes require migration verification and session invalidation strategy, not blind password resets.

**Verification:** each concrete endpoint success/error/permissions; invalid token and 2FA path; LDAP/OIDC boundaries; backup and restore; redaction of secrets; evaluate protections for legacy mutations via GET as an explicit compatibility policy.

### A10. CLR apps cannot simply be loaded into a native Rust process

**Evidence:** [Application assembly loader](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Applications/DnsApplicationAssemblyLoadContext.cs#L83-L123) loads .NET assemblies. [Application manager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Applications/DnsApplicationManager.cs#L183-L207) sorts request controllers, authoritative handlers, blocking handlers, query loggers and postprocessors by app preference. Interfaces under ApplicationCommon additionally cover APP records and query-log retrieval.

**Design implication:** First-party modules compile into the Rust process; external native plugins are not an ABI goal. For extension parity, versioned WASM component or isolated .NET worker with bounded RPC, subject to explicit approval and security review. Preserve hook order and failure behavior; give external runtime limited capabilities.

**Verification:** ordered mixed hooks, deadlines, cancellation, reentrancy, ABI mismatch, trap/crash, app config migration, telemetry backpressure.

### A11. Cluster follows a primary and secondary contract

**Evidence:** [ClusterManager.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L506-L885) has cluster creation, join, node changes, configuration transfer. Other methods handle heartbeat, catalog zone record updates, notification, config synchronization and promotion ([sync](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1609-L1770), [promotion](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1942)).

**Design implication:** Native primary/secondary replication with explicit version/generation, authenticated trust, staged sync/validation and deliberate failover. Do not select Raft merely because clustering exists. Mixed C#/Rust clustering is a separate acceptance target.

**Verification:** cross-version node join, certificate mismatch, partial sync, lost heartbeat, promotion, split-brain prevention test, catalog sync, restore and rollback. No production cluster until these pass.

### A12. DHCPv4 is a separately stateful subsystem

**Evidence:** [DhcpServer.cs](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/DhcpServer.cs#L327-L606) handles Discover, Request, Decline, Release and Inform; creates/removes DNS records in the integrated authoritative server. Scope, lease, message and DHCP option files are separate.

**Design implication:** Separate module and state machine with atomically persisted lease state and an idempotent DNS update interface. Do not expose DHCP on real LAN until intentionally selected.

**Verification:** offer/ack/nak renewal, rebinding, relay, reservations, exhaustion, options, expiry, DNS A/PTR update, reboot and duplicate lease protection.

### A13. Library scope can be narrowed without losing DNS functionality

**Evidence:** [DnsServerCore.csproj](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsServerCore.csproj#L24-L54) references library base, ByteTree, IO, Net, OTP. App/project manifests additionally reference Firewall and Mail. [TechnitiumLibrary.Net.csproj](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj) depends on base and IO and BouncyCastle. BitTorrent, the Tor controller, UPnP and the standalone custom cryptography project are not direct project references found in server manifests.

**Design implication:** No default port of unrelated projects. Check transitive/dynamic dependencies and code references, including Tor-via-SOCKS transport, before excluding functionality. Do not reimplement cryptographic algorithms or arbitrary framework helpers.

**Verification:** manifest/dependency graph and app/feature coverage before scope closure.

### A14. Hickory is a reusable substrate, not a product drop-in

**Evidence:** [Hickory workspace main](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/Cargo.toml#L1-L40) defines four principal crates: proto, net, resolver, server; [resolver manifest](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/Cargo.toml#L25-L41) exposes recursion through a feature of the resolver crate. [Recursor](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/src/recursor/mod.rs#L68-L171) provides a configurable recursor and validating response cache. [Network features](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/net/Cargo.toml#L23-L36) expose TLS, HTTPS, QUIC, H3 and DNSSEC. The test corpus includes conformance and integration suites; no suite was run.

**Design implication:** The audit recommended a v0.26.4 spike with controlled features and local adapters. The later [resolver spike](../evidence/s05/RESOLVER-SPIKE.md) and [backend decision](../evidence/s05/RESOLVER-BACKEND-DECISION.md) record the tested choice. Cache identity and recursor hooks still require Technitium-specific checks.

**Verification:** The [resolver spike](../evidence/s05/RESOLVER-SPIKE.md) compared controlled zone and wire cases. Recheck affected cases when the adapter or upstream version changes.

## 3. Audit deliverables

- [File audit](Technitium-Rust-File-Audit.tsv) records one row for each of the 1,115 tracked paths in the three original audit repositories. It includes commit, blob, byte and line counts, review depth, proposed slice, lexical signals and immutable source URL. The source signals are heuristics.
- [API route inventory](Technitium-Rust-API-Route-Inventory.tsv) records 146 registrations, including the fallback. Route presence does not establish an API contract.
- [RFC inventory](Technitium-Rust-RFC-Inventory.tsv) records 82 upstream-listed RFC and draft entries across DNS and DHCP. Applicability, supersession and conformance require separate review.
- [Architecture and slice plan](Technitium-Rust-Architecture.md) records the implementation decisions and acceptance gates derived from the audit.

## 4. Decision and follow-up

The original audit recommended explicit protocol and policy contracts followed by selective Hickory adaptation. The later [resolver spike](../evidence/s05/RESOLVER-SPIKE.md) tested that direction, and the [backend decision](../evidence/s05/RESOLVER-BACKEND-DECISION.md) records the current choice. The [slice plan](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) tracks completed and reopened verification work. This source inventory alone supports no performance or conformance claim.
