# Technitium DNS Server source audit for the Rust port

[Audit rerun](#audit-rerun--29-december-2026) · [Peer comparisons](#1a-comparative-dns-implementations) · [Hickory patches](#1b-hickory-in-the-rust-daemon) · [Findings A01–A14](#2-source-to-port-findings) · [Inventories](#3-audit-deliverables)

The **15 December 2026 audit** traces how Technitium handles DNS requests and stores state. A local answer, an application hook or a forwarding rule can change whether the resolver runs at all. The Rust [request engine contract](Technitium-Rust-Architecture.md#3-request-engine-contract) specifies the order to preserve.

## 1. Scope and provenance

### Audit rerun — 29 December 2026

**All 1,115 files matched the pinned Git trees.** Both Technitium default branches still pointed to the audited commits. [Hickory main](#hickory-upstream-changes--29-december-2026) had advanced by 67 commits.

| Repository | Audited commit | Tracked files | Matches 15 Dec | Matches 29 Dec | Source files | Physical lines |
|---|---|---:|---:|---:|---:|---:|
| DnsServer | [`9c16176`](https://github.com/TechnitiumSoftware/DnsServer/tree/9c16176002f17d88a255180d2668169411dc39e7) | 380 | 380 | 380 | 193 C# | 92,491 |
| TechnitiumLibrary | [`e977ca5`](https://github.com/TechnitiumSoftware/TechnitiumLibrary/tree/e977ca5c56e0eda080b17fcd6eb4291c108be7db) | 196 | 196 | 196 | 176 C# | 49,708 |
| Hickory DNS | [`cf46406`](https://github.com/hickory-dns/hickory-dns/tree/cf46406b24eea0c056d1689e73117c09d01edb80) | 539 | 537 | 539 | 372 Rust | 139,424 |
| **Total** | | **1,115** | **1,113** | **1,115** | **741** | **281,623** |

Line counts include comments, blank lines and generated code. Of the 142,199 C# lines, 70,912 are in `DnsServerCore` and 17,097 in `Apps`.

**Reference build.** DnsServerCore 15.6.2 targets .NET 10 and loads local DLLs. Its project file does not pin a TechnitiumLibrary commit. The [S00 build review](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) verified the assemblies built from the two commits above, including TechnitiumLibrary.Net 15.2.1. The pairing in published packages remains unverified.

**Hickory.** The file audit covers the development snapshot (`0.27.0-alpha.1`). The original review sampled only six files from release `0.26.4`, the base for the [runtime patches](#1b-hickory-in-the-rust-daemon).

**Licensing.** The principal Technitium source headers permit GPL version 3 or later. Hickory offers MIT or Apache-2.0. The [S00 licence inventory](../evidence/s00/licenses.json) records the build dependencies separately.

### Audit method and limits

The rerun compared the [original ledger](Technitium-Rust-File-Audit.tsv) with the complete path and blob lists from `git ls-tree -r` at each pin. It read raw objects with `git cat-file --batch`, checked their sizes and recomputed each Git blob ID.

The two Hickory fixtures below originally returned 191 and 192 bytes respectively. Both Git objects are 130 bytes and match the ledger. The original `MISMATCH` entries preserve the first retrieval result.

| Recovered fixture | Verified Git blob ID |
|---|---|
| [`rfc4034-2.3.key`](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/proto/tests/test-data/rfc4034-2.3.key) | `5e10422a448858073b78ced35c4081b2bfccec83` |
| [`rfc4034-5.4.key`](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/proto/tests/test-data/rfc4034-5.4.key) | `4b417cee187149e1c3c91e1204a1d24dbfa833f6` |

Line counts matched for all 1,078 text files. The rerun found the recorded names at all 1,983 type and 8,964 method or function locations. This checks the original lexical scan for consistency. It cannot detect declarations the scan missed.

The eight [legacy headers](#a08-legacy-files-carry-independent-versions), 146 [API registrations](#a09-management-api-methods-and-authentication) and 82 [standards entries](#3-audit-deliverables) matched their sources. These static checks do not establish runtime parity, conformance or performance.

## 1A. Comparative DNS implementations

**29 December 2026 review.** Ten of 17 default branches differed from the last recorded pins. Of 46 unique peer source citations in the [previous audit](https://github.com/arthurianresolve/technitiumdns-rs/blob/a286832d02ca7eb02c30614787ef08220d3d475e/technitiumdns-rs/Technitium-Rust-Source-Audit.md#1a-comparative-dns-implementations) and [matrix](https://github.com/arthurianresolve/technitiumdns-rs/blob/a286832d02ca7eb02c30614787ef08220d3d475e/technitiumdns-rs/Technitium-Comparative-Matrix.md), 36 pointed to unchanged files and eight more retained the cited text. The other two changes affected EtchDNS subnet keys and Numa padding.

The review compared source and existing trial records. It did not run peer binaries or benchmarks. The [comparative matrix](Technitium-Comparative-Matrix.md) records the effects on individual tasks. Technitium remains the compatibility reference.

### Sources selected on 19 December 2026

The three PowerDNS products share a repository. The dnsmasq pin identifies the `imp/dnsmasq` mirror. Its correspondence to upstream release packages remains unverified.

| Product | Original pin | Focus of the source review | 29 Dec pin |
|---|---|---|---|
| BIND 9 | [`9e83bfb`](https://github.com/isc-projects/bind9/tree/9e83bfb09a11aea51eb66212809548f5c0a7fb0d) | Source and destination address matching in [views](https://github.com/isc-projects/bind9/blob/9e83bfb09a11aea51eb66212809548f5c0a7fb0d/doc/arm/reference.rst#L6744-L6765) | [`09492c2`](https://github.com/isc-projects/bind9/tree/09492c2c1678c3e1a92645e60e009544abf210f9) |
| NLnet Labs NSD | [`7aa0fa7`](https://github.com/NLnetLabs/nsd/tree/7aa0fa79b24e800d8044fab38e35aa349269fe07) | [Transfer retry timing](https://github.com/NLnetLabs/nsd/blob/7aa0fa79b24e800d8044fab38e35aa349269fe07/xfrd.c#L1167-L1212) near zone expiry | Unchanged |
| NLnet Labs Unbound | [`590098f`](https://github.com/NLnetLabs/unbound/tree/590098ff82767b2216e1c267ec100aa4f5772830) | [Per-client waiting limits](https://github.com/NLnetLabs/unbound/blob/590098ff82767b2216e1c267ec100aa4f5772830/services/mesh.c#L483-L501) on recursive queries | [`3736976`](https://github.com/NLnetLabs/unbound/tree/37369766a07654237f76767db25a3bf213565a40) |
| PowerDNS Authoritative | [`3c04673`](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns) | [Record set changes](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/docs/http-api/zone.rst#L132-L183) through the zone API | [`f707d0d`](https://github.com/PowerDNS/pdns/tree/f707d0d41e0f3b3e89a72ea217218fb2f0931a86) |
| PowerDNS Recursor | [`3c04673`](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns/recursordist) | [ECS prefix lookup](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/recursordist/recursor_cache.cc#L321-L375) and expired index entries | [`f707d0d`](https://github.com/PowerDNS/pdns/tree/f707d0d41e0f3b3e89a72ea217218fb2f0931a86) |
| PowerDNS dnsdist | [`3c04673`](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db/pdns/dnsdistdist) | [Lazy health checks](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/dnsdistdist/docs/guides/downstreams.rst#L75-L101) and backend recovery | [`f707d0d`](https://github.com/PowerDNS/pdns/tree/f707d0d41e0f3b3e89a72ea217218fb2f0931a86) |
| CoreDNS | [`88909a5`](https://github.com/coredns/coredns/tree/88909a5c95b4d43d50d2cd13cc6117158286cf3a) | [Connection reuse](https://github.com/coredns/coredns/blob/88909a5c95b4d43d50d2cd13cc6117158286cf3a/plugin/forward/README.md#L88-L98) in the forward plugin | [`bbd6506`](https://github.com/coredns/coredns/tree/bbd6506ef75ac10bdf44eedd01b68471675dfb7a) |
| AdGuard Home | [`88eee12`](https://github.com/AdguardTeam/AdGuardHome/tree/88eee124514adcaf7d4515f61125977edc8a2bdd) | [Filtering decisions](https://github.com/AdguardTeam/AdGuardHome/blob/88eee124514adcaf7d4515f61125977edc8a2bdd/openapi/openapi.yaml#L683-L715) by client and query type | [`64f8e12`](https://github.com/AdguardTeam/AdGuardHome/tree/64f8e12bf760f6cf1b76fad80db00b63e72d7a87) |
| Pi-hole FTL | [`2a0fcb7`](https://github.com/pi-hole/FTL/tree/2a0fcb7421d84d065f4501eb226d2775d3767011) | [Query history](https://github.com/pi-hole/FTL/blob/2a0fcb7421d84d065f4501eb226d2775d3767011/src/api/docs/content/specs/queries.yaml#L189-L236) in the FTL API | [`c7990ff`](https://github.com/pi-hole/FTL/tree/c7990ff1a8668670d64315e00875e6111fb554fa) |
| dnsmasq | [`cf08eee`](https://github.com/imp/dnsmasq/tree/cf08eeee12b0f76a1259736c7795bfae82e08d2c) | [DNS updates](https://github.com/imp/dnsmasq/blob/cf08eeee12b0f76a1259736c7795bfae82e08d2c/src/lease.c#L556-L612) when DHCP leases change | Unchanged |
| Knot DNS | [`7e5ed9d`](https://github.com/CZ-NIC/knot/tree/7e5ed9de7be5a74515e08a7715acc5bc29fa5beb) | [Zone transactions](https://github.com/CZ-NIC/knot/blob/7e5ed9de7be5a74515e08a7715acc5bc29fa5beb/doc/man_knotc.rst#L266-L286) through `knotc` | [`ecd8df7`](https://github.com/CZ-NIC/knot/tree/ecd8df7f629e92f85a877027e7e429c114a30f4b) |
| Knot Resolver | [`11d7c72`](https://github.com/CZ-NIC/knot-resolver/tree/11d7c72794a534b0169a20834b65aedf63326ef7) | [Configuration management](https://github.com/CZ-NIC/knot-resolver/blob/11d7c72794a534b0169a20834b65aedf63326ef7/ARCHITECTURE.md#L17-L41) and [persistent cache storage](https://github.com/CZ-NIC/knot-resolver/blob/11d7c72794a534b0169a20834b65aedf63326ef7/lib/cache/README.rst#L28-L46) | Unchanged |

[BIND views](https://github.com/isc-projects/bind9/blob/09492c2c1678c3e1a92645e60e009544abf210f9/doc/arm/reference.rst#L6908-L6927) use the first match. [PowerDNS experimental views](https://github.com/PowerDNS/pdns/blob/f707d0d41e0f3b3e89a72ea217218fb2f0931a86/docs/views.rst#L100-L123) can use ECS and fall back to a zone without a variant. [Rust](../crates/tdns-authority/src/zone.rs#L579-L598) selects the longest destination prefix, then the longest client prefix. A matched view never falls back to default authority. See [Q048](Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions).

### Additional test sources

- **Numa** supplied examples for [HTTP/2 pooling](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/forward.rs#L261-L269), [UDP size limits](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/fuzz/fuzz_targets/serialize_budget.rs#L19-L83) and [query diagnosis](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/api.rs#L413-L505) at `1b4e367`. The [padding](https://github.com/razvandimescu/numa/blob/a02928df8723dc06eb92a889274139607daffca7/src/wire.rs#L197-L240) and [TLS group](https://github.com/razvandimescu/numa/blob/b3d2e3c1d38fcff844bc2660e037a5752fa1ab5a/src/tls.rs#L58-L64) comparisons use separate revisions, `a02928d` and `b3d2e3c` respectively. [Version 0.26.0](https://github.com/razvandimescu/numa/blob/4c572aefce1bd3e74bf5c0237d42dd1ef01e7d0c/src/forward.rs#L850-L859) still calls the wire helper. On [main at `fc56948`](https://github.com/razvandimescu/numa/blob/fc56948a9e9f0e9c7f546c166fce4e555f78428c/src/forward.rs#L848-L865), the forwarder pads EDNS queries over DoT, DoH and ODoH to 128-byte boundaries.
- **TelltaleDNS** at `590beb2` compares [filter explanations](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/explain/tests.rs#L195-L252) with the actual pipeline and tests [configuration changes](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/simulate/tests.rs#L355-L390). [Version 0.14.0](https://github.com/paimonsoror/telltaledns/blob/73117058560e010599e7acd86e383fd1a939f925/crates/telltale/src/explain/tests.rs#L1234-L1301) checks whether an explanation agrees with the cached CNAME response. [Main at `ebce98a`](https://github.com/paimonsoror/telltaledns/blob/ebce98a6c63b012d65ac9af71e0f88fdb8c6502f/crates/telltale/src/simulate/tests.rs#L1161-L1180) also tests the effect of changing a rule on the target. See [Q023](Technitium-Rust-DNS-Checks.md#q023--explain-the-filtering-decision) and [Q024](Technitium-Rust-DNS-Checks.md#q024--configuration-impact).

### Pi-hole stable-release supplement — 20 December 2026

All three release commits still matched their default branches on 29 December. FTL advanced from 6.9 in the original comparison to 6.9.1.

| Release | Commit | Source and verification use |
|---|---|---|
| Core [6.7](https://github.com/pi-hole/pi-hole/releases/tag/v6.7) | [`f961c0b`](https://github.com/pi-hole/pi-hole/tree/f961c0b318cbfdb2e3e628e2f60c35952a915968) | [Gravity locking](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/gravity.sh#L1195-L1212) and [reconciliation](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/advanced/Templates/gravity_resync.sql#L14-L36) inform the S09 rerun of Q022 and [Q047](Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh) when groups or lists change during a refresh. |
| FTL [6.9.1](https://github.com/pi-hole/FTL/releases/tag/v6.9.1) | [`c7990ff`](https://github.com/pi-hole/FTL/tree/c7990ff1a8668670d64315e00875e6111fb554fa) | The [query schema](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/api/docs/content/specs/queries.yaml#L173-L235), [privacy rules](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/database/query-table.c#L2445-L2454) and [history cleanup](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/gc.c#L454-L469) inform [Q028](Technitium-Rust-DNS-Checks.md#q028--origin-of-blocked-answers). [Configuration flags](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/api/config.c#L577-L586) inform [Q029](Technitium-Rust-Operational-Resilience.md#q029--listener-activation-and-rollback). |
| Web [6.6.2](https://github.com/pi-hole/web/releases/tag/v6.6.2) | [`4680a25`](https://github.com/pi-hole/web/tree/4680a252bcc1a7be4eb3de66069e8dac3eccc2f3) | The [group controls](https://github.com/pi-hole/web/blob/4680a252bcc1a7be4eb3de66069e8dac3eccc2f3/README.md#L152-L157) show how operators manage lists and exceptions through FTL. |

The [FTL DNSSEC selector](https://github.com/pi-hole/FTL/blob/c7990ff1a8668670d64315e00875e6111fb554fa/src/dnsmasq/crypto.c#L373-L408) gates Ed448 on Nettle 3.6 and has no cases for algorithms 18 or 19. The review did not test installed packages.

### OxiDNS source supplement — 22 December 2026

[OxiDNS `c9daa98`](https://github.com/svenshi/oxidns/tree/c9daa98df0c7e82a8077446d2e883634eea1cd74) informed [UDP reply source selection](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/src/infra/network/udp_socket/mod.rs), [domain indexing](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/src/core/rule_matcher/domain.rs) and [warm-cache benchmark checks](https://github.com/svenshi/oxidns/blob/c9daa98df0c7e82a8077446d2e883634eea1cd74/benchmarks/run_publishable_compare.py). The default branch still pointed to this commit on 29 December. The [matrix entries MI-066–MI-068](Technitium-Comparative-Matrix.md#oxidns-supplement) distinguish the Q045 comparison with Technitium from Rust indexing and cache trials.

### EtchDNS source supplement — 22 December 2026

[EtchDNS `eba1f57`](https://github.com/DNSCrypt/EtchDNS/tree/eba1f57f4be875387703a071334fd3e0c36c2e97) illustrates [eviction](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/cache.rs), [failure history](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/failure_cache.rs), [question keys](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/dns_key.rs) and [DoH caching](https://github.com/DNSCrypt/EtchDNS/blob/eba1f57f4be875387703a071334fd3e0c36c2e97/src/doh.rs). In the [Rust forwarder](Technitium-Comparative-Matrix.md#etchdns-forwarding-comparison), SIEVE eviction and per-question backoff are opt-in. Eligible unsigned A queries to multiple targets share work automatically. Downstream DoH replies retain `Cache-Control: no-store` to prevent reuse across views.

The 29 December review compared [EtchDNS 0.9.2 with 0.9.3](https://github.com/DNSCrypt/EtchDNS/compare/eba1f57f4be875387703a071334fd3e0c36c2e97...514fc63d024f8f2b20b96105288ac5ec3846bb53). With ECS enabled, 0.9.3 [limits the subnet key](https://github.com/DNSCrypt/EtchDNS/blob/514fc63d024f8f2b20b96105288ac5ec3846bb53/src/dns_key.rs#L81-L94) to the shorter of the client and configured prefixes. At capacity, it [aborts the oldest lookup](https://github.com/DNSCrypt/EtchDNS/blob/514fc63d024f8f2b20b96105288ac5ec3846bb53/src/query_manager.rs#L961-L980) and [answers its waiters](https://github.com/DNSCrypt/EtchDNS/blob/514fc63d024f8f2b20b96105288ac5ec3846bb53/src/query_manager.rs#L1010-L1027) with eligible stale data or SERVFAIL. Both [stale serving](https://github.com/DNSCrypt/EtchDNS/blob/514fc63d024f8f2b20b96105288ac5ec3846bb53/src/main.rs#L409-L415) and [ECS derivation](https://github.com/DNSCrypt/EtchDNS/blob/514fc63d024f8f2b20b96105288ac5ec3846bb53/src/main.rs#L509-L519) default to off.

### Xray-core source supplement — 23 December 2026

[Xray-core `cb0b20e`](https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349) opens a [stream per exchange](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/nameserver_quic.go#L241-L309) on a reusable QUIC connection and [periodically removes expired entries](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/cache_controller.go#L53-L112) after the stale window. Rust offers [opt-in DoQ reuse per view](../crates/tdns-transport/src/doq_client.rs) for explicit forwarding. Its [native cache](../crates/tdns-resolver/src/pool.rs) reclaims space during admission. Both Xray-core files were unchanged at [`cfae032`](https://github.com/XTLS/Xray-core/tree/cfae0322b45a1b31e774499cd3acfdd1a45d5978). The [S05 trials](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md) compare the Rust paths with Technitium.

## 1B. Hickory in the Rust daemon

### Runtime patch supplement — 20 December 2026

The [workspace](../Cargo.toml) selects three local crates based on [Hickory 0.26.4 at `12fd043`](https://github.com/hickory-dns/hickory-dns/tree/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa). The patch histories include changes since 20 December. The [decision coverage plan](Technitium-Rust-Decision-Coverage.md#project-owned-vendored-changes) distinguishes project changes from unchanged upstream code.

| Patch history | Project changes | Evidence |
|---|---|---|
| [`hickory-proto`](../vendor/hickory-proto/PATCHES.md) | Verification for algorithms 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44), plus typed DNAME records | [External vectors](../evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md) and [PowerDNS signing interoperability](../evidence/s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md) |
| [`hickory-net`](../vendor/hickory-net/PATCHES.md) | DNSKEY and parent DS validation, named anchors, authenticated alias targets and signature lifetime limits | [BIND parent DS](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md), [DNAME redirection](../evidence/s05/dname-resolution/README.md) and [signed expiry comparisons](../evidence/s05/signed-original-ad6263d4/README.md) |
| [`hickory-resolver`](../vendor/hickory-resolver/PATCHES.md) | Per-route validation policy and optional reuse of authenticated DS and DNSKEY data | [Advertised-PQ policy](Technitium-Rust-PQ-DNSSEC.md#optional-advertised-pq-policy) and [resolver checks](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) |

### MTL runtime supplement — 21 December 2026

The [algorithm 19 verifier](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md) implements draft-07 of MTL-ML-DSA-44. It finds signed ladders across the response, restores complete proofs for caching and [removes repeated ladders on output](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication). The [interoperability replay](../evidence/s05/DNSSEC-REPLAY-0FFDC971.md) used experimental VeriSign forks, distinct from the NSD and Unbound snapshots in section 1A. Rust authoritative signing and key recovery remain S10 work.

### Hickory upstream changes — 29 December 2026

The [diff from `cf46406` to `457bce0`](https://github.com/hickory-dns/hickory-dns/compare/cf46406b24eea0c056d1689e73117c09d01edb80...457bce04609d92dc6735c24eb03d9c3c11837f4f) adds two paths, removes four and changes 95. The daemon still uses patched 0.26.4. Three changes matter before adopting a later release.

| Change on Hickory main | Check before upgrading |
|---|---|
| The [caching client](https://github.com/hickory-dns/hickory-dns/blob/457bce04609d92dc6735c24eb03d9c3c11837f4f/crates/resolver/src/caching_client.rs#L343-L429) now looks for a CNAME target only in the answer section. The [vendored code](../vendor/hickory-resolver/src/caching_client.rs#L365-L408) scans all sections. | Extend the [`S05-ECS-001` alias comparison](../evidence/s05/RESOLVER-CNAME-NEGATIVE.md) with a target address present only in the additional section. Compare follow-up queries, replies and warm cache entries. |
| The recursor adds a [separate delegation cache](https://github.com/hickory-dns/hickory-dns/blob/457bce04609d92dc6735c24eb03d9c3c11837f4f/crates/resolver/src/recursor/handle.rs#L620-L651) with a [default limit of 1,024 entries](https://github.com/hickory-dns/hickory-dns/blob/457bce04609d92dc6735c24eb03d9c3c11837f4f/crates/resolver/src/recursor/mod.rs#L652-L685). | The [native adapter](../crates/tdns-resolver/src/backend.rs#L692-L697) sets the name server cache to 64 and the response cache to zero. Check the delegation limit, expiry and peer lookups in the [iterative recovery cases](../evidence/s05/iterative-recovery/README.md). |
| The [network crate](https://github.com/hickory-dns/hickory-dns/blob/457bce04609d92dc6735c24eb03d9c3c11837f4f/crates/net/src/lib.rs#L47-L55) now owns `DnsRequest` and [`ConnectionProvider::connect`](https://github.com/hickory-dns/hickory-dns/blob/457bce04609d92dc6735c24eb03d9c3c11837f4f/crates/net/src/connection_provider.rs#L52-L74). Hickory also [removed `Name::append_domain`](https://github.com/hickory-dns/hickory-dns/commit/42bbff462f86109f19b31dfbc7d4e3c7c6e283f8). | Repeat [Q031 source binding](Technitium-Rust-Operational-Resilience.md#q031--outbound-source-selection) after adapting the [provider](../crates/tdns-resolver/src/backend.rs#L383-L407). Check that the [SOA mailbox](../crates/tdns-authority/src/zone.rs#L764-L770) remains fully qualified. |

## 2. Source-to-port findings

The [behaviour register](Technitium-Rust-Behaviour-Questions.tsv) connects each question (Q) to its verification cases and review status.

### A01. Server and resolver responsibilities

[`DnsServer`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L309-L652) owns listeners, [request dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2769-L2983) and [shared recursive work](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L5094). The library’s [`DnsClient.RecursiveResolveAsync`](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs#L380) performs iteration. Keep routing in the Rust request engine. For a refusal, [Q009](../evidence/s03/RECURSION.md) requires observing resolver calls as well as the reply. A missing trace cannot establish zero calls.

### A02. Query processing order is a compatibility contract

1. [Request controllers](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2769-L2807) can drop or refuse a request before the server handles parse errors and invalid names.
2. The [signed path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2808-L2840) verifies TSIG, dispatches the unsigned request, runs postprocessors and signs the surviving reply. The unsigned path checks the EDNS version before dispatch.
3. For an [ordinary query](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2933-L2950), the server asks local authority before checking whether recursion is requested and permitted on a miss. [Aliases, referrals, FWD and APP records](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L3838-L3993) can trigger further processing.
4. The [recursive path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L4861) checks allow and block rules before resolution. Unless the query was allowed, it also checks CNAME targets afterwards.

Moving filtering ahead of local authority can change the answer. [Q011](../evidence/s06/REPLAY.md#q011-review) compares a miss with a complete local answer. [Q028](Technitium-Rust-DNS-Checks.md#q028--origin-of-blocked-answers) checks which name triggered a block in an alias chain.

### A03. Blocking and forwarding select groups independently

[Advanced Blocking](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L283-L342) checks listener metadata before choosing the longest matching client prefix. [Advanced Forwarding](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L217) uses its own prefix map, skips wildcard forwarding for locally served zones and sets an internal shadow EDNS Client Subnet (ECS) before returning FWD records.

Keep the two group maps separate. [Q033](Technitium-Rust-Operational-Resilience.md#q033--forwarding-precedence-and-validation) checks which rule and peer win. [Q043](Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection) checks the ECS scope that a later lookup may reuse.

### A04. Wire representations differ, including an actual numeric conflict

**ANAME is 65280 in [Technitium](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecord.cs#L105-L129) and 65305 in both [Hickory main](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/proto/src/rr/record_type.rs#L265-L309) and [0.26.4](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/proto/src/rr/record_type.rs#L265-L310).** Matching the enum name would change the wire data. Preserve numeric types and opaque payloads.

| Record | NXNAME | ANAME | FWD | APP | CHILD_NS | PARENT_NS | ALIAS |
|---|---:|---:|---:|---:|---:|---:|---:|
| Technitium type | 128 | 65280 | 65281 | 65282 | 65283 | 65284 | 65357 |

The [S02 review](../evidence/s02/ACCEPTANCE.md) matched six [reference records](../evidence/s02/private-records/records.tsv), including `S02-RR-ANAME-001`. It also checked that ordinary replies exclude private routing data.

### A05. Local authority and cache affect recursion

[`ResolverDnsCache`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ResolverDnsCache.cs#L44-L233) consults local authority, application delegations and cached data. The [in-flight key](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5937-L5944) combines the question with the effective ECS network when present. Hickory’s [response cache](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/src/cache.rs#L27-L114) uses the question as its key.

In the [Q010 replay](../evidence/s05/RESOLVER-VIEWS.md#dispatcher-review), two peers could return identical answers. `S05-VIEW-001` and `S05-VIEW-002` therefore check which peer received each cold lookup and whether warm reads caused new work. [Q027](Technitium-Rust-DNS-Checks.md#q027--stale-answer-followed-by-recovery) covers expiry and recovery.

### A06. DNSSEC validation and signing have separate lifecycles

[`DnsClient`](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs#L2842-L3973) checks signatures, DNSKEYs, DS records and denial proofs. [`PrimaryZone`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/PrimaryZone.cs#L1042-L1844) generates, publishes, activates, rolls and retires keys and signs record sets.

[Q040](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks) tests whether the resolver authenticates the delegation and denial as well as the leaf signature. [Q041](Technitium-Rust-Authority-Checks.md#q041-signing-key-recovery) asks whether restoring a retired key can inadvertently restore signing authority.

### A07. Zone type determines how authority changes

[Seven zone types](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/AuthZoneInfo.cs#L34-L43) share a [domain tree](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Trees/DomainTree.cs#L26) — primary, secondary, stub, forwarder, secondary forwarder, catalog and secondary catalog. The server [dispatches transfers, NOTIFY and UPDATE](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2891-L2983) separately.

Check which generation remains visible after a failed [publication](Technitium-Rust-Authority-Checks.md#q034-zone-publication). For [updates and transfers](Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery), compare the durable serial and downstream records after recovery.

### A08. Legacy files carry independent versions

These are the headers written by the pinned server. The [`dns.config` reader](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L652-L670) accepts versions 1–7. Other readers and nested records have their own version rules.

| File or object | Magic | Writer version |
|---|---|---:|
| [`dns.config`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L1226-L1233) | `DC` | 7 |
| [`webservice.config`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L595-L605) | `WC` | 4 |
| [`auth.config`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Auth/AuthManager.cs#L809-L810) | `AS` | 4 |
| [`cluster.config`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L390-L391) | `CL` | 1 |
| [Zone](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L587-L588) | `DZ` | 4 |
| [Cache](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L166-L167) | `CZ` | 1 |
| [DHCP scope](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/Scope.cs#L1605-L1606) | `SC` | 10 |
| [`log.config`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/LogManager.cs#L373-L374) | `LS` | 2 |

[Backups](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L649-L885) can also include certificates, lists, app data and statistics. Keep originals read-only and report unsupported versions before applying changes. The [S02 importer review](../evidence/s02/ACCEPTANCE.md) distinguishes recognising a DZ4 header from decoding its body. [S09-API-006](Technitium-Rust-API-Checks.md#s09-api-006-backup-and-restore) covers backup and restore defaults.

### A09. Management API methods and authentication

The [146 registrations](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L2086-L2262) include 142 routes accepting GET and POST, three POST-only routes and one fallback. Expanding the concrete routes gives **287 method and path pairs** in the [S09 contract matrix](Technitium-Rust-API-Contracts.tsv). Each needs checks for permissions, parameter encoding, response format and resulting state.

The [password verification code](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Auth/User.cs#L285-L299) supports both a legacy password scheme and PBKDF2-SHA256 with stored salt and iteration count. Include both formats in migration tests. [S09-API-007](Technitium-Rust-API-Checks.md#s09-api-007-authentication-and-response-envelopes) covers authentication outcomes.

### A10. Application loading and hook order

The [assembly loader](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Applications/DnsApplicationAssemblyLoadContext.cs#L83-L123) loads .NET code. The [application manager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Applications/DnsApplicationManager.cs#L182-L211) sorts controllers, authoritative handlers, blocking handlers, query loggers and postprocessors by ascending preference, defaulting to 100.

Preserve that order and the effects of drops and failures in native modules. S12 covers application parity and repeats [S09-API-008](Technitium-Rust-API-Checks.md#s09-api-008-application-request-formats) for application request formats. An external .NET worker remains optional.

### A11. Cluster replication is selective

After [joining](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L669-L728), a secondary [restores selected settings](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1713-L1750) from the primary before saving the sync timestamp. The transfer includes zones and DNS settings but excludes web settings, DHCP scopes and logs. [Promotion](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Cluster/ClusterManager.cs#L1942) is a separate operation.

[Q030](Technitium-Rust-Operational-Resilience.md#q030--selective-cluster-replication) checks interruption during transfer and between restoring settings and saving the checkpoint. Compare node-local settings, shared data and the checkpoint after retry.

### A12. DHCPv4 is a separately stateful subsystem

The [DHCP server](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/DhcpServer.cs#L327-L650) manages leases and [updates DNS](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dhcp/DhcpServer.cs#L752-L791). For a reservation with a configured hostname, the removal handler keeps the DNS records unless the caller forces removal.

In an isolated scope, compare reservation, lease, A and PTR state independently across acquisition, renewal, release, explicit removal and restart ([Q032](Technitium-Rust-Operational-Resilience.md#q032--dhcp-reservations-and-dns-ownership)).

### A13. Library dependencies vary by component

The [server project](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsServerCore.csproj#L24-L54) references five Technitium assemblies directly — the base library, ByteTree, IO, Net and Security.OTP. [Net](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj) also depends on BouncyCastle. The [Windows service](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerWindowsService/DnsServerWindowsService.csproj#L24-L25) adds Net.Firewall and the [Failover app](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/FailoverApp/FailoverApp.csproj#L40-L41) adds Net.Mail. Check application and transitive dependencies before excluding a library from the port. [S00-BUILD-001](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) establishes the reference build’s assembly identities.

### A14. Hickory supplies resolver components

The audited [workspace](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/Cargo.toml#L1-L40) separates protocol, network, resolver and server crates. The [`recursor` feature](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/Cargo.toml#L25-L41) enables the [recursor](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/resolver/src/recursor/mod.rs#L68-L171). The [network crate](https://github.com/hickory-dns/hickory-dns/blob/cf46406b24eea0c056d1689e73117c09d01edb80/crates/net/Cargo.toml#L23-L36) provides encrypted transports and DNSSEC support.

The [resolver trial](../evidence/s05/RESOLVER-SPIKE.md) informed the [backend decision](../evidence/s05/RESOLVER-BACKEND-DECISION.md). With `--resolver-config`, the daemon uses route-specific Hickory resolvers or recursors. With `--forwarding-config` or `--upstream-udp`, the explicit forwarder manages peer requests and answer caching. Verify view isolation and cache behaviour on both paths.

## 3. Audit deliverables

| Inventory | What it records |
|---|---|
| [File audit](Technitium-Rust-File-Audit.tsv) | Commit, blob ID, verification result, review depth and proposed slice for each path |
| [API routes](Technitium-Rust-API-Route-Inventory.tsv) | Registration, handler and source line, including the fallback |
| [RFC inventory](Technitium-Rust-RFC-Inventory.tsv) | 82 upstream entries including drafts (74 DNS and 8 DHCPv4). Conformance requires separate tests. |

## 4. Decision and follow-up

Keep Technitium’s request order, policy and state transitions under project control. Use Hickory behind the [resolver and wire adapters](Technitium-Rust-Architecture.md#2-component-dependency-graph).

When a source pin changes, [identify affected cases](Technitium-Rust-Architecture.md#acceptance-and-upstream-changes), repeat the comparisons and record intentional differences in the [deviation register](Technitium-Rust-Compatibility-Deviations.tsv). The [slice plan](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) tracks acceptance and outstanding reviews.
