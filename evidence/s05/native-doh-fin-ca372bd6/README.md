# Native HTTPS FIN comparison at `ca372bd6`

Four fresh pinned Technitium processes completed before eight Rust native
processes started. Each protocol (TLS 1.2 and TLS 1.3) has two repetitions for
the original, managed Rust and unpooled Hickory routes. The standalone original
host sets `DnsServer.Forwarders` directly; it installs no application handler.
[Reference](reference.json) freezes the original observations independently.
[Execution](execution.json) binds the source, assemblies, executable images,
private log digests and the reused runtime-equivalent Rust verification.

The [comparison](comparison.json) checks **84 client replies**, failure-cache
hits, recovery and expiry. It reports **zero reply or diagnostic differences**.
No incomplete DNS DATA reaches positive cache before HTTP completion. A PING
acknowledgement witnesses the incomplete body before the peer performs a
TCP-only write-half shutdown. Warm reads send no additional POST. Shutdown
checks native work reservations and independently observed peer TLS owners.
This does not measure every process-wide socket or cache allocation.

Upstream behavior remains different and unapproved:

| Field | Technitium | Managed Rust | Unpooled Hickory |
|---|---|---|---|
| POSTs per seven-query run | 4 | 4 | 5 |
| FIN commands on incomplete responses | 1 | 1 | 2 |
| Upstream DNSSEC OK bit | false | true | true |
| HTTP authority | `peer.lab.example.com:8854` | same | `peer.lab.example.com` |

The unpooled path replays once after FIN and omits the non-default port from
HTTP authority. These are findings to resolve, alongside the DO-bit comparison;
matching client replies does not dispose of them. The mutation controls retain
missing EDE as a compatibility finding and reject incomplete admission,
extra warm sends, missing DATA witnesses, TLS shutdown substituted for FIN,
deadline substitution, lost ownership, missing DO measurements and replaced
frozen originals.

```sh
python3 -B tools/reference/compare_native_doh_fin.py --archived evidence/s05/native-doh-fin-ca372bd6
```

The default [publication verifier](../../../tools/reference/verify_native_doh_fin.py)
also requires current runtime and capture sources. These reports retain their
actual `ca372bd6` producer when later runtime changes make them historical.
The ordinary default-feature daemon was built at runtime-equivalent `7d697b16`;
no optional DNSCrypt feature was enabled. Original and Rust binaries, raw logs,
profiles, keys and certificates remain outside Git. Only reviewed synthetic
normalized observations and digests are published.

This completes the paired native **default-route** FIN observation. Original
conditional/named routes, H1/reset/trust reload, other active-close/write
boundaries, cross-view and ECS variants, MI-009 client FIN, matched load, MC/DC,
independent review and slice acceptance remain open. No deviation is approved.


The later [origin-authority correction](../DOH-ORIGIN-AUTHORITY.md) reproduces
the omitted-port finding and separates HTTP origin construction from TLS host
identity. The report above retains its original source scope and measurements;
new source qualification and the other upstream findings remain separate.
