# Pinned ECS scope selection and stale CNAME fallback

For `S05-STALE-SCOPE` / `S05-STALE-002`, the pinned source explains the
original cache selection observed in the changed-CNAME and broad-refresh
captures. This is a source review paired with existing process observations;
it does not claim measured branch coverage or approval of the Rust policy.

The source is Technitium DnsServer commit
`9c16176002f17d88a255180d2668169411dc39e7`, the same pin used to build the
loaded reference assemblies. Both Git blob identities match the
[audited file ledger](../../../technitiumdns-rs/Technitium-Rust-File-Audit.tsv).

| Source | Git blob | File SHA-256 |
| --- | --- | --- |
| `DnsServerCore/Dns/Zones/CacheZone.cs` | `37038c246f3991e08f3a86f7250405c72129647a` | `0a64f4bca9f213605b902bc0e35b83c623438c225bcfd1c27709e1aedd9e6423` |
| `DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs` | `17ab8b2af2cad41c90e76e93543886805314033a` | `66cf4767830f1db12318d9951cc575bc9c97f27ca3fb423d9619e59e1dca0695` |

## Selection before freshness

[`CacheZone.QueryRecords`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L390-L432)
first selects one ECS bucket. For ordinary ECS it skips a stored prefix
longer than the requested source and accepts an equal or covering network.
It replaces the selected bucket when the new prefix is **shorter**:
`cacheSubnet.PrefixLength < selectedNetwork.PrefixLength`.
Thus an eligible `/16` wins over an eligible `/24` independently of
dictionary enumeration order. The advanced-forwarding private-subnet path
uses exact lookup and is separate from this ordinary-ECS selection.

Only after that choice does the method
[look up the requested RR type and check its lifetime](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L478-L512).
[`ValidateRRSet`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L97-L108)
returns an empty result if any record is expired for the supplied
`serveStale` mode. The method does not then choose a narrower ECS bucket.
An A answer in the selected bucket also returns before its CNAME fallback.

This explains the [broad TTL-zero capture](../RESOLVER-STALE-BROAD-FALLBACK.md):
the original retains a live `/24` A, but the selected `/16` has expired for
the fresh read. The live narrower bucket is not reconsidered, and the
client triggers the measured peer refetch. Retention and eligibility are
distinct; a retained narrow record does not imply it can win this lookup.

## Changed alias in another bucket

[`SetRecords`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L180-L251)
chooses the dictionary for the incoming record's ECS tag before replacing
records. Its CNAME cleanup operates within that dictionary. Publishing the
TTL-zero `/24` CNAME therefore does not remove the old A in the `/16`
dictionary. Both tags are directly observed in the
[changed-CNAME pair](../RESOLVER-STALE-CNAME-SCOPE.md).

For the held follow-up `/24` request, ordinary ECS selection again chooses
the `/16` bucket. During stale service its A remains eligible, so the
original returns old A `192.0.2.16` before the peer is released. It does not
reach the `/24` CNAME bucket. The
[cache manager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L860-L895)
passes the requested source network and stale mode into this selection.
The observed retained tags, answer scope `/16`, early reply and peer work
`[1,2,1]` agree with this source path.

## Rust state and pending decision

The [current changed-CNAME observer pair](stale_cname_scope.json) directly
records removal of the contradictory `/16` before publication of the
corrected `/24`. The [broad-refresh observer pair](stale_broad_fallback.json)
records removal of both overlapping scopes followed by fresh publications.
These observations supersede the direct-state gap in the historical Rust
packet-only reports; those earlier reports retain their original scope.

The remaining row decision is whether Rust should invalidate contradictory
covering scopes and wait for the fresh answer instead of preserving the
original stale selection. Independent deviation review, the broader Q027 /
Q043 matrices and integrated S05/S06 acceptance remain open. The source
explanation supplies no MC/DC credit and no evidence for a different
original release or a private-subnet lookup path.
