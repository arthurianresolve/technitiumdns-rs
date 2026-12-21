# Synthetic algorithm-19 KSK rollover

The [initial child](../q044-mtl-nsd/signed.zone) uses KSK 27243 and ZSK
46194. KSK 11117 comes from the earlier [ZSK rollover fixture](../q044-mtl-rollover/README.md).
The [root and initial parent](../q044-mtl-dot/README.md) authenticate the
initial DS. The root, parent key, ZSK, A data and negative name are fixed.

| Parent serial | DS keys | Child serial | Published KSKs | DNSKEY signatures |
|---|---|---|---|---|
| 1 | 27243 | 1 | 27243 | 27243 |
| 1 | 27243 | 2 | 27243, 11117 | Both |
| 2 | Both | 2 | Both | Both |
| 3 | 11117 | 2 | Both | Both |
| 3 | 11117 | 3 | Both | 27243 only |
| 3 | 11117 | 4 | 11117 | 11117 |

The VeriSign MTL-LDNS fork at `dab78dd7286e2922ed1ad0fb5141bc5f637438bb`
signed the public zones with inception 2020-01-01 and expiration 2035-01-01.
To generate child serial 2, the signer signed the same DNSKEY RRset
separately with the two KSKs. The second DNSKEY RRSIG was added to the first
zone. MTL-LDNS generated the SHA-256 DS for key 11117 with `ldns-key2ds -n -2`.
The parent signed the dual-DS and replacement-only publications with its
Ed25519 key. The replay serves TTL 2 and preserves RRSIG Original TTL 60.

Run these independent checks here with the pinned fork on PATH.

```sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
awk '$4=="DNSKEY" && $5==257' ../q044-mtl-nsd/signed.zone > "$d/old.key"
awk '$4=="DNSKEY" && $5==257' replacement.zone > "$d/new.key"
awk '$4=="DNSKEY"' ../q044-mtl-dot/example.zone > "$d/parent.key"
ldns-verify-zone -k "$d/old.key" overlap.zone
ldns-verify-zone -k "$d/new.key" overlap.zone
ldns-verify-zone -k "$d/old.key" retired-only.zone
if ldns-verify-zone -k "$d/new.key" retired-only.zone > "$d/result" 2>&1; then exit 1; fi
grep -F 'No keys with the keytag and algorithm from the RRSIG found for mtl.example.' "$d/result"
ldns-verify-zone -k "$d/new.key" replacement.zone
ldns-verify-zone -k "$d/parent.key" both-ds.zone
ldns-verify-zone -k "$d/parent.key" new-ds.zone
```
