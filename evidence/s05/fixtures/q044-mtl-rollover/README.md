# Synthetic algorithm-19 ZSK rollover

These five public master files implement `S05-PQ-DNSSEC-002` for `mtl.example.`.
Every RR has TTL 3. The SOA serial progresses from 1 through 5. All signatures
use algorithm 19, with inception 2020-01-01 and expiration 2035-01-01.
The KSK (11117) and its parent DS stay fixed for all five publications.

| File | Published ZSKs | ZSK signing www | ZSK signing guard | Expected guard with the KSK anchor |
|---|---|---|---|---|
| old.zone | 8124 | 8124 | 8124 | Secure |
| published.zone | 8124, 53749 | 8124 | 8124 | Secure |
| active.zone | 8124, 53749 | 53749 | 8124 | Secure |
| retired.zone | 53749 | 53749 | 8124 | Bogus |
| recovered.zone | 53749 | 53749 | 53749 | Secure |

Generation used the VeriSign MTL-LDNS fork at
`dab78dd7286e2922ed1ad0fb5141bc5f637438bb`, the MTL library at
`50ad05300c9969a9fc968448eed1971c642bb39f` and OpenSSL 4.0.4. The
disposable signer generated one KSK and two ZSKs using `ldns-keygen -a MTL-ML-DSA-44`.
Each input explicitly includes the published DNSKEYs. The signer used
`ldns-signzone -d -i 20200101000000 -e 20350101000000` with the active ZSK
and KSK. For serials 3 and 4, a second signing of the same zone data under the
old ZSK supplied its SOA signature and the guard A signature. MTL-NSD uses the
SOA signature with the matching key tag to serve a full path. The retired
guard intentionally exercises rejection of a real signature under a removed
key. The recovered guard uses the new key.

From this directory, the following verifies the public files with the pinned
`ldns-verify-zone` on PATH. The final control replaces only the DNSKEY RRset
and its KSK signature in the retired zone with the trusted overlap RRset.
This restores validation of the exact same guard signature.

```sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
awk '$4 == "DNSKEY" && $5 == 257' old.zone > "$d/anchor.key"
for phase in old published active recovered; do
    ldns-verify-zone -k "$d/anchor.key" "$phase.zone"
done
if ldns-verify-zone -k "$d/anchor.key" retired.zone > "$d/result" 2>&1; then
    exit 1
fi
grep -F 'No keys with the keytag and algorithm from the RRSIG found for guard.mtl.example.' "$d/result"
awk '$4 != "DNSKEY" && !($4 == "RRSIG" && $5 == "DNSKEY")' retired.zone > "$d/control.zone"
awk '$4 == "DNSKEY" || ($4 == "RRSIG" && $5 == "DNSKEY")' active.zone >> "$d/control.zone"
ldns-verify-zone -k "$d/anchor.key" "$d/control.zone"
```
