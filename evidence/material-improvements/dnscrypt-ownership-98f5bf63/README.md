# Q046 DNSCrypt lifecycle pair at `98f5bf63`

This candidate-only pair measures DNSCrypt logical payload ownership and
daemon TCP/UDP listener sockets in two separate Linux network namespaces. The
feature-enabled daemon and observer were freshly compiled from committed
source `98f5bf639208d4ad7c681895a9f94d5e618101e0` using Rust 1.99.1.

The pair contains 14 lifecycle samples, four peer requests, four client
replies, and 24 listener socket observations. Schema 3 binds the compiled
observer source, capture helpers, build receipt, and locked source tree. The
private raw logs remain in the ignored
`.reference/dnscrypt-captures/98f5bf63/dnscrypt-ownership-98f5bf63/` tree.

Verify this pair against the current runtime with:

```sh
python3 -B tools/reference/verify_dnscrypt_resources.py \
  --folder evidence/material-improvements/dnscrypt-ownership-98f5bf63
```

Original DNSCrypt counters, equivalent original listener ownership, full
process memory residency, and structural coverage remain unmeasured. The
candidate pair has no independent review or S01 acceptance; it grants no
original comparison, performance, or MC/DC credit.
