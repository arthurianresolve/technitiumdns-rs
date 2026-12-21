# Signed parent DS transition

These two synthetic parent zones extend the [fixed parent DS controls](../q044-mtl-dot/README.md)
with SOA serials 2 and 3. MTL-LDNS signed them using the same parent Ed25519
key (tag 25929), inception and expiration as serial 1. The child KSK (tag
27243) and child zone stay fixed throughout the trial.

| Serial | Parent zone | Child DS |
|---|---|---|
| 1 | [Original parent](../q044-mtl-dot/example.zone) | Matches |
| 2 | [Mismatched](mismatched.zone) | Last digest digit changed |
| 3 | [Restored](restored.zone) | Matches again |

To verify each file independently, extract the parent's public key and use
the pinned MTL-LDNS build from the fixed parent controls.

```sh
awk '$4 == "DNSKEY" {print}' restored.zone > parent.key
ldns-verify-zone -k parent.key mismatched.zone
ldns-verify-zone -k parent.key restored.zone
```

The live replay lowers the served record TTL to two seconds at the parent
and eight seconds at the child. Every signature retains its original TTL and
bytes. A DoT query checks the parent SOA serial, DS RDATA and served DS TTL
before the resolver reads each publication.
