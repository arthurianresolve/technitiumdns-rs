# Q046 DNSCrypt lifecycle pair at `9849ac02`

This candidate-only pair measures DNSCrypt logical payload ownership and
daemon TCP/UDP listener sockets in two separate Linux network namespaces. The
feature-enabled daemon and observer were physically compiled from committed
source `9849ac02` using Rust 1.99.1, then run independently in each namespace.

The pair contains 14 lifecycle samples, four peer requests, four client
replies, and 24 listener socket observations. Schema 3 binds the compiled
observer source and capture helpers to the recorded commit. `build.json` and
`manifest.json` retain SHA-256 digests for the compiler and clean logs; the
private raw logs remain in the ignored `.reference/dnscrypt-captures/` tree.

This pair is historical after the shutdown-drain changes to
`crates/tdnsd/src/main.rs` in `504c6fe1` and `43505a77`. The default verifier
correctly rejects the stale source binding. Verify the retained capture at its
recorded source revision with:

```sh
python3 -B tools/reference/verify_dnscrypt_resources.py \
  --folder evidence/material-improvements/dnscrypt-ownership-9849ac02 \
  --archive
```

The pair does not measure original DNSCrypt counters, equivalent original
listener ownership, full process memory residency, or structural coverage.
It does not qualify current-source lifecycle behavior; a fresh pair is open.
Independent review and S01 acceptance remain open. No original comparison,
performance, or MC/DC credit is claimed.
