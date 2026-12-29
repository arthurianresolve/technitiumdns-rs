# Pinned-original comparison for Q040 DS-cut controls

The two stable cases `S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds` and
`S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child` now have pinned-original
observations paired with the signed candidate handoff. Both capture orders
were observed in four distinct original-server processes. The Rust handoff
uses the same two orders and stable case IDs.

| Case | Original reply | Rust reply | Cold upstream exchanges (original / Rust) | Repeat exchanges (original / Rust) |
| --- | --- | --- | ---: | ---: |
| `child-apex-no-ds` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 3 / 4 | 0 / 0 |
| `mixed-parent-child` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 7 / 9 | 0 / 0 |

The difference is limited to the EDE classification and cold upstream work in
these observations. The repeated failure is quiet on both resolvers. Rust
retains a failure-cache entry and no successful response-cache entry. EDE 9
is “DNSKEY Missing”; EDE 6 is “DNSSEC Bogus”. This evidence does not choose an
intentional compatibility disposition or approve an EDE change.

The private original report is bound to capture source
`0515bfe17e63bfa76816a4cc54600f0e984f3947` and SHA-256
`5babb5f4367ac62ada268994ac56116ffc47c15c8529cefa3ea0610340afbde5`. It
binds candidate report SHA-256
`cd6693dbbde3bc62561a6dbe9814b21bd68e7f7910d50fc317a800c097274bb7` and
capture `37f77426a84d1164724bd4173804d2fe23765401`. Raw original packets,
private build output and trial logs stay under ignored `.reference/`.

The offline comparator checks report digests, pinned capture identities, case
IDs, both orders, isolated original processes, reply flags, EDE values, exact
cold peer counts and quiet repeats:

```sh
python3 -B tools/reference/verify_q040_ds_cut_original.py
```

The Rust candidate report was built from runtime source commit
`5dc8f5d066b61cc0e1c799e840bc0dad8e235bb2`. The current `dev` source is not
runtime-source equivalent: Hickory resolver manifest and name-server files
changed after that candidate, along with other runtime files. Some changes
serve transport paths outside these iterative UDP cases, but no current-source
replay establishes that they leave these observations unchanged. A current
source fingerprint, daemon rebuild and fresh paired replay are still required.
Treat this as a verified comparison against the frozen handoff, not a
current-source requalification. The three existing corpus differences, seven
Q040 scope gaps, independent DNSSEC review and slice acceptance remain open.
No corpus IDs were accepted and aggressive RFC 8198 synthesis remains
disabled.
