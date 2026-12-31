# Pinned-original comparison for Q040 DS-cut controls

The stable cases `S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds` and
`S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child` were captured on the
pinned original in both schedule orders and replayed on the Rust candidate at
capture `a270ccb1` in both orders. The four original observations used distinct
server processes. The Rust report at [`6e772bdb`](a270ccb1-report.json.gz) was
built from source commit `6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64`; this
source-bound build is captured at
`a270ccb18d41ae61cf79cd26b25d8a5736e419cb`.

| Case | Original reply | Rust reply at `a270ccb1` | Cold upstream exchanges (original / Rust) | Repeat exchanges (original / Rust) |
| --- | --- | --- | ---: | ---: |
| `child-apex-no-ds` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 3 / 4 | 0 / 0 |
| `mixed-parent-child` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 7 / 9 | 0 / 0 |

The reply-code and AD fields match. The original reports EDE 9 ("DNSKEY
Missing"); Rust reports EDE 6 ("DNSSEC Bogus"). Rust also made one and two
additional cold upstream exchanges in these cases. Both resolvers made no
upstream exchanges on repeat. Rust retained a failure-cache entry and no
successful response-cache entry.

The pinned original report was captured alongside the earlier frozen Rust
handoff and retains that capture-time binding. The `a270ccb1` replay is a
separate candidate observation matched by stable case ID and schedule order;
the original report was not rewritten or rebound. This preserves the
provenance of each capture while making the source-refresh comparison explicit.
The generic Rust validator result carries no DS/DNSKEY-specific failure cause,
so the disposition is to retain EDE 6 for generic bogus failures and reserve
EDE 9 for a typed, proven cause. That decision remains pending independent
DNSSEC review.

The private original report is bound to capture source
`0515bfe17e63bfa76816a4cc54600f0e984f3947` and SHA-256
`5babb5f4367ac62ada268994ac56116ffc47c15c8529cefa3ea0610340afbde5`. Its
capture-time candidate binding is report SHA-256
`cd6693dbbde3bc62561a6dbe9814b21bd68e7f7910d50fc317a800c097274bb7` at
capture `37f77426a84d1164724bd4173804d2fe23765401`. The Rust candidate report
SHA-256 is
`51feb458cd35fcee74d0b689fb18770f5b8351a2e59fb1ebcaf0c776df13fbc0`.
Raw original packets, private build output and trial logs stay under ignored
`.reference/`.

The offline comparator checks report digests, pinned capture identities,
stable case IDs, both orders, isolated original processes, reply flags, EDE
values, exact cold peer counts and quiet repeats:

```sh
.reference/verify-venv/bin/python -B tools/reference/verify_q040_ds_cut_original.py
```

The complete current-source Q040 handoff check is:

```sh
.reference/verify-venv/bin/python -B tools/reference/verify_denial_handoff.py
```

That current-source check remains open because the archived handoff source no
longer matches the current runtime. The source refresh left three corpus
differences, seven Q040 scope gaps, independent DNSSEC review and slice
acceptance open. It adds no accepted corpus IDs. Aggressive RFC 8198 synthesis
remains disabled.
