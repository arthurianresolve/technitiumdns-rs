# Pinned-original comparison for Q040 DS-cut controls

The stable cases `S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds` and
`S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child` were captured on the
pinned original in both schedule orders. Both the historical Rust handoff at
`a270ccb1` and the current-source handoff at `00567608` replayed these cases
in both orders. The four original observations used distinct server processes.
The current Rust report at [`00567608`](00567608-report.json.gz) was built from
source commit `005676088431d1a6f5a022b5c4a8ae04e1c8dbeb`.

| Case | Original reply | Current Rust reply | Cold upstream exchanges (original / Rust) | Repeat exchanges (original / Rust) |
| --- | --- | --- | ---: | ---: |
| `child-apex-no-ds` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 3 / 4 | 0 / 0 |
| `mixed-parent-child` | `SERVFAIL`, AD clear, EDE 9 | `SERVFAIL`, AD clear, EDE 6 | 7 / 9 | 0 / 0 |

The reply-code and AD fields match. The original reports EDE 9 ("DNSKEY
Missing"); Rust reports EDE 6 ("DNSSEC Bogus"). Rust also made one and two
additional cold upstream exchanges in these cases. Both resolvers made no
upstream exchanges on repeat. Rust retained a failure-cache entry and no
successful response-cache entry.

The pinned original report retains the capture-time binding to the earlier
candidate. The `a270ccb1` and `00567608` Rust reports are separate candidate
observations matched by stable case ID and schedule order; the original report
was not rewritten or rebound. This preserves the provenance of each capture.
The generic Rust validator result carries no DS/DNSKEY-specific failure cause,
so the disposition is to retain EDE 6 for generic bogus failures and reserve
EDE 9 for a typed, proven cause. That decision remains pending independent
DNSSEC review.

The private original report is bound to capture source
`0515bfe17e63bfa76816a4cc54600f0e984f3947` and SHA-256
`5babb5f4367ac62ada268994ac56116ffc47c15c8529cefa3ea0610340afbde5`. Its
capture-time candidate binding is report SHA-256
`cd6693dbbde3bc62561a6dbe9814b21bd68e7f7910d50fc317a800c097274bb7` at
capture `37f77426a84d1164724bd4173804d2fe23765401`. The current Rust report
SHA-256 is
`0732ad889de19be35058cf87ee6ed77d6b935a4c2433daf96a2add8ea3ec8e37`.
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

The current-source handoff verifies 52 processes, 26 cases, 142 resolver
replies, 442 physical upstream exchanges and 14 iteration-boundary processes.
It accepts no new corpus IDs. The source refresh retains three compatibility
differences, seven Q040 scope gaps, independent DNSSEC review and slice
acceptance as open work. Aggressive RFC 8198 synthesis remains disabled.
