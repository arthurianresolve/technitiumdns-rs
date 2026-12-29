# Signed-negative peer-work mismatch

The [corrected diagnostic run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52471061908/job/162322599745)
at `5e86237ffeba2c33166947639f299e35cc3e69a1` correctly failed both the
legacy zero-cap step and the signed-negative comparison. Its failure did
not prevent diagnostic artifact upload. Both synthetic signed runs and
their provenance were retained, allowing the first signed mismatch to be
identified without changing the comparator.

| Scenario | Required candidate peer count | Observed in each of two runs |
|---|---:|---:|
| nodata | 9 | 8 |
| bad_denial | 11 | 10 |
| nxdomain | 9 | 8 |
| bad_nxdomain | 12 | 11 |
| wrong_nodata_bitmap | 9 | 8 |
| wrong_nxdomain_interval | 9 | 8 |

All peer rows retain the eight required fields: listener, CD, ECS, DO,
name, RD, source and type. The combined shape/count guard fails on count.
Comparing the query multisets with the archived candidate shows the same
removed exchange in all six scenarios: `lab.example.com.`, DNSKEY (type 48),
DoT listener `127.0.0.12:8854`, DO=true and CD=true. No query tuple was added.
This comparison describes peer observations; it does not establish that
the remaining client, proof, lifetime and work assertions all pass.

The relevant case is `S05-VALIDATION-002`. The existing assertions and
frozen original expectations remain intact. Diagnose the missing repeated
key fetch against validation/cache lifetime and independently compare
client results before deciding whether this is an intended reuse difference
or a regression. No replacement signed-negative report was installed, no
comparison baseline advanced and no compatibility approval was granted.

Artifact `18124715371` matches GitHub's archive digest
`615b3a02b89b0bee855b4d9d78c104a00d3b05519eed031a9cca2a6c446c7f5c`.
The raw synthetic runs are development-only under
`.reference/native-source-5e86237f/native-source-refresh/signed.Qw3m0Q/`.
The [zero-cap comparison](ZERO-CAP-READINESS-5E86237F.md) was also retained
by this corrected artifact selection and repeats the locally observed
readiness mismatch. The workflow now reports these failures explicitly.
