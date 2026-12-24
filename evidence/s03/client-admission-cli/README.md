# Encrypted-client admission option decisions

`S03-CLIENT-FAIRNESS-001/cli` supplies **four candidate condition pairs**
for the changed runtime. Accepted pair credit remains zero. These observations
do not establish an overall MC/DC percentage or close S03.

The [report](report.json) records 20 distinct daemon processes: five cases,
two repetitions, and an instrumented and ordinary process for each case.
It binds the source snapshot at `1773846f0769d4642aa1a82e06cb0e51c7d38d47`,
the [current inventory](../current-refresh-1773846f/README.md), source spans,
actual arguments, expected outcomes, executable digests, one invocation per
instrumented case, and raw profile/export digests. Both executables match
their corresponding source-bound inventory or multi-interface record. The
production runtime is unchanged from that snapshot.

The measured guard at `crates/tdnsd/src/main.rs:394` is
`(A || B || C) && D`: A, B and C test presence of the per-client connection,
request and resolver-waiter options; D is `!encrypted_listener`. Actual
compiled branch indices are 93–96 in the single mapped `arguments` occurrence
identified by the report. No other generic or historical copy is credited.

| Case suffix | A | B | C | D | Guard outcome | Prescribed application outcome |
| --- | --- | --- | --- | --- | --- | --- |
| `base` | F | F | F | skipped | F | Admin and UDP DNS readiness, clean termination |
| `connection` | T | skipped | skipped | T | T | Exit 2 with the encrypted-listener policy error |
| `stream` | F | T | skipped | T | T | Same prescribed policy rejection |
| `waiter` | F | F | T | T | T | Same prescribed policy rejection |
| `listener` | T | skipped | skipped | F | F | Pass this guard, then exit 1 for the deliberately absent TLS certificate |

The first three candidates compare `base` with each option-only case. The
fourth compares `connection` with `listener`. The report keeps skipped
evaluations at zero counts; it does not fabricate runtime values for them.
Its separate fixed-input proposal comes from the explicit arguments and
the source's immutable `Option` presence tests and precomputed listener flag.
That logical completion requires independent source/rule review. The
`listener` case establishes no TLS handshake, DNS dispatch or service-readiness
claim. Its later fixture error is prescribed, rather than a passing listener
startup. The review must assess whether this case satisfies the declared
application assertion boundary for the proposed pair.

## Verification

The retained collector and observations were recovered from the existing
worktree without changing or rerunning the earlier capture. All ten compressed
raw profiles were reprocessed with the recorded LLVM tools;
each reconstructed export matched its retained bytes and digest. The audit
checks the executable and LLVM identities, exact source spans, condition
kind, file, function identity, invocation count and primitive counts. It can
run from another worktree using the actual mapping's recorded source path.
This is a reproducibility check by the implementation agent, not independent
approval of the observer, compiler mapping or source proof.

The verifier has 26 rejection controls for changed identities, failed cases,
missing observations, duplicate processes, wrong counts or mappings, invented
skipped evaluations, borrowed ordinary-build profiles and fabricated coverage
claims. Six unit tests additionally check current-runtime rejection and raw
function/source attribution. The main evidence verifier checks this record
before its existing integrated-forwarder freshness guard; that guard still
rejects the older runtime evidence.

```sh
python3 tools/reference/verify_s03_client_admission_cli.py \
  evidence/s03/client-admission-cli/report.json
PYTHONPATH=tools/reference python3 -m unittest test_s03_client_admission_cli
python3 tools/reference/verify_s03_client_admission_cli.py \
  evidence/s03/client-admission-cli/report.json \
  --work RETAINED_CAPTURE --binary RETAINED_BUILD/target/release/tdnsd
```

Raw artifacts remain outside Git. The audited copy is under
`.reference/client-admission-cli-audit`; its original is
`.reference/s03-client-admission-cli-v3` in the retained build worktree.
The [collector](../../../tools/decision-coverage/s03_client_admission_cli.py)
requires that build's source checkout and a private loopback-only network
namespace. A new build needs its own source-bound inventory and ordinary
control; it must not reuse these executable identities or observations.

Operational admission, transport, resolver and connection-pool decisions
remain separate obligations. The four ambiguous mapping names, 120 counterless
functions, source/vendor classifications and complete critical denominator
remain open. These candidates are separate from the historical 265-pair
ledger and must not be added to its total.
