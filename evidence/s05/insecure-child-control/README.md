# Independent insecure-child completion control

## Current-source replay at `c53c702f`

The current-source [report](c53c702f-report.json.gz) uses the source-bound
stock build recorded in [`00567608-build.json`](00567608-build.json). Eight
fresh daemons reproduced 40 resolver replies, 40 live local-authority controls
and 104 physical upstream exchanges across checked-first and unchecked-first
orders. It adds no accepted corpus IDs. The bare-referral difference, other
Q040 scope gaps, independent DNSSEC review and slice acceptance remain open.


The [control at `1618ca97`](1618ca97-report.json.gz) used the
[stock build from `a286832d`](../denial-corpus-a286832d/build.json)
shared with the [signed comparisons](../signed-original-1618ca97/README.md).
Eight daemons reproduced 40 resolver replies, 40 local controls and
104 peer exchanges. The bare-referral difference remains open.

## Before the connection pool documentation update

The [previous capture](ad6263d4-report.json.gz) used the
[admission source build](../denial-corpus-e0250dfb/build.json).

## Before the admission documentation update

The [descriptor-reporting replay](2cb17e64-report.json.gz) used this
[stock build](2cb17e64-build.json). Eight fresh daemons verified 40
resolver replies, 40 local controls and 104 peer exchanges. These cases
exercise ordinary child completion. Bare recursive-peer referrals
remain a separate finding.

## Before descriptor reporting

The [post-admission control](444c2cfe-report.json.gz) shares the
[audited build](../denial-corpus-7212323b/build.json) with the
[signed comparisons](../signed-original-444c2cfe/README.md). Eight new
processes reproduced 40 resolver replies, 40 local controls and 104 peer
exchanges. The separate bare-referral difference remains open.

## Before the UDP admission fix

The [post-reload replay](1029825c-report.json.gz) and [build receipt](1029825c-build.json)
bind eight new processes to runtime `1029825c`. They reproduced all 40
resolver replies, 40 local controls and 104 peer exchanges. Review of
the bare referral remains open.

## Earlier capture at `36937aa4`

The [replay at `36937aa4`](36937aa4-report.json.gz) and [build receipt](0ffdc971-build.json)
bind eight fresh daemons to 40 resolver replies, 40 local authority controls
and 104 peer exchanges. This completes the iterative lookup control.
The bare recursive-peer referral remains a separate difference.

The [previous replay](0ffdc971-report.json.gz) used earlier fixture inputs.
The new capture checks the updated denial and lifetime source files
against the same Rust runtime at `0ffdc971`.

## Earlier observations and fixture

Case: `S05-VALIDATION-002/R8198-NSEC3-OPTOUT/complete-unsigned-referral`.
This supplements the bare-referral observation in the
[ordinary denial handoff](../denial-handoff/README.md). It exercises a complete
iterative lookup through three isolated authorities rather than treating a
referral from a recursive peer as a completed answer.

The [fixed inputs](inputs.json) declare the RFC 5155 Appendix B closest-encloser
and opt-out proof records independently of Rust output. A synthetic root signs
the parent delegation. The parent signs its own DNSKEY and the parent-side DS
absence or presence. The child supplies an unsigned MX answer. Every signature
is independently checked by dnspython before the daemon starts; only synthetic
projections, hashes and public build metadata enter Git. Private keys and raw
captures remain local.

The [capture at `a0ed595b`](report.json.gz) uses a fresh, source-bound fixture-root
daemon and eight independent trust roots. Four profiles run in both checked-first
and unchecked-first order. Five reads per process test cold and warm lookup,
the other CD setting, and retention of the first setting. Each resolver reply
is followed by a live local-authority query from the same client address.

| Parent proof | Checked result | CD inspection |
| --- | --- | --- |
| Complete closest encloser and covering opt-out interval | Complete MX, AD clear | Complete MX, AD clear |
| Closest encloser missing | SERVFAIL, AD clear | Complete MX, AD clear |
| Covering interval lacks opt-out | SERVFAIL, AD clear | Complete MX, AD clear |
| Positive parent DS but child remains unsigned | SERVFAIL, AD clear | Complete MX, AD clear |

All 40 resolver replies, 40 authority controls and 104 physical exchanges pass
the [verifier](../../../tools/reference/verify_insecure_child.py). DS is obtained
from the parent, DNSKEY from its own authority, and checked reads following CD
still obtain the parent proof rather than trusting an unchecked cache hit.
Warm reads make no new peer work. Checked-first processes retain one charged
raw response; unchecked-first processes retain two cache variants. A cached
bogus response remains unusable as a checked success.

The initial comparator incorrectly required NOERROR to have no EDE. The
pre-existing `S05-NEGATIVE-SEMANTIC` contract already specifies CD inspection
with EDE 6 after a failure is known, consistent with RFC 8914. The corrected
comparator enforces that diagnostic, AD clearing and the unchanged checked
failure. The capture bytes were preserved. The initial comparator and its
failed run remain local for reproduction.

Resource collection retains busy or unavailable samples before the observed
quiescent sample. Missing data is never converted to zero. Mutation tests cover
incorrect AD, CD cache contamination, child-side DS, missing closest-encloser
proof, missing observer controls, signature-owner substitution, warm peer work,
local-authority interference, unavailable resource samples and build identity.
Source tests bind transitive local imports while preserving historical inputs.

This closes the missing independent child-completion observation. It does not
approve the bare-referral behavior, any compatibility deviation, Q040, a corpus
ID, MC/DC pair or slice acceptance. No aggressive synthesis is enabled. These
observations retain their measured revision; later Rust source changes require
a fresh daemon and new captures.

## Runtime and historical cohorts

The earlier [build receipt](build.json) and [verification record](verification.json)
bind the full runtime after the TTL, bounded SIEVE and filtering changes. The verifier
separately pins the report, executable and transitive capture dependencies.
The accompanying [denial handoff](../denial-handoff/README.md) was repeated
against the same frozen executable.

The earlier TTL-era [report](84ffeb64-report.json.gz),
[build receipt](84ffeb64-build.json) and
[verification record](verification-84ffeb64.json) retain their own identities.
Explicit historical replay checks them against that producer and cannot
qualify the current runtime. Neither capture metadata nor a historical source
SHA can select replacement expectations.

The [pre-filtering report](88da9372-report.json.gz),
[build receipt](88da9372-build.json) and
[verification record](verification-88da9372.json) likewise preserve the successful
`88da9372` observations. The live `dev` branch advanced to `ef475e9c` during
verification, so the daemon was rebuilt and the capture repeated at the merged
`a0ed595b` runtime. Both historical cohorts require explicit selection and
retain zero current-runtime credit.

The offline verifier and mutation tests use the Python standard library:

```sh
python3 -B tools/reference/verify_insecure_child.py
PYTHONPATH=tools/reference python3 -B -m unittest test_insecure_child test_insecure_child_sources test_archive_qualification test_s05_followups
```

Fresh capture requires isolated loopback, dnspython 2.9.2, cryptography 51.0.1
and a source-matched fixture-root daemon. The capture producer requires a new
output directory and retains the parent namespace identity for isolation checks.
