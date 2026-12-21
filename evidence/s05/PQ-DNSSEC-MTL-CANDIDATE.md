# Algorithm 19 verifier and response integration candidate

Case `S05-PQ-DNSSEC-001` (Q044). Algorithm 19 is now represented separately
from algorithm 18 and verified with RustCrypto ML-DSA-44 and cSHAKE128. This
is resolver validation work; authoritative signing, SigTag negotiation and
production acceptance remain open.

The original local candidate `cf26740` had a process-wide ladder cache. An
independent synthetic DNS response reproduces a false Bogus result when its
A data precedes AAAA data but the full AAAA RRSIG precedes the condensed A
RRSIG, as permitted by draft-07 section 5.4. The corrected validator gathers
signed ladders across response sections before grouping RRsets, authenticates
each selected ladder with the current DNSKEY, and restores a full signature
on a successfully verified condensed RRSIG before caching or serving it.
The identical regression passes after the correction, including mismatched
parent DS and corrupted ladder controls. Raw before/after logs remain in
`.reference/q044-mtl-order-before.log` and `q044-mtl-order-after.log`.

Each validating handle now owns its ladder cache; recursive clones share only
that context. Exact public-key bytes and SID identify entries. Both entry
count (64) and accounted key/encoding/rung bytes (1 MiB) are bounded. The cache
memoizes cryptographic verification only: ordinary DNSKEY authentication,
revocation, RRSIG metadata and expiry checks still run before use. Raw
public-key verification is stateless. Tests check context isolation, wrong
key, changed message, malformed input, corruption after a cached success,
response-ladder selection and eviction. MC/DC remains unmeasured.

## Independent inputs

- VeriSign MTL commit `50ad05300c9969a9fc968448eed1971c642bb39f`,
  `test/mtltest_test_vectors.h`, supplies the public `PUBKEY`, `MSG`,
  `FULL_SIG` and `CONDENSED_SIG` macros. Rust verifies the 2,808-byte full
  signature and its 156-byte condensed counterpart. The extracted public
  fixture retains the upstream Clear BSD licence. No private-key macro was
  copied into the fixture.
- [The independent wire generator](../../tools/reference/generate_mtl_dnssec.py)
  uses OpenSSL 3.5.10 for ML-DSA-44 and PyCryptodome 3.23.0 for cSHAKE128.
  It does not import candidate Rust code. Its DNSKEY and A/AAAA fixtures,
  including a deduplicated response, have public hashes and tool versions in
  [the provenance file](../../vendor/hickory-proto/src/dnssec/testdata/mtl_wire_provenance.json).
  The disposable signing key remains under `.reference/`.
- An initial generator attempt used expiration 4,000,000,000, outside the
  serial-number comparison window at the test date. That fixture was rejected
  and replaced with inception 1,700,000,000 and expiration 2,100,000,000 before
  the product comparison. This was a fixture error, not a validator defect.

## Regression scope

The protocol unit tests, signed-parent-DS adapter regression and expanded
daemon workload are separate evidence. The daemon suite adds ten algorithm-19
workloads: valid and corrupted leaf signatures, expired leaf and DNSKEY
signatures, corrupt and missing DNSKEY proof, and valid/invalid NODATA and
NXDOMAIN. The historical workload name `dnssec_unsupported_ds_19` is retained
for traceability; its mismatched DS now requires Bogus because 19 is supported.
Its original Insecure result remains in the historical 32-workload reports.
The pre-update assertion failure at `cf26740` was reproduced in
`.reference/q044-mtl-before.log`.

A clean-source daemon replay and final workspace checks are pending for this
increment. The independent wire regression passes; it is not a live NSD or
Unbound served-zone interoperability result. Q044, independent compatibility
review, current integrated S05/S06 acceptance, signing, rollover, optional
authenticated-DS require-PQ policy and S15 qualification remain open.
