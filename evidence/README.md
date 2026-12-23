# Verification evidence

Start with the [slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
and [behaviour questions](../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv).
A report describes the source, inputs, build and schedule it names. Some
archived filenames contain `current`. Use the source checks below to determine
which reports still apply to the checked-out runtime.

For the latest checks on the accepted S00–S02 and S04 scopes and the
open S03 gate, see the [S00–S04 revalidation](S00-S04-REVALIDATION.md).

## Review by scope

| Scope | Entry point | Review status |
| --- | --- | --- |
| S00–S02 | [Reference and TTL](s00/review-2026-12-15/ACCEPTANCE.md), [workspace](s01/REVIEW.md), [codecs](s02/ACCEPTANCE.md) | Accepted for the recorded scopes. |
| S03 | [Transport review](s03/EXIT.md), [wildcard UDP](s03/FOLLOWUP-2026-12-22.md), [current daemon coverage](s03/current/README.md#shared-slot-measurements-and-isolated-pairs), [earlier builds](s03/DECISIONS.md#s03-pair-counts-by-build) | Open. Q045 needs independent review. The release MC/DC denominator remains unmeasured. |
| S04 | [Policy review](s04/REVIEW-02.md) | Accepted for its reviewed scope. The internal per-feed clock observation remains open. |
| S05 | [Integrated forwarding](s05/ETCHDNS-FORWARDING.md#reproduction-and-review), [TTL-zero denial](s05/RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9), [IPv6 encrypted denials](s05/ipv6-encrypted-zero-denial/README.md), [DNSSEC](s05/PQ-DNSSEC-READINESS.md) | Open. Q027, Q033, Q043 and Q044 still require work. See the [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md). |
| S06 | [Authority review](s06/EXIT.md), [integrated handoff](../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) | Open for integration. The earlier acceptance covers its original subset. |
| S07 | [UPDATE permissions](s07/UPDATE-PERMISSION.md), [zone transfers](s07/ZONE-TRANSFER.md) | Partial original-server observations. Q038 remains open. |
| S15 | [Warm-cache peer checks](s15/WARM-CACHE-PEER.md), [VM108 mixed-TTL trials](s15/vm108-cache-qualification/README.md) | Candidate diagnostics. Q042 and release qualification remain open. |
| Optional DNSCrypt | [Review](dnscrypt/REVIEW.md), [decision records](dnscrypt/DECISIONS.md) | Separate feature configuration. Independent review remains open. |

For Q043, the [S05 campaign summary](s05/EVIDENCE-SYNERGIES.md) links the
route and cache checks, including [source-zero coexistence and independent
expiry across views](s05/source-zero-views/README.md). The adjudication
queue tracks remaining evidence separately from reviewer decisions.

## Offline verification

Use a clean checkout with full Git history. From the repository root run

```sh
python3 -B tools/reference/verify_evidence.py
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
```

The [verifier](../tools/reference/verify_evidence.py) checks historical
records against their captured revisions and selected replays against the
checked-out sources. It also checks the [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
A successful check leaves independent review and slice acceptance separate.

For new captures follow the [reference guide](../tools/reference/README.md)
and [verification protocol](../technitiumdns-rs/Technitium-Rust-Architecture.md#6-behavioural-verification).
Keep raw traces, binaries and private configuration outside Git. Preserve
frozen original expectations and publish reviewed synthetic reports in a
new revision-specific location.
