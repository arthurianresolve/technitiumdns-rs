# Verification evidence

Start with the [slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
and [behaviour questions](../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv).
A report describes the source, inputs, build and schedule it names. Some
archived filenames contain `current`. Use the source checks below to determine
which reports still apply to the checked-out runtime.

The [S00–S04 revalidation](S00-S04-REVALIDATION.md) records the earlier
`b83dc4c1` runtime. For the later transport, pool and admission changes,
start with the [S03 follow-up](s03/OPERATIONAL-FOLLOWUP-2026-12-24.md).
The [release inventory](s03/current-refresh-1773846f/README.md) separates
the new build from the [archived daemon ledgers](s03/current/README.md).

## Review by scope

| Scope | Entry point | Review status |
| --- | --- | --- |
| S00–S02 | [Reference and TTL](s00/review-2026-12-15/ACCEPTANCE.md), [workspace](s01/REVIEW.md), [codecs](s02/ACCEPTANCE.md) | Accepted for the recorded scopes. |
| S03 | [Transport review](s03/EXIT.md), [two-interface UDP](s03/multi-interface-udp/README.md), [admission options](s03/client-admission-cli/README.md), [listener sockets](s03/listener-socket-pairs/README.md) | Open. The admission and listener campaigns each report four candidate pairs. Independent review, Q045 and the release MC/DC denominator remain open. |
| S04 | [Policy review](s04/REVIEW-02.md) | Accepted for its reviewed scope. The internal per-feed clock observation remains open. |
| S05 | [Forwarding index](s05/forwarding-index-current/README.md), [cache admission](s05/admission-cache-current/README.md), [cache state](s05/cache-state-current/README.md), [forwarder trials](s05/ETCHDNS-FORWARDING.md#release-replay-at-056dcffc), [DNSSEC](s05/PQ-DNSSEC-READINESS.md) | Open. The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) distinguishes scoped replays, outstanding evidence and reviewer decisions. |
| S06 | [Authority review](s06/EXIT.md), [routing and referrals](s06/native-integration-admission-refresh/README.md), [integrated handoff](../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) | Open for integration. The earlier acceptance covers its original subset. |
| S07 | [UPDATE permissions](s07/UPDATE-PERMISSION.md), [zone transfers](s07/ZONE-TRANSFER.md) | Partial original-server observations. Q038 remains open. |
| S15 | [Warm-cache peer checks](s15/WARM-CACHE-PEER.md), [VM108 mixed-TTL trials](s15/vm108-cache-qualification/README.md) | Candidate diagnostics. Q042 and release qualification remain open. |
| Optional DNSCrypt | [Review](dnscrypt/REVIEW.md), [decision records](dnscrypt/DECISIONS.md) | Separate feature configuration. Independent review remains open. |

The [UDP reply trials](s03/udp-reply-evaluation/README.md) and
[concurrent receive trials](s03/udp-reply-evaluation/CONCURRENT.md) support
retaining the existing daemon path. For Q027 and Q043, see the [scoped denial history](s05/RESOLVER-STALE-ZERO-DENIAL.md)
and [IPv6 encrypted denials](s05/ipv6-encrypted-zero-denial/README.md).
For Q043, the [S05 campaign summary](s05/EVIDENCE-SYNERGIES.md) links the
route and cache checks, including [source-zero coexistence and independent
expiry across views](s05/source-zero-views/README.md). The adjudication
queue tracks remaining evidence separately from reviewer decisions.

## Offline verification

Run the checks separately from the root of a clean checkout with full Git
history. The [reference checker tests](s03/EVIDENCE-QUALIFICATION.md) exercise
both archived reports and rejection of changed inputs. Passing those tests
does not qualify the current runtime. The integrated verifier stops when
the runtime differs from `68700e9a`, after checking the newer scoped
campaigns. Checks after that guard have not run in that invocation.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest discover -s tools/reference
python3 -B tools/reference/verify_forwarder_trials.py
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
python3 -B tools/reference/verify_evidence.py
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
