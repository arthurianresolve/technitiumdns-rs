# Ordinary signed denial replay at `608c18b5`

The daemon received **59 of the 97 questions** in the [Q040 corpus](../RFC8198-REVIEW-CORPUS.json)
across 77 profiles. Two passes in opposite order used 154 fresh processes,
322 client replies and 878 observed upstream exchanges. These runs cover
all 40 IDs in the earlier library mapping and 19 additional IDs. They
leave 38 IDs outside this schedule. Execution counts describe the questions
sent. Two profiles reached a timeout, and the engine refused direct RRSIG
controls before resolver dispatch.

[Question and proof plan](plan.json) · [Daemon build](build.json) ·
[Typed observations](report.json.gz) · [Independent review status](../RFC8198-REVIEW.md)

## Coverage

| Corpus family | IDs exercised | Profiles per pass | Outstanding IDs or limits |
| --- | ---: | ---: | --- |
| NSEC-EXACT | 6/6 | 10 | Five exact-owner NSEC bitmaps. RRSIG dispatch is a separate control. |
| NSEC-NAME | 6/6 | 6 | Ordinary name error and missing proof roles. |
| ENT | 5/5 | 5 | Includes the published empty NSEC3 bitmap and parent wildcard control. |
| CANONICAL | 6/6 | 7 | Separate parent and sibling controls. Nested-zone signer ownership remains open. |
| DS-CUT | 5/7 | 7 | Child-apex and mixed parent/child cases remain. |
| DNAME | 4/6 | 6 | Descendant redirection and CNAME terminal denial remain. |
| NSEC3-ROLES | 6/6 | 8 | Includes separate missing closest, next-closer and wildcard roles. |
| NSEC3-OPTOUT | 4/6 | 4 | Unsigned referral and synthesis remain. |
| NSEC3-SHAPE | 6/7 | 12 | Multiple complete parameter sets remain. Unknown algorithm and flags yielded timeout diagnostics. |
| AUTHENTICATION | 7/7 | 8 | Separate expired and future signatures. |
| WIRE | 4/6 | 4 | Wire limits and client metadata remain. |
| LIFETIME, ISOLATION, BUDGET, LIFECYCLE and DS-REUSE-RECEIVED-TTL | 0/29 | 0 | All five families remain outside this daemon replay. |

The schedule uses each listed ID's exact question and base request flags
unless the corpus overrides them. It exercises ordinary validation in
one UDP forwarding view. Per-family variations, proof-store state,
controlled clock boundaries, pinned Technitium comparisons, S10 rollover,
MC/DC and independent approval remain open. No aggressive synthesis or
proof admission is enabled.

## What the two passes establish

Each pass returned 30 NOERROR, 34 NXDOMAIN, 92 SERVFAIL and five REFUSED
responses. The [offline verifier](../../../tools/reference/verify_denial_corpus.py)
checks the corpus verdicts separately from daemon-specific diagnostics and
peer work. The same classifications and diagnostic codes held in reverse
order. Shared-RRset signature checks use the signer and signed owner, including
the pre-expansion wildcard. Key material is synthetic and ephemeral.

- The wildcard-positive request was `a.z.w.example. MX`. The client received
  the signed MX answer with AD clear. The complete opt-out DS proof for
  `c.example.` returned NOERROR with AD clear. Omitting the closest provable
  encloser returned SERVFAIL. The published intervals, flags, parameters
  and bitmap constraints come from the corpus. Signatures are current
  Ed25519 fixtures, distinct from the expired RFC examples.
- Both NSEC and NSEC3 proved A NODATA at `redir.corpus.example.` with AD set.
  Both rejected denial below that DNAME. The direct DNAME control returned
  the signed target. The valid NSEC3 shape returned authenticated NXDOMAIN
  for `absent.corpus.example. A`.
- The good and mismatched DS controls shared the same root, DNSKEYs, signed
  SOA and leaf proofs in distinct processes. Changing only the signed parent
  DS changed authenticated NXDOMAIN to SERVFAIL. All other profiles used
  independent roots, for 152 distinct trust anchors across the two passes.
- All 77 cold requests per pass reached the peer. Of 77 identical repeat
  questions, 75 produced no new peer activity. The expired and future
  signature controls each repeated the leaf request. A quiet repeat after
  SERVFAIL alone cannot establish successful negative caching.
- After the complete NSEC and NSEC3 controls, `absent35.corpus.example. A`
  fell within the same intervals as the first question. Each new name
  caused one leaf request and one DNSKEY request per pass. The peer
  returned the same signed proof material. No cross-name synthesis occurred.
- The [engine](../../../crates/tdns-engine/src/lib.rs) refuses RRSIG questions
  before dispatch. All ten probes returned REFUSED without a peer event,
  following an observed NSEC control in the same process. Only the
  [library tests](../../../crates/tdns-resolver/tests/denial_review.rs)
  exercise RRSIG NODATA rejection inside the validator.
- An unknown hash algorithm or disallowed flag yielded SERVFAIL with EDE 0
  after about 2.5 seconds and EDE 22/13 on the repeat. Only the leaf reached
  the peer. These are timeout observations. The checked client response
  alone cannot prove rejection by the validator. The class mismatch also
  stopped without a DNSKEY request. Keep these paths separate from signed
  proof evaluation.

## Reproduction

The [capture harness](../../../tools/reference/capture_denial_corpus.py)
at `0d52ec6c` ran the stock fixture-root daemon from `608c18b5`, built with
locked offline Rust 1.99.1. The daemon shares the runtime objects recorded
in the build manifest. The development-only capture used dnspython 2.9.2
and cryptography 51.0.1. The [fixture generator](../../../tools/reference/denial_corpus_fixture.py)
checks signatures and delegation bindings before use. Private keys remain
in memory. The report retains typed observations and digests, with no raw
packets. Offline verification checks these records and their provenance.
A new capture is needed to repeat the independent signature operations.

Run the following from the repository root with full history.

```sh
python3 -B tools/reference/verify_denial_corpus.py
PYTHONPATH=tools/reference python3 -B -m unittest test_denial_corpus test_archive_qualification
```

For a live repeat use the matching retained binary, a fresh output directory
and a host that allows isolated user and network namespaces.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_denial_corpus.py \
  --binary "$TDNS_FIXTURE_DAEMON" \
  --build evidence/s05/denial-corpus-608c18b5/build.json \
  --output "$NEW_PRIVATE_OUTPUT"
```

Early fixture pilots omitted two published successor values, tried a
typed constructor that disallowed the zero-length successor and treated
direct RRSIG requests as resolver queries. The final plan uses the
published intervals, a separately signed generic record for the empty
successor and distinct dispatch controls. Only the two complete runs
against that committed plan contribute to the totals above.
