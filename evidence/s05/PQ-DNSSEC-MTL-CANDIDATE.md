# Algorithm 19 verifier and response integration candidate

Case `S05-PQ-DNSSEC-001` (Q044). Algorithm 19 is now represented separately
from algorithm 18 and verified with RustCrypto ML-DSA-44 and cSHAKE128. This
is resolver validation work; authoritative signing, SigTag negotiation and
production acceptance remain open.

The [fork replay at `48af38e9`](pq-dnssec-mtl-forks-48af38e.json) used
the [default cache daemon](cache-default-48af38e9/README.md) and the same
MTL-NSD and MTL-Unbound binaries and signed fixture as the
[previous replay](pq-dnssec-mtl-forks-d91aae8.json). The 12 isolated trials
matched all 60 direct and 24 downstream replies. Only process and namespace
identifiers changed in the trials. The [separate rollover checks](DNSSEC-REPLAY-A7330B6F.md)
verified two five-phase ZSK runs and four KSK trials at `a7330b6f`.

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

## Source-bound daemon replay

Two fresh isolated daemon runs passed all **42 workloads** at
`e55fb8fae8ef9e2f49adfa59f2a50b4f8d065545`, with Rust 1.99.1 and locked offline
dependencies. The [typed record](pq-dnssec-mtl-e55fb8f.json) retains both run
manifests, binary hashes and the runtime source snapshot. The test PIDs were
3513164 and 3514560; each run had only a loopback interface and a network
namespace distinct from its parent. Namespace inode reuse between runs is
permitted and was observed.

Thirty-one historical cases retain exactly the `66f2fb9` typed outcomes.
The mismatched algorithm-19 DS now yields Bogus, as required for a supported
algorithm. Ten new algorithm-19 cases match their algorithm-18 counterparts
for AD/CD, response codes, EDE, denial semantics, peer counts and UDP-to-TCP
fallback. The offline verifier checks this correspondence, source binding,
run identity and the SHA-256 of the public record. It does not derive new
expected outcomes from the candidate output.

Raw runs remain in `.reference/q044-dnssec-algorithm-runs/` under
`run-3513164-1797821838289698115` and `run-3514560-1797821876477754798`.
The existing reproduction command in the
[earlier route record](PQ-DNSSEC-32-WORKLOAD-66F2FB9.md) runs the expanded
suite. Disposable signing keys, traces and daemon logs remain outside Git.

## Operational evidence refresh

At the same source revision, two fresh runs passed each of:

- [TTL-zero scoped denial](resolver-ecs-zero-denial-native-current-e55fb8f/comparison.json),
  with nine comparator controls and independently checked original packets.
- [EDNS timeout fallback](resolver-timeout-fallback-native-current-e55fb8f/comparison.json),
  retaining the original cold/warm peer counts `[2, 0]` and nine controls.
- [Late plain-reply cache publication](resolver-plain-late-cache-current-e55fb8f.json),
  using a disposable instrumented daemon. Both processes retained one fresh
  complete entry after the late plain reply; all six controls rejected changes.

Earlier records remain historical. This capture binds the complete
`crates` and `vendor` trees, Cargo files, toolchain, optional `.cargo` settings
and provenance checker. Four focused checker regressions cover modified and
untracked vendor code, build settings, missing snapshots and historical
verification. An initial checker assumed `.cargo` was tracked; the repository
has no such tree. That harness failure was corrected by recording absence
explicitly and rejecting ignored local settings before these captures.

The independent wire and daemon results do not establish live NSD or Unbound
served-zone interoperability. Q044, independent compatibility review,
integrated S05/S06 acceptance, signing, rollover, optional authenticated-DS
require-PQ policy and S15 qualification remain open.

## Verification

At `e55fb8f`, locked offline Rust 1.99.1 workspace build and tests pass:
**952 passed, 0 failed, 13 ignored**. The two isolated 42-workload DNSSEC runs
are separate from that ordinary suite. Workspace Clippy passes with warnings
denied. The standalone Hickory network suite passes **43 DNSSEC tests** and
Clippy with warnings denied. Formatting and API-plan consistency checks pass;
upstream/client API source comparisons were not run for this change.
The updated offline evidence verifier passes **230 comparator tests**,
retains 70 pending deviation entries and checks 69 engineering dispositions;
those counts confer no independent review or acceptance.

## Refresh after the cache retry correction

At `edd819dc716d5d7f496744fa6ce6dd732bf5cac6`, two fresh isolated runs passed
all 42 workloads after the [stale retry fix](STALE-PROOF-RETRY-CANDIDATE.md).
Their summaries are identical, and all case outcomes equal the earlier
`e55fb8f` record. The [typed record at that source](pq-dnssec-mtl-edd819d.json) retains
both manifests, binary digests and complete runtime source provenance.
Test processes were 3607354 and 3607597. Raw runs remain under
`.reference/q044-dnssec-algorithm-runs/` in
`run-3607354-1797823338092799034` and `run-3607597-1797823348863983407`.

The same committed runtime passed fresh paired
[TTL-zero denial](resolver-ecs-zero-denial-native-current-edd819d/comparison.json)
and [EDNS timeout fallback](resolver-timeout-fallback-native-current-edd819d/comparison.json)
captures, each with nine rejected controls, and a fresh two-process
[late plain-reply cache observation](resolver-plain-late-cache-current-edd819d.json)
with six rejected controls. The verifier checks both revisions against their recorded runtime sources.
Historical lockfiles are checked against their recorded commits.

Locked offline Rust 1.99.1 workspace build and tests pass: **954 passed,
0 failed, 13 ignored**. Workspace Clippy passes with warnings denied. The
full isolated service replay also passes, including all eight original stale
scenarios. DNSCrypt has a separate [release source refresh](../dnscrypt/SOURCE-REFRESH-63C8E81.md).
The additional executions do not close Q044, live fork interoperability,
independent review, signing, rollover, require-PQ policy or release gates.

## Refresh after hybrid DoT and ECS policy coverage

The [42-workload record at `497990e`](pq-dnssec-mtl-497990e.json) is now
historical. At `cd5aa234382f98e50b418ce51c82af1401e42964`, two fresh isolated
processes passed all 42 workloads again with byte-identical typed summaries
and unchanged outcomes from `497990e`. The [archived record](pq-dnssec-mtl-cd5aa23.json)
retains both manifests, executable digests, network isolation and complete
runtime source binding. The same source has two passing 55-scenario
[advertised-PQ policy runs](PQ-DNSSEC-POLICY-CANDIDATE.md) across forwarding, conditional forwarding,
iteration, DoT and conditional DoT with hybrid TLS and capped ECS. The
offline verifier checks these records against the `cd5aa23` runtime. Policy review,
rollover, live fork interoperability and production qualification remain open.

## Live VeriSign fork comparison

At `5dc1b6f`, the native Rust resolver and two configurations of MTL-Unbound
validated the same LDNS-signed zone served by MTL-NSD. Rust used a named KSK,
a local parent DS and required-PQ validation. Unbound used the KSK as a stub-zone
anchor with experimental SigTag disabled or enabled. Each profile ran twice
with the original zone and twice with one A address changed after signing.
Each trial started a new authority and resolver in an isolated network namespace.
[Public signed zone](fixtures/q044-mtl-nsd/signed.zone) · [12 trials and 60 client outcomes](pq-dnssec-mtl-forks-5dc1b6f.json)

| Observation | Result |
|---|---|
| Direct authority probes | NSD set TC at a 1,232-byte UDP limit. TCP returned the complete answer. The A signature was 2,648 bytes with an absent, empty or mismatched SigTag. With a matching SID and covered index it was the same 124-byte condensed path. |
| Positive, altered and recovery controls | All three resolver profiles authenticated the original A and a second valid A. For the altered A both reads returned SERVFAIL with AD clear. Rust included EDE 6. |
| Authenticated NXDOMAIN | Both denial reads had AD set. Rust returned full NSEC and SOA proofs in 5,513 bytes, including 2,524 repeated ladder bytes. Both Unbound profiles returned a full NSEC proof followed by a condensed SOA proof in 2,992 bytes. |

MTL-LDNS `dab78dd7286e2922ed1ad0fb5141bc5f637438bb` generated the algorithm-19
KSK and ZSK and signed the synthetic zone for 2020–2035. Its
`ldns-verify-zone -k` independently verified the public zone against KSK 27243.
MTL-NSD 4.15.4 `a1b7e6262d8e4cfd6062aa5919e9c34b12ddc427` used
`--enable-draft-mtl` and OpenSSL 3.5.10. MTL-Unbound 1.26.3
`c2ba24792aaa93c0f090873a0c856fa4f4666c9f`, LDNS and the MTL library
`50ad05300c9969a9fc968448eed1971c642bb39f` used OpenSSL 4.0.4
`17b1bb350226597ba99c8670164dc63576f0d715`.

Run the offline checks with `python3 -B tools/reference/verify_evidence.py`.
For a fresh capture from a clean commit, supply the two fork build-tree
executables to `python3 -B tools/reference/check_mtl_forks.py --nsd PATH --unbound PATH`.
The capture requires Rust 1.99.1, the locked offline Cargo dependencies,
the fork runtime libraries and Linux user/network namespaces.

Draft-07 permits both denial encodings. Evaluate emitting an identical ladder
only in the first dependent RRSIG in wire order while retaining complete
cached proofs. Verify standalone answers, truncation, downstream validation
and cross-key rollover. The repeated client reads did not measure upstream
cache work. Pinned-C# comparison, Rust authoritative signing and independent
review remain open. [Draft-07 §5.4](https://www.ietf.org/archive/id/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07.html#section-5.4)

## Response-local ladder deduplication

At `72ac421`, the native resolver renders a complete algorithm-19 RRSIG first.
A later authenticated RRSIG with the same signer, key tag and identical signed
ladder carries only its own authentication path. The set of emitted ladders
starts empty for every reply and follows the selected answer and authority
records in wire order. Cache entries retain their full proofs. Direct RRSIG
queries keep the full form.

| Measured outcome on the same signed zone | Rust at `5dc1b6f` | Rust at `72ac421` | MTL-Unbound |
|---|---:|---:|---:|
| Authenticated NXDOMAIN over TCP | 5,513 bytes | 2,989 bytes | 2,992 bytes |
| Bytes in repeated signed ladders | 2,524 | 0 | 0 |

All 12 isolated fork trials passed again. On both denial reads the Rust TCP
reply contained a full NSEC proof followed by a condensed SOA proof. The
1,232-byte UDP schedule returned TC and no partial proof. Four Rust trials
each ran two fresh downstream MTL-Unbound processes forwarding to Rust over
TCP. With the fixture KSK, both denial reads and a standalone A authenticated.
With a changed anchor all three returned SERVFAIL with AD clear. These 24
downstream replies supplement the 60 direct client replies. The Rust
regression compares both cold and cached rendering to the independent wire
fixture, checks cached proof bytes and separates different signers, key tags,
proof status and ladder bytes. A live rollover, pinned C# comparison, MC/DC
and independent review remain open.
[Paired fork record](pq-dnssec-mtl-forks-72ac421.json) · [Renderer and regression](../../crates/tdns-resolver/src/reply.rs)

The source-bound [42-workload algorithm suite](pq-dnssec-algorithms-72ac421.json)
and [55-scenario policy suite](pq-dnssec-policy-72ac421.json) each passed twice.
The [BIND IPv6 forwarding trials](pq-dnssec-bind-ipv6-72ac421.json) and
[IPv4 iterative rerun](pq-dnssec-bind-iterative-72ac421.json) retained the
algorithm-18 outcomes. The first IPv6 capture was discarded when a concurrent
Cargo build replaced its executable. The published capture used a dedicated
build directory and verified the executable digest before and after the trials.

Locked offline Rust 1.99.1 workspace tests passed with default features (959
passed, 14 ignored) and with `tdnsd/dnscrypt` (964 passed, 14 ignored).
Strict all-target workspace Clippy passed for both builds. The explicit PQ
replays above ran separately from the ordinary workspace suites. The offline
evidence verifier passed 290 tests.

## Live ZSK rollover

Two isolated trials held the named child resolver, MTL-Unbound stub and MTL-NSD authority running across five SOA serials. Only the ZSK changed. Every phase used the same KSK trust anchor and DS, with a three-second RR TTL. Each resolver read the changing A record, the apex DNSKEY set, a second A record and an absent name in that order. The final phase allowed the independent resolver's 60-second bogus-cache lifetime to elapse. [Public zones and MTL-LDNS controls](fixtures/q044-mtl-rollover/README.md)

| Phase | Published ZSKs | Rust result for the second A record | Rust denial |
|---|---|---|---|
| Old | 8124 | AD, old key | NXDOMAIN with AD |
| Prepublish | 8124, 53749 | AD, old key | NXDOMAIN with AD |
| Activate | 8124, 53749 | AD, old key while the first A uses the new key | NXDOMAIN with AD |
| Retire | 53749 | SERVFAIL, EDE 6, AD clear for the old signature | NXDOMAIN with AD |
| Repair | 53749 | AD, new key | NXDOMAIN with AD |

The earlier child route returned SERVFAIL and EDE 6 on the valid dual-signed denial at activation and retirement. Hickory marked the selected SOA signature secure. The child route also required the unused signature to carry that mark. Runtime `23bea84` keeps the verified signature and discards an unverified alternative only when the same section has a secure signature for its owner, class and covered type. Unverified data and a sole unverified signature still fail. [Before](pq-dnssec-mtl-rollover-7e1a6c7.json) · [After](pq-dnssec-mtl-rollover-23bea84.json)

The MTL-Unbound denial contained a matching SOA and NSEC proof under a published key. At retirement, all four baseline and corrected trials also returned a supplemental old-key SOA with different ladder bytes from MTL-Unbound. The replay checks that additional path and SID against the fixture and records its full digest. The current-key proofs establish the expected denial. No pinned C# rollover observation is available. Authoritative signing and independent review remain open.

## Native DoT with a signed parent and ECS

At `50d220c`, Rust forwarded to VeriSign MTL-NSD 4.15.4 over IPv6 DoT with
`--tls-require-hybrid` and strict advertised-PQ validation. A synthetic
Ed25519 root authenticated the parent DS chain to the algorithm-19 child.
The fixture-enabled resolver trusted only that root. An OpenSSL control
verified the peer certificate, TLS 1.3, X25519MLKEM768 and ALPN `dot`.
[Public parent zones](fixtures/q044-mtl-dot/README.md) · [24 measured trials](pq-dnssec-mtl-dot-50d220c.json)

| Authority data | A lookup | Absent name |
|---|---|---|
| Signed child and matching DS | 192.0.2.19, AD set | NXDOMAIN, AD set |
| Altered A with original signature | SERVFAIL, EDE 6, AD clear | NXDOMAIN, AD set |
| Validly signed parent with mismatched child DS | SERVFAIL, EDE 6, AD clear | SERVFAIL, EDE 6, AD clear |

Two stock and two dnstap-enabled trials per scenario and ECS family produced
96 client replies. The full and condensed proofs matched the signed zone.
In all 12 dnstap traces, leaf queries carried /24 or /56 and DS and DNSKEY
queries omitted ECS. A second host in the same capped subnet received its own
ECS echo with global scope. Five direct SOA markers bracketed the four client
reads in each trace. All 24 warm intervals had zero resolver queries.
The mismatched-DS denial also triggered two NS lookups with capped ECS and
another DS lookup without ECS. Their peer-work comparison remains open in Q040.

For capture, build the [MTL-NSD fork](https://github.com/verisign/mtl-mode-nsd/tree/a1b7e6262d8e4cfd6062aa5919e9c34b12ddc427)
twice with OpenSSL 3.5.10, `--enable-draft-mtl --with-libevent=no`, and
respectively `--disable-dnstap` and `--enable-dnstap`. The observer used
fstrm_capture 0.6.1, protoc 3.21.12 and Python protobuf. Run from the Rust
repository root with user/network namespaces available.

```sh
python3 -B tools/reference/check_mtl_dot.py \
  --stock "$STOCK_BUILD/src/nsd" --observer "$DNSTAP_BUILD/src/nsd" \
  --collector "$(command -v fstrm_capture)" --protoc "$(command -v protoc)"
python3 -B tools/reference/verify_evidence.py
```

These trials cover one strict view, fixed DS data per process and native DoT.
Algorithm-19 DoH and independent policy review remain open.

## Parent DS changes with a warm resolver

A persistent strict resolver forwarded over hybrid IPv6 DoT while the same
VeriSign MTL-NSD process reloaded three signed parent publications. The child
KSK and signed A record stayed fixed. Direct DoT queries confirmed the parent
SOA serial, DS bytes and two-second DS TTL after each reload. Child records had
an eight-second TTL. Failure caching used ten seconds, with prefetch and stale
service disabled. [Public zones](fixtures/q044-mtl-ds-transition/README.md)

| Parent publication | Persistent resolver | Fresh resolver on the same configuration |
|---|---|---|
| 1 · Matching DS | Authenticated 192.0.2.19, TTL 8 | Initial cold lookup on the persistent process |
| 2 · Mismatched DS | After the prior DS TTL elapsed, the cached A still had AD and TTL 6 in all four trials. After the A expired, SERVFAIL, EDE 6, AD clear. | SERVFAIL, EDE 6, AD clear while the persistent resolver still returned the cached A |
| 3 · Restored DS | During failure backoff, SERVFAIL, EDE 6, AD clear. After backoff, authenticated 192.0.2.19, TTL 8. | Authenticated 192.0.2.19 while the persistent resolver still returned the cached failure |

Two trials per ECS family produced 28 client replies at `a1dd2c7`. [Measured timings and replies](pq-dnssec-mtl-parent-change-a1dd2c7.json)

Each warm/cold pair used the same host ECS. The resolver that primed the cache
also handled both post-expiry reads. The verifier bounds these reads with
monotonic timestamps and checks client fields and signature paths against the
fixed-DS controls. The daemon and authority binaries matched those controls byte for byte. The experiment measures client behavior through a DS
change with a fixed KSK. Upstream query counts during this schedule and independent policy review remain open.

```sh
python3 -B tools/reference/mtl_dot_parent_change.py --nsd "$STOCK_BUILD/src/nsd"
python3 -B tools/reference/verify_evidence.py
```

## Live KSK rollover

VeriSign MTL-NSD served six successive parent/child configurations over
hybrid IPv6 DoT. One fixture-enabled Rust resolver ran throughout. A second
resolver stopped and restarted with the same configuration while both DS
records were published. Both trusted only the synthetic Ed25519 root and
required a valid advertised-PQ path. The ZSK stayed fixed. [Public zones and independent MTL-LDNS checks](fixtures/q044-mtl-ksk/README.md)

| Child and parent state | A and DNSKEY lookups | Absent name |
|---|---|---|
| Original KSK 27243 and matching DS | Authenticated | NXDOMAIN with AD |
| Both KSKs and signatures, old DS only | Authenticated | NXDOMAIN with AD |
| Both DS records, including after restart | Authenticated | NXDOMAIN with AD |
| Replacement DS 11117 only, both signatures | Authenticated | NXDOMAIN with AD |
| Replacement DS only, both keys present, only retired key signs DNSKEY | SERVFAIL, EDE 6, AD clear | SERVFAIL, EDE 6, AD clear |
| Replacement KSK and its signature, matching DS | Authenticated | NXDOMAIN with AD |

Two trials per ECS family produced 144 replies at `3851edd`. All 24 reads in the retired-signature phase returned SERVFAIL and EDE 6. The binaries matched the earlier fixed-KSK DS-change run. [Source-bound results](pq-dnssec-mtl-ksk-3851edd.json)

The replay waits beyond the two-second record and failure-cache lifetimes
before reading each new configuration. Direct authority reads confirm both
SOA serials, the DS set, DNSKEY bytes and DNSKEY signatures. The offline check
recomputes each DS, compares returned signature paths and ladders with the
public zones, and checks restart identity and monotonic phase times.
These trials cover resolver validation. Authoritative signing, key publication
automation and independent policy review remain open.

```sh
python3 -B tools/reference/check_mtl_ksk.py --nsd "$STOCK_BUILD/src/nsd"
python3 -B tools/reference/verify_evidence.py
```

## Historical VeriSign fork replay at `f79c439`

The native Rust resolver and pinned MTL-NSD/MTL-Unbound fork builds were replayed against the committed runtime at `f79c43997c921c371a680e34197d259f09bbd21a`. Twelve fresh isolated trials covered valid and altered A data for Rust, Unbound, and Unbound with SigTag enabled, with two repetitions per profile. The signed authority returned a truncated UDP response and complete TCP data; Rust validated positive and authenticated denial responses, rejected altered data, and its compact denial output validated through downstream Unbound with the correct anchor while a wrong anchor failed. The capture records 60 direct client replies and 24 downstream replies. All twelve trials passed the source, process, fixture, proof-form and typed-response checks.

[Historical report](pq-dnssec-mtl-forks-f79c439.json) · [Capture and verifier](../../tools/reference/check_mtl_forks.py)

This refreshes algorithm-19 implementation evidence after later resolver changes. Cross-key rollover, full mixed-zone policy transitions, independent review and integrated S05 acceptance remain open.

## Historical algorithm-19 ZSK rollover at `64939a4`

Two isolated runs exercised the five signed-child publications across old key, prepublish, activation, retirement, and recovery while one resolver stayed warm. Rust authenticated old and newly signed A data through overlap, rejected the retired-only signature with SERVFAIL and EDE 6, recovered on the replacement signature, and authenticated signed NXDOMAIN at every phase. The run record binds the recorded runtime source and exact MTL-NSD, MTL-Unbound, daemon, and fixture digests.

[Historical rollover report](pq-dnssec-mtl-rollover-64939a4.json) · [Capture and verifier](../../tools/reference/check_mtl_rollover.py)

The existing live KSK and parent-DS transition records are separate and remain historical. Mixed-zone transitions, original-server rollover comparison, independent review, MC/DC and integrated S05 acceptance remain open.

## Historical algorithm-19 KSK and parent-DS transition at `82b0d6b`

Four isolated DoT trials covered IPv4 and IPv6 clients with a persistent resolver and a resolver restarted during dual-DS publication. Across six parent/child states, the candidate authenticated the original and replacement keys, survived dual publication and DS cutover, rejected the replacement-DS state whose DNSKEY RRset was signed only by the retired key, and recovered when the replacement KSK signed the RRset. Each state also exercised authenticated denial. The source-bound report contains 144 client replies and direct observations of parent DS, child DNSKEYs, signatures, TLS hybrid group, process identities and phase timing.

[Historical report](pq-dnssec-mtl-ksk-82b0d6b.json) · [Capture and verifier](../../tools/reference/check_mtl_ksk.py)

This confirms the algorithm-19 KSK transition at `82b0d6b`. Original-server rollover comparison, broader mixed-zone policy transitions, independent review, MC/DC and integrated S05 acceptance remain open.

## Integrated algorithm-19 replay at `f81a7e3`

The verifier checks the [fork comparison](pq-dnssec-mtl-forks-f81a7e3.json),
[ZSK rollover](pq-dnssec-mtl-rollover-f81a7e3.json) and
[KSK and parent DS transition](pq-dnssec-mtl-ksk-f81a7e3.json) against the
integrated runtime. The [algorithm](pq-dnssec-algorithms-726bd27.json) and
[policy](pq-dnssec-policy-726bd27.json) reports cover the updated peer.
Independent review and the remaining [Q044 gates](../../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status)
remain open.
