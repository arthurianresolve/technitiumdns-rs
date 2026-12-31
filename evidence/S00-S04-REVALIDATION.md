# S00–S04 revalidation, 23 December 2026

The measured Rust source is `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`,
crate tree `613e189257e2c0967dc5286740babf1ca485882e`, on Linux x86_64.
The forwarding collector correction at `39ff2244` leaves those runtime inputs
unchanged. All observations here are implementation-side checks on one host.
Independent review, cross-host reproduction and release-wide MC/DC remain
open. Historical slice acceptances apply within their original boundaries.

This is a historical build record. The [later inventory](s03/current-refresh-1773846f/README.md)
covers the changed daemon. Its [admission](s03/client-admission-cli/README.md)
and [listener](s03/listener-socket-pairs/README.md) candidates have their own
profiles and await independent review. The counts below stay with `b83dc4c1`.

## S00 reference

The [rebuild record](s00/current/rebuild.json) binds the two pinned source
trees, 576 audited source blobs, six upstream assembly digests, SBOM, licences,
runner and two TTL processes. Both processes emitted the 24 exact frozen
results. All four comparator controls failed as intended. A wrong Net
assembly digest failed before capture and emitted zero bytes.

The runner embeds the checkout revision in its .NET informational version.
A fresh build of the unchanged runner produced SHA-256
`a2e5bb2b27b33ecf556c9ed21714b0f7a5040638c095358b352b1e1458d3f769`.
Rebuilding with the original submission's `SourceRevisionId=44b187984074775fe7cc6bf07c13d25b5f769d6a`
reproduced the exact [frozen runner](s00/review-2026-12-15/reproduction.json).
The revision control is diagnostic only. The current runner generated the new
captures. Keep the original Net and server dependency graph isolated. The
[NU1903 disposition](s00/review-2026-12-15/ACCEPTANCE.md) still applies.
The upstream API check matched 287 pairs and one fallback. Optional client
source comparison and a separately patched reference graph remain unmeasured.

## S01 build and packaging

The [probe](s01/current/decision-probe.json) reproduced all 18 outcomes and
15 mapped paths. The three pattern paths remain unsupported. The native
MC/DC record count was zero. This probe tests the measurement tools.

Two clean target directories produced [identical release binaries and
archives](s01/current/linux-package.json). The two-archive smoke test passed
install, upgrade, failed activation, rollback and removal. This is a
same-version rehearsal. A previous deployed version, a separate machine,
ARM and systemd service management require separate measurements.

## S02 codecs and migration

* Both fresh reference processes reproduced all 26 held-out TTL boundaries.
  Two captures each of six private records and two early zones matched the
  original raw digests. The [13 production-source probe cases](s02/current/decisions.json)
  reproduced the expected verdicts, vectors and invocation counts. DZ probes
  08 and 09 produce identical merged profile bytes for two different rejected
  versions. Their distinct typed outcomes remain required.
* [DC preflight](s02/config-header/inputs.tsv) is separate from the DZ zone
  envelope. Two calls in separate processes to the pinned server's private
  `ReadConfigFrom(Stream, true)` produced the same [nine results](s02/config-header/reference.jsonl).
  Each uses a fresh uninitialized instance and a read-only synthetic stream
  ending before the endpoint count. The method rejected bad magic and
  versions 0 and 8. Versions 1 and 7 reached the body reader and ran out of
  input. The read-only Rust tool stops at the version and leaves the body
  untouched. It also checks all 256 version bytes. [Isolated paths](s02/config-header/decisions.json)
  show the lower-bound comparison short-circuits the upper one for version
  zero. These observations confer no daemon coverage or full config import
  credit. Full DC bodies and DZ4 bodies remain outside this preflight.
* The [Q036 replay](s06/LIMITS.md#q036-bounded-decoding) twice matched eight
  decoder layouts and 22 work traces and rejected three incomplete traces.
  The [four AddressSanitizer campaigns](../fuzz/README.md#early-zones-and-private-records)
  completed 100,000 inputs per target without a crash or sanitizer report.

## S03 transport

See the [archived source map, paired cases and remaining obligations](s03/current/README.md).
All 373 cases reproduced branch and function counts in two instrumented
runs and matched application outcomes in two packaged Rust 1.99.1 runs.
Of 390 mapped slots, 265 have candidate pairs and 125 remain open.
The 54 slots without linked or raw counters remain unmeasured. New pairs include
listener admission and retry, simulated socket errors, a simulated unspecified
UDP destination, HTTP/2 stream pressure, QUIC write timeouts, connection
expiry and six upstream deadline checks.
A supplementary map of 94 proposed S03 slots has 66 candidate pairs and
28 open slots, including 20 candidates from 55 HTTP ingress cases,
19 from 42 PROXY cases, 15 from 35 upstream HTTP cases and three from
four simulated UDP bind-failure cases and two from three DoT liveness cases. The
HTTP passes check response status,
fields and bodies on the ordinary and instrumented daemon. The HTTP cases
cover exact size bounds, URI and media-type rejection, body framing and
response headers. Write-loop candidates reconcile all pending-frame polls,
queued frames and successful writes before selecting first or terminal
invocations. PROXY cases cover trust-rule bounds, address normalization,
v1 and v2 parsing, LOCAL and opaque TLVs. Pinned standard-library source
and four field-probe processes prove the exhausted, read-only iterator path
for the two v1 family pairs. The probe receives no daemon coverage credit.
Upstream HTTP cases cover ALPN,
response header admission, Age, body framing and exact DNS size bounds,
with 70 isolated profiles. The HTTP/2 library rejects one oversized
declared-length case before project admission; only the HTTP/1.1 trace
supports that guard's pair. Large-body frame counts may vary only under
per-trial frame/append conservation checks. The bind trials verify port-zero
selection, retryable errno and the final budget evaluation against ordered
syscall traces, with exact UDP and TCP replies after recovery. Fresh bounded
DoT process lifetimes prove the skipped age comparison in the idle pair;
the recently renewed age control reaches the final reaper with idle still
valid and age expired. The 13 additional feed slots
retain S04 ownership. Independent pair review and the full release
inventory remain open.
The [shared-source inventory](s03/current/README.md#shared-source-inventory)
now maps all 670 previously separate shared-file spans to 772 compiled
slots and 51 named folded records, with no unattributed file record.
Across all 24 audited files, the three maps account for 1,444 file records,
1,269 compiled slots and 175 folds. The source-review table now classifies
all 670 spans in the engine, three daemon files, wire datagram operations
and both resolver files as proposals: 667 critical and three noncritical.
No exported shared-file span remains unclassified; independent classification
approval and the source-only inventory remain open. Each table row pins its
Rust source hash and supplies a stable decision ID, primary owner, related
scopes and rationale.
Noncritical proposals grant no exclusions.
The wire review separately retains source-only Boolean returns, assignments
and callbacks and the pending source-comment correction. Classified branch
spans do not cover those constructs automatically.
The inventory preserves 92 shared slots without linked records and 28
additional engine lexical review leads. It grants no coverage or exclusion
credit and does not complete the release denominator.
The [release-wide project-file inventory](s03/current/RELEASE-INVENTORY.md)
extends that selection to all 65 emitted files under `crates/`: 3,003 file
records reconcile to 2,651 compiled slots and 352 named folds. Its source
census retains all 157 tracked project Rust files, distinguishing 92 files
without an exported file record from two emitted files with zero branches.
It also retains 113 emitted vendor files as a pending patch-ownership boundary.
Added responsibilities and source-only decisions remain open, with no new
pair or exclusion credit.
The [pre-cfg source census](s03/current/SOURCE-SYNTAX.md) retains 21,357 syntax
facts across all 157 project Rust files. It keeps returned Booleans, nested
operands, patterns, macros, callbacks and propagated exits visible before
responsibility and build/cfg review. Retained compiler input metadata names
70 files but still has a build reproduction gap. Neither source facts nor
this retained input list contribute runtime coverage or exclusions.
The [source crosswalk](s03/current/SOURCE-CROSSWALK.md) relates every one of
the 2,108 LLVM source spans to exact Boolean syntax (1,760), exact unsupported
condition patterns (311) or opaque macros (37). It retains all 1,380 pre-cfg
syntax leaves without an exact Boolean-node relation for build and source
review. These structural relations grant no new condition pair or exclusion.

The [EDE campaign](s03/current/EDE-OPTIONS.md) added ten profiles to the
earlier 1,140 and one shared candidate at `375.0`. Its two compiled retain
copies have separate proofs. The [measurement report](s03/current/shared-measurements.json)
now covers 1,150 profiles across 772 slots. The [shared ledger](s03/current/shared-pairs.json)
has 102 candidates and 670 open slots. Of the 12 open slots with both
outcomes, three involve S03 (`334.0`, `373.0` and `374.0`). The remaining
nine belong to S05 alone.

The [ECS option trials](s03/current/ECS-OPTIONS.md) added eight profiles
and the absence pair at `335.0`. The separate
[hardware observer](s03/current/ECS-PATTERN-HARDWARE.md) recorded 62 complete
helper invocations in 16 additional profiles. Its length-condition candidate
overlaps `334.0` and earns no extra shared pair. The constructor false
outcome remains unobserved. The [construction review](s03/current/ECS-CONSTRUCTION.md)
proposes a constraint on `334.0` and `336.0`. Both remain open pending
independent review.

Compound pairs preserve short-circuit traces and fixed non-target values.
The verifier now binds every shared candidate to its actual source shape;
compound operands must match one ordered source tree. The three added policy
candidates retain S04 ownership and use existing, separately checked outcomes.
The [CLI increment](s03/current/CLI.md) adds 54 configurations, each passing
twice on each pinned build. Thirty of its 45 candidates affect
S03 scopes; fifteen retain S05 ownership. All 108 CLI raw profiles replay exactly.
The [nested-expression verifier](s03/current/NESTED-DECISIONS.md) derives nineteen
additional candidates, including fourteen in S03 scopes. Complete source formulas retain grouping, negation, ordered primitive
occurrences and explicit skips; all 39 prior flat compound proofs also match.
All await independent review. The other slots
retain their measured shortfalls or absent records. No shared count transfers
between compiled symbols, and the complete release denominator remains open.
The two independent Rust handler-counter runs each matched all five
destination counts. Two socket passes covered 12 DNS replies including
scoped IPv6, collision and rebind controls. These are isolated handler
measurements. The original link-local endpoint difference in [Q045](s03/WILDCARD-UDP.md)
still requires an independent decision. The [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
tracks the four S03 differences at this checkpoint and the later additions.
At `68fc6dbc` it lists nine S03 entries. Each retains its own review status.

## S04 policy

The current test builds reproduced 13 unique-cause-compatible pairs across
[IPv6 listener selection](s04/current/advanced-select-ipv6-decisions.json),
[CNAME rewriting](s04/current/cname-guard-decisions.json),
[forwarding](s04/current/forwarding-decisions.json) and
[report mode](s04/current/report-mode-decisions.json). The original
forwarding collector failed at ROUTE-005 because the indexed selector now
compares names in `forwarding/index.rs::choose_rule`. After rebinding the
three operands to that implementation and retaining suppression in
`forwarding.rs`, all eight cases reproduced the original resolver handoffs
and decisions. Suppression operands 1 and 2 have no isolated pair in these
cases. The full release denominator remains open.

The [current release feed profiles](s04/feed-status/decisions-5963cd6d.json)
measure nine additional schedules twice in isolated processes, with a separate cache
seed process for each warm case. The five branch records inside
`refresh_with_directory_sync` map to one compiled function. Four singleton
decisions have complementary outcomes in both trials. The 304 control
varies cache presence. Identical and changed content isolate digest
equality. Equal content with a changed Last-Modified header isolates
validator equality. Comment-only and usable changed bodies isolate
nonempty rules. Invalid UTF-8 and HTTP 503 retain the active generation.
The capture was requalified against the current runtime inventory and its
focused S04 policy replay passed. Four candidate pairs remain pending
independent review; the previous `44e29645` report is archived.
The cache byte-limit guard has no observed true outcome. The downloader
applies a size limit before handing off to the cache. Other source-only
decisions, concurrent edits and durability faults remain outside this
five-site measurement.

The [daemon feed report](s04/feed-status/daemon.json) records two paired
runs, four processes and twelve loopback HTTP exchanges. Times are offsets
in nanoseconds from a common whole-second origin within each run. Each
attempt completed after its request reached the peer. Feed A published
twice and retained its last publication on 304. Feed B retained its first
publication through 503 and a comment-only response. Both feeds restored
the last publication and digest across restart with no recorded fetch
attempt. The restart interval was extended to one hour and the observer
waited 250 ms after both startup diagnostics. The original [external
windows](s04/CHECK-TIME.md) do not expose internal per-feed clocks.
`S04-FEED-STATUS` remains a candidate improvement pending independent review.
The S09 concurrent feed-edit case and Q033 remain separate obligations.

## Reproduction

Use a clean checkout with full history. The reference commands require the
pinned source checkouts and SDK described in the S00 review. Keep all raw
artifacts and generated TLS material under ignored directories.

```sh
bash tools/reference/bootstrap.sh
python3 tools/check_api_plan.py --server .reference/DnsServer
bash tools/reference/capture_private_records.sh
bash tools/reference/capture_config_header.sh
python3 -B tools/reference/check_config_header.py
bash tools/reference/replay_decode.sh
bash tools/decision-coverage/probe.sh nightly-2026-11-09 .reference
python3 -B tools/decision-coverage/s02.py
python3 -B tools/decision-coverage/s02_config.py
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true
for suite in listener cname forwarding report
do
    python3 -B "tools/decision-coverage/s04_$suite.py"
done
for pass in a b
do
    CARGO_TARGET_DIR="$PWD/.reference/package-$pass" python3 packaging/linux/package.py
done
cmp .reference/package-a/linux-package/*.tar.gz .reference/package-b/linux-package/*.tar.gz
python3 packaging/linux/smoke.py --baseline .reference/package-a/linux-package/*.tar.gz \
    .reference/package-b/linux-package/*.tar.gz
unshare -Urn python3 -B tools/reference/observe_feed_status.py \
    .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd
# Use the instrumented daemon from the S03 capture instructions.
feed_run="$PWD/.reference/feed-decisions-$$"
unshare -Urn python3 -B tools/decision-coverage/s04_feed.py "$binary" "$feed_run"
python3 -B tools/decision-coverage/s04_feed.py "$binary" "$feed_run" --replay
python3 -B tools/reference/verify_evidence.py
```

The [locked CI workflow](../.github/workflows/verify.yml) runs the MSRV
workspace, DC preflight, live feed restart, decoder and UDP counter checks.
The verifier checks frozen evidence and source identity offline. Regenerate
and review affected reports when the runtime, collectors or stimuli change.
