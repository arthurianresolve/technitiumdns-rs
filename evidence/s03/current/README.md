# S03 archived default-feature Linux daemon

This directory records the `b83dc4c1` runtime. Its name predates the
transport-counter, pool and admission changes. For the later runtime see the
[release inventory](../current-refresh-1773846f/README.md), [admission cases](../client-admission-cli/README.md)
and [listener cases](../listener-socket-pairs/README.md). Their coverage
and review decisions are separate.

To check the archived ledgers, use a clean checkout of `28f672ad`. It includes
the EDE campaign and the original runtime. From the repository root run

```sh
mkdir -p .reference
git worktree add --detach .reference/s03-archive 28f672ad
(cd .reference/s03-archive && python3 -B tools/reference/verify_current_transport.py)
git worktree remove .reference/s03-archive
```

Run the capture and replay examples below in the archived checkout before
removing it. The live verifier must continue to reject mismatched source.

The [structural pattern inventory](PATTERN-STRUCTURE.md) now retains all
1,777 pattern roots, 3,965 source parts and their inverse LLVM relations.
It preserves the original 21,357 source facts and leaves unmatched roots,
typed constraints and implicit compiled conditions visible. It earns no new
runtime pair or release-denominator credit.

The [evidence synergy assessment](EVIDENCE-SYNERGIES.md) identifies which
source, profile and shared-helper observations can close the same obligation.
The [link diagnostics](LINK-DIAGNOSTICS.md) distinguish discarded counters
from measured zero and show why missing code symbols cannot justify an
exclusion. These controls preserve the open coverage totals.
The [slice/enum observer control](SLICE-PATTERN-OBSERVER.md) also demonstrates
that two implicit checks can share one aggregate pattern counter. Slot `334.0`
has a later [daemon instruction mapping](ECS-PATTERN-HARDWARE.md) and a
separate length-condition candidate. Constructor-false feasibility and
pair/observer review remain open; the diagnostic earns no daemon credit.

The [construction dossier](ECS-CONSTRUCTION.md) accounts for all 81 wrapper
and production child-module bodies, with separate API witnesses and compiler
privacy controls. Its proposed infeasibility at `334.0` and `336.0` remains
pending independent review and grants no exclusion or coverage credit.

The [EDNS key-coherence dossier](EDNS-COHERENCE.md) reuses the complete body
accounting and adds explicit component counterexamples, numeric aliases and
public-API normalization checks. Its three EDE feasibility proposals remain
pending independent review; the ledgers and denominator are unchanged.

The [source syntax census](SOURCE-SYNTAX.md) now retains pre-cfg facts from
all 157 project Rust files, including source-only Booleans and unresolved
patterns, closures, macros and exits. Its 21,357 records are review inputs;
they grant no coverage or exclusion credit. Retained dep-info names 70 source
inputs, including five without an LLVM file record, with build reproduction
still open.
The [source crosswalk](SOURCE-CROSSWALK.md) reconciles all 2,108 LLVM source
spans with exact Boolean nodes, exact unsupported condition patterns or opaque
macros. It preserves 1,380 pre-cfg leaves without an exact Boolean-node relation
and grants no additional runtime or independence credit.

The [release inventory](RELEASE-INVENTORY.md) now reconciles all 3,003 LLVM
file records in 65 emitted project files, extending the earlier 24-file
selection. It preserves those maps and adds 1,382 compiled slots in other
files. Added source responsibilities, per-case measurements, source-only
decisions and vendor patch ownership remain open; this supplies no full
critical denominator or new pair credit.

The [map](map.json) binds the optimized instrumented daemon to commit
`b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`. The [ledger](ledger.json)
reconstructs pairs from this build alone. The older [release review](../RELEASE-SOURCE-CLASSIFICATION.md)
is retained for its original binary. No old profile or pair receives credit
in this ledger.

The collector relocated all 185 original sites by unchanged source lines
and added 19 locations in the DoQ transport, resolver and CLI. Each
`site.instance` refers to a zero-based site and the symbol and branch index
under its `occurrences`. The 489 LLVM file records reconcile to 390 compiled
branches and 99 named folded records. Every residual must have the same span,
zero counts, a named unused symbol and a matching LLVM `Folded - Ignored`
annotation. Folded records receive no credit.

| Primary scope | Paired | Open |
| --- | ---: | ---: |
| Recursion | 20 | 4 |
| UDP | 25 | 12 |
| UDP destination | 11 | 1 |
| Egress | 64 | 67 |
| Early data and admission | 125 | 37 |
| TLS policy | 20 | 4 |
| Total | 265 | 125 |

Of 265 candidate pairs, 256 use the unique-cause-compatible rule and nine
use masking. Independent review is pending. [Source-only obligations](../SOURCE-ONLY-OBLIGATIONS.md)
and unselected conditions remain outside these counts. The release
denominator and percentage remain unset.

The [counter inventory](counters.json) checks the selected symbols in all
746 raw profiles with `llvm-profdata show --all-functions`. It compares
the symbol, control-flow hash, counter count and record multiplicity across
profiles, then checks the sum of function entries against each recorded
slot. Of 140 symbols, 100 have one record, 13 have two and two have three.
The other 25 have no matching raw record in any trial. Their 54 slots
(51 egress, two TLS policy and one UDP) have `per_trial: null`. A mapped
branch alone cannot establish a measured zero or a folded record.
Each missing slot lists the other measured slots at that span. For 41,
at least one such slot has a candidate pair. For 13, none does. No
measurement crosses symbols. For instance, the three measured
`connect_before` instances at site 95 each have their own deadline pair.
The other three instances still lack counters.

The [linked counter inventory](linked.json) independently examines the
pinned executable before any request runs. The [reader](../../../tools/reference/s03_linked_counters.py)
checks all 47,512 profile records and their relative pointers against the
94,417 counters in the ELF. The blocks cover the entire counter array
without overlaps or gaps. Each of the 140 selected LLVM name references
has one coverage mapping. For 115 names, the control-flow hash, block size
and multiplicity agree with the raw profiles. The other 25 names have no
linked profile record. More inputs alone cannot recover their 54 slots in
this binary. For 22 of those names, one measured symbol has the same
control-flow hash and ordered site list. Each of the three remaining
names at site 95 has three possible matches. These similarities do not
establish identical callers or prove that the linker eliminated the code.

Of the 71 other open slots, 32 lack true, 24 lack false, ten lack an
independence or invocation proof and five were never evaluated inside
functions that ran. For example, an empty DoQ slot has no connection
whose close reason could be held fixed. The ledger records the separately
measured live-versus-closed second checkout. For each measured open slot,
`per_trial` sums one run of every case after both runs agree on every
case's counts. Slots `4.0` through `7.0` are referral checks in the
dispatcher using [`Unconfigured`](../../../crates/tdnsd/src/dns.rs#L366). Its lookup returns
`None` and the [default route](../../../crates/tdns-engine/src/lib.rs#L27)
selects `Miss`. Native referral tests exercise a different compiled copy.
These observations do not exclude any slot.

Each open row also identifies what needs review. The 54 missing counter
slots require instrumentation analysis. The remaining review work concerns
37 dispatcher or input invariants, 12 dependent operands, ten task or pool
lifetimes and 12 protocol or socket behaviors. These assignments grant no
exemptions. In particular, a zero-byte TCP write does not prove that the
TLS or QUIC wrapper can return zero for a nonempty buffer.

## Scope reconciliation

The [scope audit](scopes.json) uses a separate LLVM file export. It starts
with the [source ranges for all six scopes](../../../tools/reference/s03_scope_audit.py)
and the entire transport source directory, including files with no selected
sites. The 204 selected start coordinates must have exactly the ends and
multiplicities in the map. A source location can belong to two scopes.
The audit preserves all 207 memberships. The table above assigns each
compiled slot to one primary owner.

Across the 24 exported files the audit also retains 763 distinct spans
outside the selected ranges. Each `outside_ranges` entry contains start
line, start column, end line, end column and file record count. The 93
transport spans have proposed owners for review.

| Proposed owner | Additional spans | Compiled slots | Folded records | Locations |
| --- | ---: | ---: | ---: | --- |
| S03-EARLY | 53 | 61 | 18 | HTTP/2 request and write handling, HTTP/3 adapter, bind and limit checks, PROXY and QUIC admission |
| S03-EGRESS | 27 | 33 | 2 | HTTP client and DoT lease liveness |
| S04-LISTS | 13 | 13 | 5 | Feed transport |

The [supplementary map and profiles](transport-extensions.json) reconcile
all 132 file records at these 93 spans. Each of the 107 compiled slots has
a symbol and branch index distinct from the original ledger. The other
25 records have named unused symbols with a folded annotation. The
[review](transport-review.json) assigns each slot a responsibility and
retains separate true, false and function-entry totals for both trials.
Slot numbers in these two files start at zero in their own map.

The supplementary review reuses the 746 isolated profiles by digest.
It keeps the 13 feed slots separate from the 94 proposed S03 slots.
The following seven singleton candidates have one entry and one evaluation
at each endpoint in both trials. They are outside the 265 candidates in
the original ledger. The same 20 profiles were also extracted separately
to check these pairs.

| Supplementary slot | Cases and observation |
| --- | --- |
| `5.1` | HTTP/3 POST with the same DNS message, with and without a declared length |
| `6.0`, `13.0` | Empty versus complete HTTP/3 POST body, with status 400 versus 200 at response construction |
| `78.0`, `78.1` | Native and configured PROXY listeners with a trusted versus untrusted immediate peer |
| `79.0`, `79.1` | A trusted connection closes before its header versus a complete PROXY TCP4 header |

### HTTP ingress boundaries

The [HTTP suite](http.json) adds 55 cases, each run twice on this instrumented
daemon and twice on the packaged MSRV daemon. Every run checks the exact
HTTP status, response fields and body against the
[synthetic expectations](../../../tools/reference/s03_http_cases.py).
The 110 new profiles retain counts for both maps and receive no credit
in the primary ledger. Their profile digests must differ from every
earlier profile. Shared symbols must have the same function entry count
in the two exports, and both trials must agree on all recorded counts.

| Additional supplementary slots | Cases and observation |
| --- | --- |
| `0.0` | Explicit versus implicit HTTPS authority port |
| `1.0`, `1.1` | Valid versus unknown DNS URI path on HTTP/2 and HTTP/3 |
| `2.0`, `2.1` | One versus two identical DNS query parameters |
| `3.0`, `3.1` | Encoded query within versus above the text limit |
| `4.0`, `4.1` | DNS media type versus text/plain on the same POST body |
| `5.0` | HTTP/2 POST with and without a declared length |
| `7.0` | A decoded GET payload of 4,096 versus 4,097 bytes |
| `8.0`, `9.0` | HTTP/2 GET with no body, an empty DATA frame and a nonempty DATA frame |
| `10.0`, `11.0` | HTTP/2 POST body presence and its per-chunk byte limit |
| `14.0` | Only status 405 adds the Allow response field |
| `17.0` | First nonempty HTTP/2 write versus its terminal drained-buffer check |
| `18.0` | HTTP/2 write capacity granted versus cancellation after headers |
| `20.0`, `21.0` | HTTP/3 pending-frame admission and first-write versus final-drain loop checks |

These 20 additional candidates join the earlier seven in this
supplementary map. Seventeen have exactly one target evaluation and one
enclosing function entry at each credited endpoint. For the first POST
body poll at `10.0`, the oversized chunk exits before another poll.
Together with the earlier seven, the HTTP trials provide 27 candidates.
The PROXY trials below add further candidates. The 13 feed slots remain
separately assigned to S04.

The three write-loop pairs select invocations from distinct successful GET
and POST cases. Each HTTP/2 writer has one entry, one granted capacity,
one successful send and one terminal loop check. The first check is true;
the sole false check ends that writer after its nonempty reply drains.
Each HTTP/3 request stream has three successful `send_data` calls, three
pending-frame polls and four pending-free polls. Five successful nonzero
writes account for five true inner-loop checks; three terminal false checks
account for all three pending-frame polls. No pending-frame poll exits
early. The stream starts with `pending: None`, and pinned h3 0.0.9
`src/stream.rs::write` polls readiness before queuing each frame and after
queuing it. Its first readiness poll therefore supplies the pending-free
endpoint. The first pending-frame flush supplies the true endpoint.
The inspected `src/stream.rs` has SHA-256
`6e096f38a2f24ca15c43badeb0a71fb08134b98af430e2b8efcd723c5f301af6`;
its bytes match the h3 0.0.9 archive pinned in Cargo.lock.
For `21.0`, select the first check preceding a successful write and the
terminal check of the last drained frame. The verifier reconciles every
poll, queue and write count in both trials before granting these candidates.

The cancellation case advertises zero stream credit. After status 200 and
all response headers arrive, it sends RST_STREAM with CANCEL and a PING.
The matching acknowledgment confirms progress through the connection
driver. No response body arrives. Both builds record the same outcome,
and the instrumented writer sees one failed capacity result. The ordinary
GET control has one successful capacity result and returns the complete
30-byte DNS message.

Both protocols also test 11, 12, 4,096 and 4,097 bytes at HTTP size admission.
The exact-bound inputs carry malformed DNS so that the HTTP adapter passes
them to the dispatcher. It returns a 12-byte FORMERR reply for the missing
question or trailing bytes. HTTP returns status 200 and the DNS media type.
An initial fixture incorrectly expected no DNS reply. The corrected
expectations follow the dispatcher's format-error path, with ID 5301,
QR and RD set, RCODE 1 and zero section counts. Only complete corrected
runs contribute to this report.

The capture-only QPACK encoder limits individual fields below the daemon's
encoded DNS budget. The two oversized GET cases and the exact 4,096-byte
GET therefore use literal field lines without a dynamic table or Huffman
coding. Both daemon builds receive the same bytes. An early declared-length
case also omitted its body and received an HTTP/2 protocol reset before
the project guard. The final case sends all 4,097 declared bytes, then
receives status 413 on both protocols.

### PROXY trust and header boundaries

The [PROXY suite](proxy.json) adds 42 cases, each run twice on both daemon
builds. Its 84 isolated profiles check TCP framing, v1 and v2 headers,
LOCAL handling, IPv4, IPv6 and mapped client addresses, immediate peer
trust, trust-rule parsing and bounds, and opaque TLVs. Successful cases
return the exact DNS REFUSED reply. Invalid TCP headers close the
connection. Invalid or untrusted UDP packets remain silent for the
300 ms observation window. Startup failures record the exact exit code,
diagnostic and absence of readiness output.

The shared [trial verifier](../../../tools/reference/s03_transport_trials.py)
checks profile uniqueness across the original, HTTP ingress, PROXY, upstream HTTP, bind and DoT liveness suites,
matching function entries between maps, available counters, repeated
counts and independent application expectations for both builds.

| Additional supplementary slots | Isolated change |
| --- | --- |
| `70.0` | Host address versus equivalent IPv4 CIDR trust rule |
| `72.0`, `73.0` | Mapped IPv6 prefix length and mapped-address recognition |
| `74.0`, `75.0` | Unspecified and multicast trust host rejection |
| `76.0` | 255 valid trust rules versus 256 |
| `77.0` | Trusted versus untrusted immediate UDP peer |
| `80.0` | Complete v1 versus v2 TCP header |
| `81.0`, `82.0` | TCP4 client and destination family, with proven exhausted field state |
| `83.0` | An extra v1 field with both address families held valid |
| `84.0`, `85.0`, `86.0` | Binary signature, command and declared length, one field at a time |
| `87.0`, `88.0` | LOCAL versus PROXY and the expected transport protocol |
| `89.0`, `90.0` | Unspecified and multicast advertised client rejection |
| `91.0` | First TLV check, empty tail versus an incomplete TLV header |

These 19 candidates bring the supplementary total to 46 before the upstream
HTTP suite below. The 13 feed slots remain separately assigned to S04.
Each credited condition has exactly one evaluation and its
function has one entry at each endpoint. The two-byte TLV tail exits
before a second loop evaluation.

The binary guard controls preserve the signature, command and length
fields except for the target byte. The rejected signature keeps command
0x21 and length 12. The invalid command keeps the same signature and
length. The excessive declared length is 241 bytes against a 240-byte
payload bound. The mapped-prefix controls keep the same IPv6 address
while changing its prefix from 128 to 80 bits. Its mapped-address result
is pure and fixed even when the subtraction guard skips it.

The [pinned ipnet 2.12.3 package](../../../Cargo.lock#L1020) preserves those
host bits during parsing. Its `src/parser.rs::read_ipv6_net` passes the
parsed address directly to `Ipv6Net::new`. In `src/ipnet.rs`, that
constructor stores the address unchanged and `addr` returns it.
The project calls `trunc` after the three-operand decision. Parsing the
/80 input therefore keeps the same mapped address at this decision.

The zero-rule CLI case fails before `from_rules` runs. It receives no
credit for the lower bound inside that function. The IPv6 variant at
`71.0` also remains unpaired because the IPv4 path has no IPv6 binding.
The wrong-family v1 cases now have a separate
[exhausted-field proof](proxy-fields.json). Each exact header has five
fields, ending at the last port with no trailing separator. Production
parsing consumes all five before checking the two families. The matching
Rust standard library implementations set `SplitInternal.finished` while
returning the last field; `next` then returns None before any mutation.
This establishes a pure false value for the skipped extra-field predicate.
The unchanged IPv4 address establishes the other skipped family value.

The proof pins `library/core/src/str/iter.rs` at compiler commits
[`58cf8f9c`](https://github.com/rust-lang/rust/blob/58cf8f9c35b355199727627d07ae34a4e2846d67/library/core/src/str/iter.rs#L642-L672)
and [`5b7b37ae`](https://github.com/rust-lang/rust/blob/5b7b37aefcb5b2fba3c2392bc9065b9e4602d494/library/core/src/str/iter.rs#L642-L672),
with whole-file Git and SHA-256 digests and a matching excerpt digest.
The [development-only probe](../../../tools/decision-coverage/s03_proxy_fields.rs)
ran twice in fresh processes on each compiler. It consumes the same five
synthetic fields, observes the correct families, and returns None without
changing the iterator's debug state. Its extra-field control returns Some
and changes that state. These probe results supply the skipped-input proof;
all coverage credit still comes from the actual daemon profiles. The
extra-field daemon case continues to isolate `83.0`.

### Upstream HTTP response boundaries

The [upstream HTTP suite](http-upstream.json) adds 35 cases, each run twice
on both daemon builds, with 70 isolated instrumented profiles. The
[synthetic expectations](../../../tools/reference/s03_http_upstream_cases.py)
specify the exact downstream DNS reply independently of the daemon output.
The peer records the request, negotiated protocol, response headers and
body length. Good A replies have TTL 60; Age 10 reduces it to 50. Invalid
responses return SERVFAIL. The 65,535-byte NULL response is truncated at
UDP rendering; the 65,536-byte response fails upstream body admission.

| Additional supplementary slots | Isolated change |
| --- | --- |
| `24.0` | HTTP/1.1 versus HTTP/2 ALPN |
| `35.0`, `36.0` | First body poll, empty versus one DATA frame |
| `37.0` | One HTTP/1.1 trailer frame versus one DATA frame |
| `38.0`, `39.0`, `40.0` | Response status, media type and content encoding |
| `41.0`, `42.0`, `43.0` | Declared length admission, zero and above 65,535 |
| `44.0`, `45.0`, `46.0` | Empty, nondigit and duplicate Age fields |
| `47.0`, `48.0` | Accumulated body overflow and empty completed body |

These 15 candidates bring the supplementary total to 61 before the bind
suite below. No pair transfers to another compiled copy.

HTTP/2 rejects the empty response declaring length 65,536 inside the
protocol library before the project header guard runs. It supplies no
credit for that guard. The `43.0` pair uses HTTP/1.1 instead. EOF-framed
HTTP/1.1 controls complete TLS shutdown with close_notify; a bare socket
close can fail in TLS before project body completion.

Both large-body trials preserve their actual frame counts. TLS writes can
coalesce, so only `36.0`, `37.0` and `47.0` in the maximum and oversized
cases may vary across trials. All primary counters and other supplementary
counters must repeat exactly. The
[verifier](../../../tools/reference/s03_http_upstream_review.py) requires
header admission first and reconciles each trial's frame and append counts.
For N appends, a valid maximum has no overflow, N false overflow evaluations,
N DATA frames, one terminal body poll and one successful completion. An
overflow has one true and N−1 false evaluations, N DATA frames, no terminal
poll and no completion call. The sole true overflow evaluation identifies
the final append; the valid control's final append is false. These are
singleton decisions. The first-poll pairs likewise select a specific
invocation: an empty body terminates immediately, while the control has
one DATA poll followed by one terminal poll.

### Ephemeral listener bind retries

The [bind suite](bind.json) adds four cases, each run twice on both daemon
builds, with eight isolated instrumented profiles. Linux strace 6.13 injects
failures only at the disposable daemon's UDP bind. Each trace verifies the
socket type, requested TCP port, selected TCP port and matching UDP bind.
The [independent expectations](../../../tools/reference/s03_bind_cases.py)
require exact process diagnostics on failure. After one injected collision,
the recovered daemon serves the exact DNS REFUSED reply over UDP and TCP
on the replacement port.

| Additional supplementary slot | Isolated change |
| --- | --- |
| `64.0` | Fixed port versus port zero, with the same EADDRINUSE and initial budget |
| `65.0` | EACCES versus EADDRINUSE at the first UDP bind, with port zero and budget 15 |
| `66.0` | The sixteenth collision with budget zero versus the first with budget 15 |

The exhaustion trace has exactly 16 failed UDP binds and no seventeenth
attempt. Its first 15 budget evaluations continue; the sole false evaluation
identifies the final failure. Both non-targets stay true for every attempt.
The other two pairs use the first failure only. Skipped error-kind and budget
comparisons are pure comparisons of the explicitly injected error and the
unchanged initial budget. These cases are simulated syscall failures.

The bind cases bring the supplementary total to 64 candidates before the
DoT liveness suite below. The 13 feed slots retain S04 ownership.

The upstream HTTP and bind suites reproduced all 78 raw profiles byte for byte. The full
evidence verifier and 65 focused tests passed after reconciling `dev`
through `4ef82392cb814bad5945129b8273d4ebcb597030`. The crate tree still
matches the measured `b83dc4c1` build. Observer mutations reject a different
UDP port, the wrong socket type, a missing injection marker, wrong bind
descriptors, altered errors and retry counts, and reused profiles.

### DoT idle and age liveness

The [DoT liveness suite](dot-live.json) adds three cases, each run twice
on both daemon builds, with six isolated instrumented profiles. Every
answer matches the independent lease expectations. The idle case sends
one question and observes closure after eleven seconds. The renewed case
sends two questions five seconds apart and observes an open connection at
eleven seconds. The age case sends nine distinct questions through second
59 and observes closure at second 61, without a replacement connection.

| Additional supplementary slot | Decision evidence |
| --- | --- |
| `49.0` | Idle `F-` versus renewed `TT`; the skipped age value is bounded below 60 seconds |
| `50.0` | Final age reaping `TF` versus renewed `TT`; every idle comparison stays true |

The suite records each complete daemon lifetime in nanoseconds using
Linux CLOCK_MONOTONIC, from before process creation through shutdown and
profile flushing. Both builds' short runs must remain strictly between
ten and twenty seconds; their entries open after process creation. The
age comparison is therefore true throughout those runs even when skipped.
The collector rejects an LD_PRELOAD clock override and requires the native
monotonic clock. The verifier retains both actual durations rather than
normalizing them. It rejects missing bounds, different clock provenance,
noninteger times or a run outside its bounds.

The idle trace has one function entry and one false idle comparison, with
age skipped. Both renewal entries evaluate `TT`. In each age trial all 14
idle comparisons are true; 13 age comparisons are true and the sole false
one removes the entry. One connection, a fixed opened instant, monotonic
age, socket closure and absence of replacement identify that final reaper
invocation. The age runs must finish strictly between 60 and 70 seconds.
The [review](../../../tools/reference/s03_dot_live_review.py) checks these
invocation properties and each trial's repeated counts.

All six profiles replayed byte for byte. The 69 focused tests and full
evidence verifier (524 tests) passed after reconciling `dev` through
`8caaac3381c27ef4885545c907f55574e1fb602a`; the measured crate tree is
unchanged. The supplementary verifier uses the status `candidate pair`
for both singleton and compound decisions, preserving their operand
traces and independent-review requirement.

The supplementary total is now 66 candidate pairs and 28 open S03 slots.
The primary ledger remains at 265 candidates and 125 open slots.
Independent review, the complete source inventory and the release
denominator remain open. Other unpaired framing, driver and configuration
guards retain their observations.
No feed function in the supplement recorded an entry in these trials.

For the five HTTP-loop and PROXY-family additions, all 16 supporting daemon
profiles re-extracted exactly in both maps. The field probe replayed on both
pinned compilers. All 73 focused tests and the full evidence verifier
(528 tests) passed on `93a9bfac3044262f4b87439089fe4656fecf14e9` plus these
evidence changes. No production Rust or lockfile changed.

### Shared-source inventory

The [shared-file inventory](shared-inventory.json) reconciles all 670 other
spans in seven engine, resolver, wire and daemon files. Their 823 file
records resolve to 772 compiled occurrences and 51 named folded records,
with no unattributed file record. Compiled symbol and branch-index pairs
are disjoint from both previous maps. Every fold has a named unused
function and a matching LLVM annotation. The linked-counter check covers
147 symbols; 92 slots have no linked profile record. No profile totals or
measured zeroes are inferred for these slots, and this inventory grants
no coverage credit.

| Audited map | Source spans | File records | Compiled slots | Folded records |
| --- | ---: | ---: | ---: | ---: |
| Primary six-scope selection | 204 | 489 | 390 | 99 |
| Additional transport selection | 93 | 132 | 107 | 25 |
| Shared-file inventory | 670 | 823 | 772 | 51 |
| Total across the 24 audited files | 967 | 1,444 | 1,269 | 175 |

These are structural totals for the audited files, not a release critical
denominator. All shared occurrences remain unmeasured by this inventory.
The [source-review table](shared-source-review.tsv) now assigns proposed
responsibilities to all 670 spans in seven files: 667 proposed critical and
three proposed noncritical. No exported shared-file span remains unclassified.
Every reviewed source decision has a stable ID, an explicit primary
owner, related scopes and a rationale. A primary owner does not exclude
shared responsibilities. Independent approval and mapping source-only
constructs remain open.

| Reviewed file | Source spans | Responsibilities |
| --- | ---: | --- |
| Engine dispatcher | 19 | Wire admission, delegation isolation, route suppression and CNAME policy |
| Daemon DNS setup and dispatch | 24 | Listener/trust admission, peer selection, TLS errors and client policy |
| Forwarding preparation | 30 | Active routes, target bounds and authenticated endpoint admission |
| Daemon entry and operator commands | 116 | Argument dependencies, native isolation, authority approval, startup and shutdown |
| Wire datagram operations | 172 | Decode work, ECS, correlation, padding, diagnostics, validation formatting, caching and sharing |
| Native resolver backend | 128 | Source binding, proof policy, ECS provenance, retry clients, alias reconstruction and negative proof admission |
| Explicit-peer resolver | 181 | Admission, deadlines, cache and stale policy, ECS identity, flight ownership, winner selection and UDP fallback |

The noncritical proposals cover only the forward-target vector reservation
and two optional authority-preview summaries. They change neither target
selection nor approval/publication checks. Every compiled occurrence stays
in the inventory, and no proposal grants an exclusion. The table pins the
exact Rust file digest for each row; a source edit cannot silently inherit
an old classification. Duplicate coordinates, conflicting IDs, invalid
scope sets and approval/exclusion labels fail validation.

The inventory also retains 28 lexical review leads outside the selected
engine ranges, including hook loops, matches, callbacks and propagated
errors. These leads do not prove criticality, compilation, macro expansion
or coverage. They supplement the 220 selected-range markers below. The
[verifier](../../../tools/reference/s03_shared_review.py) rejects omitted
spans, duplicate compiled credits, folds relabeled from active symbols,
altered source dispositions and aliased linked-counter ranges.

The [wire source-only review](WIRE-SOURCE-REVIEW.md) keeps returned Boolean
values, authentication-status assignment, per-record filters and other
unmapped constructs separate from these exported branch spans. They remain
open and cannot receive credit from a caller's branch counts alone. It
also records the pending positive-cache documentation correction against
the unchanged runtime snapshot.

The [resolver source-only review](RESOLVER-SOURCE-REVIEW.md) retains nested
predicates and pattern-based control flow that this branch export cannot
establish independently. Finishing exported-span classification does not
close these obligations or supply the complete release critical denominator.
The shared inventory and derived ledger are replayed after classification
changes; the source-review controls also keep nested resolver decisions
distinct from their callers and check cross-scope ownership.
Numeric mutation controls also reject JSON booleans used as integer
coordinates, file-record counts or totals. The separate table keeps source
review data outside the verifier's implementation; its digest is bound
transitively by the shared inventory and aggregate evidence pin.

### Shared-slot measurements and isolated pairs

The separate [ECS instruction observer](ECS-PATTERN-HARDWARE.md) maps the two
compiled guards behind shared slot `334.0` and supplies one length-condition
candidate with a separately observed skipped tag value. Its 62 complete
helper invocations come from 16 additional profiles with ordinary and
untraced controls. Constructor false and independent observer review remain
open. These child observations overlap the aggregate slot; the following
shared totals receive no credit from that ECS campaign. The later EDE campaign below extends the corpus separately.

The [shared measurement report](shared-measurements.json) replays 1,150 retained
isolated profiles from the 17 primary suites, five transport supplements and
the [CLI suite](CLI.md) and [ECS option cases](ECS-OPTIONS.md) and [EDE cases](EDE-OPTIONS.md)
against all 772 shared compiled occurrences. For each profile it independently
reads the raw function records, checking the control-flow hash, counter count,
record multiplicity and function-entry total against the linked executable.
Shared functions must also agree with the original case's primary and transport
counts. The 92 slots without linked records retain absent observations; they
are never assigned measured zeroes or counts from a similar symbol.

The [shared pair ledger](shared-pairs.json) reconstructs 102 candidates: the retained 41
singleton guards and 60 compound condition occurrences, plus one EDE payload
length guard backed by separate pairs in both mapped retain copies. They cover packet
admission, decoder bounds, response correlation, cache and ECS rendering,
retry budgets, native setup, endpoint and listener activation, and client
admission. Each endpoint uses a distinct passing application case, separately
checked in both trials. Of these pairs, 89 require one actual function entry
and one target evaluation per endpoint. Three constructor pairs and two
while-let pairs use separately checked source-order proofs. Four
[homogeneous helper pairs](INVOCATION-ATTRIBUTION.md) identify their first
actual entries through source bounds and identical verdicts in every entry.
One [ordered listener pair](LISTENER-ITERATION.md) identifies the second
iteration of a fixed two-element array using independently configured options
and complete loop counts; it does not reuse the homogeneous helper rule.
The [ECS retry pair](ECS-RETRY-PAIR.md) uses complete peer-validated request
bytes to hold the skipped ECS-presence operand true across the refusal change.
One [caller-attributed correlation pair](CORRELATION-CALLER.md) identifies the
sole TLS helper invocation from its direct return counter, with all four
non-target predicates true in every helper entry. Mixed target totals alone
remain insufficient.
The [ECS absence pair](ECS-OPTIONS.md) identifies the first actual helper
entry through a separate Boolean guard bound and homogeneous preceding
guards. It does not qualify the slice pattern or the uniqueness comparison.
The [EDE length candidate](EDE-OPTIONS.md) identifies ordered callbacks in
both prefix and compaction code copies. Its four non-target checks are
evaluated true in both endpoints. The enclosing macro and non-EDE key guard
retain separate obligations; neither gains aggregate credit.

Compound traces retain evaluated operands
and actual skips separately; pure fixed-input completions keep every non-target
value unchanged and reproduce the source expression's short-circuit result.
Their helpers and the expressions producing their input flags retain separate
obligations. All pairs and completion proofs await independent review.

Three policy candidates retain their S04 ownership: advanced-policy presence
in each dispatcher copy (`11.0`, `11.1`) and CNAME-policy eligibility (`15.0`).
Classic blocking presence is observed false on both sides of each presence
pair. For CNAME eligibility, the ordinary and policy cases prescribe identical
query and response bytes; the verifier checks both recorded responses against
those independent expectations in both trials before accepting the skipped
correlation/unsigned completion. These use existing observations and add no
primary S03 transport pair.

The [source crosswalk checks](SOURCE-CROSSWALK.md) now verify that every shared
compound's ordered operands belong to one actual source expression and that
its source operator reproduces the reported traces and outcomes. Singleton
claims cannot hide other source conditions. Sixteen singleton patterns retain
their unsupported-observer review status; a source match does not qualify
their runtime observer or approve any pair.

The three constructor pairs identify source-ordered invocations.
The native TLS fixture constructs only the normal client. With validation and
ECS disabled, native UDP constructs normal then plain-fallback clients. The
budget, ECS-selection and TLS-config guards must all reproduce their exact
one-versus-two entry patterns. This establishes the normal and fallback
invocations before asynchronous request work starts. These pair records name
the specific constructor and receive no credit from another compiled symbol.

The [54 CLI configurations](CLI.md) each pass twice on each pinned build.
Their 108 profiles support 45 candidates: thirty affect declared S03 scopes and
fifteen retain S05 ownership. Fixed command options establish pure skipped-input
completions. The two while-let pairs identify the first successful and final
terminating evaluations using exact argument-option and service-join totals,
one function entry, independent process outcomes and actual while source nodes.
They retain pending pattern-observer qualification and independent review.

Nineteen [nested-expression candidates](NESTED-DECISIONS.md) use those isolated
observations: native/legacy isolation, resolver-limit dependencies and listener
presence. Their stored formulas preserve the complete source tree and exact
primitive bindings. The evaluator also rechecks all 41 flat compound proofs.
It rejects ambiguous compiled ranges, incomplete bindings and opaque syntax;
no composite span can substitute for an inner primitive.

| Shared compiled occurrence status | Count |
| --- | ---: |
| Candidate pair | 102 |
| Both outcomes without an independence/invocation pair | 12 |
| Missing true | 206 |
| Missing false | 104 |
| Not evaluated | 256 |
| No linked counter | 92 |
| Total | 772 |

The ledger retains every other shared slot with its measured gap or absent
record. Neither observing both outcomes nor classifying a source span grants
an independence pair. These 102 candidates are separate from the 265 primary
and 66 supplementary candidates because their compiled occurrences are disjoint.
The complete release denominator and source-only decision inventory remain open.

The verifier rejects incomplete profile sets, reused profiles, changes to
binary/source/tool inputs, fabricated records for counterless symbols,
inconsistent function entries, malformed triples and stale derived ledgers.
Removing an endpoint or changing either trial reopens that pair. For sole-entry
pairs, a second entry/evaluation also fails; constructor pairs require all
three source-order controls. Compound controls also reject a changing
non-target, operands from different compiled copies, an evaluated operand
presented as skipped and a missing event presented as a skip.

The nested-proof and expanded CLI increment on
`aac1664dc9d0c29eaf88a2560e26a4a8a12b94d0` plus these changes passed all 716
offline evidence tests and 74 focused evaluator/CLI/measurement/pair/source
controls. All 1,132 retained raw profiles were replayed against linked counter
metadata. The 54-case CLI capture and byte-for-byte raw replay passed, as did
the source crosswalk replay. Runtime Rust source and build inputs remain
unchanged. All current
candidates and their observer qualifications remain pending independent review.

The [invocation-attribution increment](INVOCATION-ATTRIBUTION.md) on
`d0b8d7a393fd44d01cbf71e765fdbbf1cd856c73` plus these changes passed all 748
offline tests and 72 focused controls. Its source capture retains complete
function bodies and repetition regions. Twenty separate compiler-control
processes and byte-for-byte replay demonstrate the narrow Option observer;
the four new helper pairs reuse the unchanged application measurements.

Validation on `14f017a740239a8044a047649ff239f99d1dd6fb` with these shared
coverage changes passed all 20 focused tests and the full 587-test evidence
verifier. The 1,024-profile raw replay reproduced the measurement report byte
for byte. The Rust source tree and lockfile remain unchanged from the pinned
runtime; these reports add no measurements from a different executable.

The `source_review` lists use one-based line and byte column. A lexical
scan of the selected ranges records 141 propagation operators, 39 match
expressions or macros, 25 conditional method calls, ten selection macros
and five iterator loops. These 220 markers can overlap mapped branches.
They are leads for source review, with no inference about macro expansion,
reachability or coverage. For example, the route-mode test, conditional
construction and error exit at
[backend.rs lines 488–490](../../../crates/tdns-resolver/src/backend.rs#L488)
remain visible even though no LLVM branch starts in that range.

## Evidence and controls

For the primary ledger, each of 373 cases ran twice with a fresh process
and one isolated profile per trial. Each also ran twice on the packaged Rust 1.99.1
daemon. The verifier compares application results in [ordinary.json](ordinary.json),
[faults.json](faults.json), [deadlines.json](deadlines.json),
[public.json](public.json) and [pktinfo.json](pktinfo.json) against the instrumented runs
and each suite's independent expectations. These checks do not establish
parity with the original server. An initial packaged DoQ control used the
wrong certificate profile and returned SERVFAIL before any handshake.
The replay now uses the upstream suite's end-entity certificate setup.
Only the complete reruns contribute to these results.

[Matrix](matrix.json), [streams](streams.json),
[admission](admission.json), [upstreams](upstreams.json) and
[listeners](listeners.json) reuse the historical synthetic stimuli.
Their `inputs` entries retain the original coordinate map as the stable
site numbering input. The separate `map_sha256` always selects the new map.
The [call-site check](destination.json) requires one bind and one receive
initialization for each of the concrete and wildcard cases in both trials.
The [supplement](extra.json) varies recursion, source validation and DoQ CLI
options. [DoQ](doq.json) exercises fresh and pooled connections, prefix and
length checks, nonzero IDs, reset, reuse and reconnection. [View replay](doq-views.json)
independently matched seven original client replies per run in four runs.
The enabled policy used two connections, one per view, and the disabled
policy used five. These four runs provide functional evidence only.

The [UDP section trials](sections.json) vary one local peer reply per
daemon. Adding 32 NS records causes a single authority-count mismatch
on the bounded encoding and skips the additional-count check. Both inputs
have zero additional records. With a 512-byte EDNS limit and 32 A records,
adding one extended DNS error (EDE) triggers a retry without the diagnostic.
The answer still exceeds the limit. In the separate control with one A
record and 480 bytes of diagnostic text, the retry retains the complete A
record and sets TC. The verifier checks the exact client packets, peer
request count and invocation counts for slots `149.0` and `154.0`. The
cloned EDNS option at `155.0` has only a true outcome.

The [pressure trials](pressure.json) repeated the [DoQ qualification](../DOQ-CACHE-RELEASE.md)
stimuli on this ledger’s daemon. A single insert caused no eviction. Of
17 distinct views, only the seventeenth evicted an unexpired slot. The
60.2-second expiry control caused no eviction. With two callers waiting
for stream credit, the fresh caller received SERVFAIL and only the reused
caller’s question reached the replacement connection. The [single fresh
caller](cold.json) independently exercised the false retry guard. Closure
after a write skipped that guard. These observations identify the specific
invocations credited to slots `193.0` and `194.0` in both trials.

The [verifier](../../../tools/reference/verify_current_transport.py) rejects
stale runtime inputs, unknown slots, profile reuse, missing cases, altered
peer results, inconsistent function counts, reassigned source identifiers
and duplicate credits. The archived release checks run separately.

For every pair the verifier resolves both stable IDs to distinct cases
and checks both trials. The target must change along with the decision.
The unique-cause-compatible rule rejects an evaluated non-target that
also changes. A reported skip must have an entry without a corresponding
evaluation. These checks complement the per-suite invocation proofs.
For example, the last peer check in the full UDP case is skipped even
though the earlier 128 calls evaluate it.

To rebuild the ledger from the committed inputs without reading its
previous contents, run the following from the repository root.

```sh
set -eu
mkdir -p .reference
rebuilt=$(mktemp "$PWD/.reference/s03-ledger.XXXXXX")
PYTHONPATH=tools/reference python3 -B - > "$rebuilt" <<'PYTHON'
import json
from verify_current_transport import ROOT, derive
print(json.dumps(derive(ROOT), indent=2))
PYTHON
cmp "$rebuilt" evidence/s03/current/ledger.json
python3 -B tools/reference/verify_current_transport.py
```

### Additional boundary cases

* The [74 socket cases](faults.json) isolate 47 more pairs. Across eight
  TCP listener instances, the controls vary accepted-socket address lookup,
  TCP_NODELAY, temporary versus fatal accept errors, and task completion
  between a denial and its retry. The release case frees the first client
  during a delayed accept. The verifier identifies the first completion
  poll separately from the terminal empty poll. A second peer with no
  active requests probes global capacity with 127 or 128 requests held.
* Linux `strace` injects results only into the isolated daemon. D04 compares
  a successful UDP send with a synthetic one-byte result. D10 compares
  EIO with EAGAIN. The latter takes the retry path, with no second send
  during observation. These are simulated syscall results.
* The [D07 trials](pktinfo.json) use a [test fixture](../../../tools/decision-coverage/s03_pktinfo.c)
  in each isolated daemon. It checks the wildcard socket, loopback interface
  and original IPv4 destination. Only the unspecified case substitutes
  `0.0.0.0` for `127.0.0.1` in the received packet information. Both are
  outside the multicast range. The control returns REFUSED. The simulated
  destination takes the invalid-data path and sends no reply. Each profile
  has one complete datagram. The vectors at slots `142.0` and `143.0` are
  `FF` and `T-`. The former compound destination slot `106.0` has since been
  split into two `canonical_peer` source decisions. [Three current
  default-feature daemon trials](../canonical-peer-condition-pairs.md)
  exercise both outcomes at one compiled daemon occurrence. The historical
  daemon ledger and release denominator are unchanged; independent pair
  review passed.
* The [16 QUIC cases](credit.json) isolate eight pairs across native and
  configured listeners. They vary HTTP/3 setup credit and request
  completeness, then stall HTTP/3 and DoQ replies with a zero stream
  window. Empty HTTP/3 DATA skips the chunk predicate at site 34.
* The [ten lease cases](leases.json) isolate six pairs across DoT and
  HTTP/2. They check the first ten-second idle deadline with and without
  renewal, eviction on the seventeenth view and the ninth successful
  answer crossing a connection age of sixty seconds.
* The [12 edge cases](edges.json) isolate two HTTP/2 admission pairs.
  After one reset, stream 31 receives a DNS answer with 15 earlier
  requests. With 16 earlier tasks, stream 33 receives REFUSED_STREAM.
  A QR=1 UDP packet skips reply length, a stale DoT entry skips the
  socket read, and absent and negotiated DoT ALPN both pass. These
  controls add no independence credit.
* Four [public reply cases](public.json) change only the type of the sole
  upstream answer. The A control reaches both public checks and returns
  the expected packet. ANAME, forwarder and application records each
  stop at the first public check. No client packet or duplicate upstream
  request arrived in one second, twice the configured client deadline.
  Only the A and ANAME cases form the pair for slot `158.0`.
* The [12 deadline cases](deadlines.json) isolate six egress pairs.
  A 4.3-second delay on return from a successful syscall crosses the
  resolver worker's four-second deadline while leaving the 8.5-second
  ingress budget intact. After ECS refusal the ready UDP, DoT, HTTP/2 and
  DoQ controls send exactly one retry without ECS. Their expired peers see
  only the original question. A truncated UDP reply exercises TCP
  fallback, and a delayed successful TCP connection tests expiry before
  the TLS handshake. All expired cases receive SERVFAIL. The controls
  receive an A answer. In an initial DoT control, delaying the length
  prefix stopped the body read before retry. The final pair separates
  prefix and body and delays only the body.

## Capture and replay

Use Linux with unprivileged user and network namespaces, GDB with hardware
breakpoints, objdump, a C compiler, OpenSSL, iproute2, strace 6.13,
the pinned nightly with llvm-tools, and a capture-only Python environment
with aioquic 1.3.0 and h2 4.3.0. No optional peer package is needed by the
offline verifier. From the repository root, use a fresh working directory.

```sh
set -eu
mkdir -p .reference
work=$(mktemp -d "$PWD/.reference/s03-current.XXXXXX")
tools=tools/decision-coverage
CARGO_TARGET_DIR="$work/target" LLVM_PROFILE_FILE="$work/build-%p.profraw" \
    RUSTFLAGS="-C instrument-coverage -Z coverage-options=condition" \
    cargo +nightly-2026-11-09 build --release --locked --offline -p tdnsd
binary="$work/target/release/tdnsd"
python3 -B "$tools/s03_remap.py" "$binary" "$work" map
python3 -B tools/reference/s03_scope_audit.py "$binary" "$work"
python3 -B tools/reference/s03_scope_audit.py "$binary" "$work" --replay
for group in matrix streams admission upstreams listeners
do
    unshare -Urn python3 -B "$tools/s03_recapture.py" "$group" "$binary" "$work/$group"
done
python3 -B "$tools/s03_remap.py" "$binary" "$work" all
python3 -B "$tools/s03_current_destination.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_supplement.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_udp_sections.py" "$binary" "$work"
unshare -Urn python3 -B "$tools/s03_doq_cases.py" "$binary" "$work"
# Build package-a using the S01 packaging steps in the revalidation report.
peer="$PWD/.reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn python3 -B "$tools/s03_doq_pressure.py" "$binary" "$peer" "$work"
unshare -Urn python3 -B "$tools/s03_doq_cold.py" "$binary" "$work"
LLVM_PROFILE_FILE="$work/view-%p.profraw" \
    unshare -Urn python3 -B tools/reference/replay_doq_views.py "$binary" > "$work/doq-views.json"
python3 -B "$tools/s03_supplement.py" "$binary" "$work" --replay
python3 -B "$tools/s03_udp_sections.py" "$binary" "$work" --replay
python3 -B "$tools/s03_doq_cases.py" "$binary" "$work" --replay
python3 -B "$tools/s03_doq_pressure.py" "$binary" "$peer" "$work" --replay
python3 -B "$tools/s03_doq_cold.py" "$binary" "$work" --replay
unshare -Urn python3 -B "$tools/s03_socket_faults.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_socket_faults.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_deadlines.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_deadlines.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_public.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_public.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_pktinfo.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_pktinfo.py" "$binary" "$peer" "$work" --replay
for suite in credit edges
do
    unshare -Urn python3 -B "$tools/s03_$suite.py" "$binary" "$work"
    python3 -B "$tools/s03_$suite.py" "$binary" "$work" --replay
done
for proto in tls https
do
    for kind in idle renew full evict age
    do
        unshare -Urn python3 -B "$tools/s03_leases.py" "$binary" "$work" "$proto/$kind"
        python3 -B "$tools/s03_leases.py" "$binary" "$work" "$proto/$kind" --replay
    done
done
python3 -B "$tools/s03_counter_inventory.py" "$binary" "$work"
python3 -B "$tools/s03_counter_inventory.py" "$binary" "$work" --replay
python3 -B tools/reference/s03_linked_counters.py "$binary" "$work"
python3 -B tools/reference/s03_linked_counters.py "$binary" "$work" --replay
python3 -B "$tools/s03_transport_extensions.py" "$binary" "$work"
python3 -B "$tools/s03_transport_extensions.py" "$binary" "$work" --replay
python3 -B "$tools/s03_shared_inventory.py" "$binary" "$work"
python3 -B "$tools/s03_shared_inventory.py" "$binary" "$work" --replay
unshare -Urn python3 -B "$tools/s03_http.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_http.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_proxy.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_proxy.py" "$binary" "$peer" "$work" --replay
# Save the two pinned Rust iter.rs files as .reference/rust-msrv-str-iter.rs
# and .reference/rust-nightly-str-iter.rs using the source links above.
# The collector rejects mismatched Git blobs, files and excerpt bytes.
python3 -B "$tools/s03_proxy_fields.py" "$work/proxy-fields"
python3 -B "$tools/s03_proxy_fields.py" "$work/proxy-fields" --replay
cp "$work/proxy-fields/proxy-fields.json" "$work/proxy-fields.json"
unshare -Urn python3 -B "$tools/s03_http_upstream.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_http_upstream.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_bind.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_bind.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_dot_live.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_dot_live.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_cli.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_cli.py" "$binary" "$peer" "$work" --replay
unshare -Urn python3 -B "$tools/s03_ecs_options.py" "$binary" "$peer" "$work"
python3 -B "$tools/s03_ecs_options.py" "$binary" "$peer" "$work" --replay
# Use the EDE observer environment and pinned tools described in EDE-OPTIONS.md.
capture="$work/ede-capture"
unshare -Urn python3 -B "$tools/s03_ede_observer.py" "$binary" "$peer" "$capture"
python3 -B "$tools/s03_ede_observer.py" "$binary" "$peer" "$capture" --replay
cmp "$capture/ede-observer.json" evidence/s03/current/ede-options.json
cp "$capture/ede-observer.json" "$work/ede-options.json"
mkdir "$work/ede-options"
for profile in "$capture"/*/observed.profraw.gz
do
    case_dir=$(basename "$(dirname "$profile")")
    cp "$profile" "$work/ede-options/$case_dir.profraw.gz"
done
for group in leases pressure credit matrix streams admission upstreams listeners sections cold doq extra edges
do
    unshare -Urn python3 -B "$tools/s03_ordinary.py" "$peer" "$work" "$group"
done
python3 -B "$tools/s03_ordinary.py" "$peer" "$work" assemble
python3 -B tools/reference/verify_current_transport.py
```

Keep the [CLI](CLI.md), [ECS option](ECS-OPTIONS.md) and [EDE](EDE-OPTIONS.md#reproduction-and-limits)
reports and corresponding raw profiles alongside the other suites. Copy
only the ten traced EDE profiles into `ede-options/`. The observer retains
its untraced controls separately. A fresh capture that differs from the
frozen report needs review before shared replay. The [ECS hardware observer](ECS-PATTERN-HARDWARE.md)
has its own replay procedure.

Collect and replay the shared observations against the same executable.
This pinned replay needs byte-identical copies of the committed map, scopes, counters, shared inventory,
transport map and case reports alongside their raw profiles. The collector
rejects differing source reports:

```sh
python3 -B tools/decision-coverage/s03_shared_measurements.py "$binary" "$work"
python3 -B tools/decision-coverage/s03_shared_measurements.py "$binary" "$work" --replay
```

The `verify_current_transport.py` command checks the reports against the archived source. To regenerate the
supplementary review from the committed profile counts alone, run the
following from the repository root.

```sh
PYTHONPATH=tools/reference python3 -B - <<'PYTHON'
import json
from verify_current_transport import ROOT, GROUPS, review_extensions
folder = ROOT / 'evidence/s03/current'
def read(name):
    return json.loads((folder / f'{name}.json').read_bytes())
result = review_extensions(
    ROOT, read('map'), read('scopes'), read('transport-extensions'),
    {name: read(name) for name in GROUPS}, read('linked'),
    http=read('http'), proxy=read('proxy'), http_upstream=read('http-upstream'),
    bind=read('bind'), dot_live=read('dot-live'), proxy_fields=read('proxy-fields'),
)
if json.dumps(result, indent=2) + '\n' != (folder / 'transport-review.json').read_text():
    raise SystemExit('supplementary transport review differs')
PYTHON
```

For raw replay of the five
main groups, save their JSON files, rerun `s03_remap.py` with `all` and
compare each output byte for byte with its saved copy. New builds and
fresh certificates can change identities. Review those changes separately
from application results, source coordinates and condition vectors.
