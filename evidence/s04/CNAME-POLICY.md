# S04 recursive CNAME policy

This fixture prepares the CNAME portion of `S08-ORIGIN-002` (Q028). It uses
the original recursive CNAME check and default forwarder with a synthetic
three-name chain. The runner verifies the loaded Core and TechnitiumLibrary.Net
assemblies against the S00 build and starts a fresh server and a loopback UDP
peer for every case. The peer sends the full chain and answers each suffix
query. Each process runs in a separate network namespace with only loopback.
No feed request leaves the namespace. The original Core reads the fixture
from its synthetic feed cache.

The complete captures matched across processes 433362 and 433539. The rerun
in 434088 and 434277 produced the same comparison document byte for byte.
The six common cases also match the earlier exploratory observations. The
first exploratory peer failed when the original asked for the middle name
after receiving the complete chain. The original default forwarder sets its
zone cut to the current question, which lets it resolve each target through
the applicable authority or forwarder. The corrected peer serves each
suffix and records every actual request.

[Locked inputs](cname-inputs.json) · [Paired reference](cname-reference.json)

| Case | Original reply | Forwarder queries |
| --- | --- | --- |
| Block the final target | NXDOMAIN with both CNAMEs, the parent SOA and EDE 15 for the final target | Alias, middle, end |
| Block the target without EDNS | Same answer and authority with no OPT | Alias, middle, end |
| Block the middle target | NXDOMAIN with the first CNAME, the parent SOA and EDE 15 for the middle target | Alias, middle, end |
| Allow the middle name | Both CNAMEs and the terminal address | Alias, middle, end |
| Allow the original name | Both CNAMEs and the terminal address | Alias, middle, end |
| No matching block | Both CNAMEs and the terminal address | Alias, middle, end |
| Block the final target with CD set | Same NXDOMAIN as the first case with CD cleared | Alias, middle, end |
| Block the original name | NXDOMAIN with the parent SOA and EDE 15, with RA clear | Zero during the observed request and the 50 ms wait |

The comparator rejected a suppressed peer call with a retained reply, a
changed CNAME target with retained section counts and reused process evidence.
Before the Rust change, the offline regression returned the unfiltered address
for the first case. It now matches all eight replies as decoded DNS messages,
including the original question, flags, record order, TTLs and EDNS data.
The candidate test observes one call to its injected complete-chain resolver
on the recursive paths and zero calls on the direct-block path. The original
forwarder socket counts measure work within the resolver. The refresh replay below
measures physical upstream work for three Core policies. The other cases
still need live cache and network observations.

## Cold and warm CNAME policy changes

The [MI-058 replay](cname-policy-refresh.json) at `b0c51037` used the
[stock daemon](../../tools/reference/native_stock_build.py) built from that
revision with Rust 1.99.1 and fixture roots. DoH integration tests changed
the full source snapshot. The rebuild reproduced the executable digest
from `dea8fbe3` and `fc9ce270`. Six fresh daemons ran in a
loopback-only namespace. Each used a native UDP resolver, one client view,
one synthetic HTTP feed and a complete unsigned chain. The candidate
[collector](../../tools/reference/replay_cname_policy_refresh.py) changed only
the feed body and waited for each published digest. It rotated the starting
state through all three positions twice. Each daemon returned to its original
policy on the fourth publication.

| Published rule | Client result | Cold | Warm |
| --- | --- | ---: | ---: |
| Unrelated name | Both CNAMEs and terminal A, NOERROR | 2 | 14 |
| Block final target | Both CNAMEs, NXDOMAIN, SOA and EDE 15 naming the final target | 2 | 14 |
| Block middle alias | First CNAME, NXDOMAIN, SOA and EDE 15 naming the middle alias | 2 | 14 |

All 48 replies matched the corresponding decoded [original packet](cname-reference.json)
after correlating the request ID and checking answer TTLs against elapsed time.
The comparator retains the authority TTL, flags, EDNS options, record order,
original question and EDE text in the response identity. Each last read had
57 seconds left after just over three seconds. Each daemon reported eight
requests, one miss, seven cache hits, one foreground lookup, one upstream
exchange attempt and zero stale responses. The controlled peer independently
received one alias question per daemon. The [paired Technitium runs](cname-refresh-original.json)
used the same chain, question IDs, rule contents and four-publication
schedules in six fresh server processes. Both resolvers returned the same
decoded responses on all 48 reads, including the observed TTL sequences.
The [original probe](../../tools/reference/CnameRefresh/Program.cs) replaced
the cached feed and invoked Core’s loader in the running server. The Rust
daemon fetched the list over HTTP. This comparison covers policy after
publication. It leaves network refresh and management transactions open.

| Physical UDP questions at the controlled peer | Technitium | Rust |
| --- | ---: | ---: |
| Six cold reads | 18, one for each name in the chain | 6, one for the original alias |
| 42 warm reads across policy changes | 0 | 0 |

The peer offered the complete chain in both runs and answered suffix
questions when requested. Each observation included a 50 ms quiet window.
Technitium’s additional cold queries follow its question-specific zone cut.
These counts establish a difference in upstream work on one route. They
do not establish equivalent routing when a target crosses a policy boundary.

The [comparator](../../tools/reference/compare_cname_refresh.py) at
`0e42158b` checked the pinned S00 assemblies and rejected a substituted
Core digest before startup. Seven offline controls rejected a reused
process, changed assembly identity, stale publication, stale answer,
expired TTL, missing cold question and extra warm question. A second
six-process run at the same commit produced the same probe digest,
answers, TTLs and peer work after excluding process IDs and elapsed times.
Independent review remains open.

For MI-057, each publication also ran two saved-policy checks with the known
chain. All 24 default reports omitted names, group, feed ID and endpoints.
All 24 detailed reports identified the expected rule and feed or the absence
of a match. Neither mode disclosed URLs. The checks exercised
`S04-IMPACT-002` and the CNAME part of `S04-EXPLAIN-002`. The CLI evaluated
saved files independently of the daemon. An operator-facing live explanation,
response tags, per-client statistics and Q028 review remain open for S08.

With the [verification dependencies](../../tools/reference/requirements-verify.txt)
installed, run the first two commands offline. The original capture uses
the pinned .NET SDK and S00 build in `.reference` and creates its own
network namespace. Use unused build and report paths for a new capture.

```sh
python3 -B tools/reference/replay_cname_policy_refresh.py
python3 -B tools/reference/compare_cname_refresh.py
python3 -B tools/reference/compare_cname_refresh.py --capture .reference \
  --report .reference/cname-original.json
python3 -B tools/reference/native_stock_build.py .reference/cname-stock --target .reference/cname-target
unshare -Urn python3 -B tools/reference/replay_cname_policy_refresh.py \
  --stock .reference/cname-stock --report .reference/cname-refresh.json
```

## Advanced Blocking and mixed policy

The original server loaded the pinned Advanced Blocking DLL for each case.
The runner checked its digest and the active handler's module ID, then
confirmed that both configured groups initialized. An earlier exploratory
run omitted required empty arrays from the app configuration. It was
discarded after the server logged an initialization error.
[Locked inputs](cname-advanced-inputs.json) · [Paired reference](cname-advanced-reference.json)

The first paired captures in processes 472770 and 473161 agreed on 20 cases.
The rerun in 475789 and 476184 reproduced that comparison. The expanded
capture in processes 495716 and 496401 agreed on all 36 cases and preserved
the first 20 packet observations. Processes 497389 and 498078 reproduced
the expanded comparison byte for byte. The corpus covers IPv4 and
IPv6 clients, an overlapping client group, and separate listener address
and port controls. It includes Core and app rules that can allow or block
the same name. The four negative controls reject a lost peer call, a changed
CNAME target, a swapped group with the same reply, and reused provenance.

| Variation | Observed reply |
| --- | --- |
| App blocks a final A or AAAA target | Both CNAMEs precede the configured address. A client with EDNS sees the triggering domain and group in EDE 15. |
| App blocks a middle target | The first CNAME precedes the replacement. |
| Client or listener allows the middle name | The whole chain retains the upstream address. A matching listener overrides the narrower client group. Changing either the listener address or its port restores that group's exception. |
| Both policy layers block | Core supplies the NXDOMAIN and EDE. |
| Either layer allows a name | That allow suppresses a competing block at the original or intermediate name. |
| App reports a TXT block | The answer identifies the group and triggering name. An EDNS client receives an empty OPT, including for a direct TXT block. |
| Direct A or AAAA block with no address for the requested family | NOERROR with empty answer and authority sections. Reporting adds EDE 15 only when the query carries EDNS. |
| Direct A or AAAA block with a configured address for that family | NOERROR with one address of the requested type. The other family follows the empty-answer case. |

The 16 added direct-block cases cross A and AAAA, EDNS present and absent,
and four groups with empty, IPv4-only or IPv6-only address lists. The two
empty groups exercise reporting enabled and disabled. All 16 recorded zero
upstream requests in the server's 50 ms observation window. Recursive
cases in the same capture supply positive peer observations.

The first native replay of the direct TXT case lost OPT. The isolated app's
report generator omits OPT and the original server adds it during final
response processing. The Rust dispatcher now finalizes OPT after its
postprocessors and before applying the UDP size limit or encoding a stream
reply. The standalone app-reply representation stays compatible. The native
CNAME replay matches all 36 Advanced Blocking and eight Core packets.

## Dispatcher rewrite guard

`S04-ALLOW-001` through `004` exercise the Rust dispatcher with the same
original-client question and a complete resolver chain. The first two
cases use the [Core reference replies](cname-reference.json). For an
eligible unsigned reply the policy rewrites the blocked target. Allowing
the original name preserves the full chain. The allowed reference reply's
ID is normalized to the fixed query ID before comparison.

The other two cases vary only the resolver reply's ID or add a synthetic
TSIG record. A postprocessor observes the resolver's result before client
encoding and verifies that both replies retain their original code, CNAME
targets, ID, and signature state. The encoder emits no reply in either
case. Each case observes one call to the injected resolver. These tests
cover presence of a transaction signature. Authentication and signed wire
preservation are S07 obligations, and integrated upstream and cache
attribution are S08 obligations.

At `919ad58`, the optional collector used nightly `2026-11-09` and LLVM
23.1.5 to verify one guard evaluation per case. It measured three eligible
independence pairs, with `001` paired with `002` for the policy decision,
`003` for reply correlation and `004` for signature presence. The collector
rejected four negative controls. Replay of the retained profiles
reproduced the comparison byte for byte. [Decision record](cname-guard-decisions.json)

Removing each guard operand individually in a disposable copy made its
corresponding case fail at the postprocessor assertion. In each trial the
route output changed from the injected NOERROR chain to NXDOMAIN. This
checks the policy rewrite before the encoder can mask it by dropping a
reply.

```sh
tools/reference/capture_cname_policy.sh
tools/reference/capture_cname_policy.sh --advanced
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-engine --test cname_policy --locked --offline
python3 tools/decision-coverage/s04_cname.py
```
