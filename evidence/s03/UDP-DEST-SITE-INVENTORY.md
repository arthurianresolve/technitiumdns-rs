# S03-UDP-DEST · Linux decision-site inventory in progress

> **Evidence boundary:** the table below describes the pinned `ba968930…`
> test-build inventory, not the current-source release inventory. The older
> `current/faults.json` and `current/pktinfo.json` observations use binary
> `493e7061…` and map `1e174e14…`; they cannot be combined with the
> `2a8b119e…` release mapping or the later `caff4a41…` current-source build.
> D04, D07 and D10 now have current-source candidate pairs in the
> [edge release record](udp-destination-edge-current.json), pending
> independent review and carrying no MC/DC credit.

This inventory covers the project-owned Linux `tdns-transport` destination
adapter at crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`.
It is a source-to-branch-map seed for the default-feature, nightly
test build in [the attributed observations](udp-destination-decisions-25cdaf3.json).
The [normalized branch records](udp-destination-site-map-25cdaf3.json) bind
all ten rows to that build's binary, individual profiles and coverage exports.
It is **not** a release denominator. The two cases use distinct passing socket
tests, one wildcard IPv6 and one concrete IPv4, from the same binary. Counts
below are LLVM true/false branch counts for those two individual profiles.

| Site | Rust occurrence | Wildcard | Concrete | Evidence state for the pinned test build |
| --- | --- | --- | --- | --- |
| `S03-UDP-DEST-D01` | `Destination::new`, `udp_destination.rs:18`, bound unspecified | 1/0 | 0/1 | Eligible test-build singleton and attributed daemon release pair; independent review pending |
| `S03-UDP-DEST-D02` | `Destination::receive`, line 29, bound unspecified | 3/0 | 0/4 | The daemon matrix attributes the first receive and checks every poll against the immutable binding. Independent review pending. |
| `S03-UDP-DEST-D03` | `Destination::send`, line 44, bound unspecified | 1/0 | 0/1 | Eligible singleton pair; independent review pending |
| `S03-UDP-DEST-D04` | `Destination::send`, line 49, short send | 0/1 | 0/1 | Uncovered: no short-send observation |
| `S03-UDP-DEST-D05` | `receive_with_destination`, line 98, `MSG_TRUNC` | 0/1 | 0/0 | The daemon matrix isolates one MSG_TRUNC evaluation per process. Independent review pending. |
| `S03-UDP-DEST-D06` | `receive_with_destination`, line 135, link-local scope | 0/1 | 0/0 | The daemon matrix compares loopback and scoped link-local IPv6 in an isolated namespace. Independent review pending. |
| `S03-UDP-DEST-D07` | `receive_with_destination`, line 148, unspecified local IP | 0/1 | 0/0 | Uncovered: only concrete destinations observed |
| `S03-UDP-DEST-D08` | `receive_with_destination`, line 148, multicast local IP | 0/1 | 0/0 | The daemon compares specified IPv4 unicast and multicast destinations. Independent review pending. |
| `S03-UDP-DEST-D09` | `receive_with_destination`, line 158, read `WouldBlock` retry guard | 1/0 | 0/0 | The daemon isolates a unicast read retry and the invalid multicast destination exit. Independent review pending. |
| `S03-UDP-DEST-D10` | `send_from_destination`, line 230, write `WouldBlock` retry guard | 0/0 | 0/0 | Uncovered in these cases |

The test binary's LLVM branch map does not assign condition records to every source
decision. The Linux paths at lines 60, 106–117, 121–147, 156–159, 190–228
and 228–231 include address-family and control-message patterns, `Option` and
`Result` exits, `?` propagation, and error arms that require separate source
review and attribution. They remain **unsupported or unmapped**, not absent
from the denominator. The non-Linux `cfg` implementations belong to their
own declared configurations. Before a full-coverage claim, reconcile every
compiled mapping against these source paths, execute isolated cases for both
outcomes of each feasible condition, and record independently reviewed gaps
for paths that cannot be exercised. A reviewed gap earns no coverage credit.

The [critical status](critical-coverage-status.json) therefore remains
unmeasured across all six S03 scope rows.
The D02/D05 harness compiles the pinned adapter source into a development-only
binary and calls `Destination::receive` once per case. Wildcard and concrete
IPv4 sockets returned the expected payload, peer and local address; a third
case observed `InvalidData` for a truncated wildcard packet. Two separate
runs produced the same single-evaluation branch counts. This
does not identify the occurrence in the measured `tdnsd` binary and adds no
daemon release coverage credit. Raw profiles and exports remain in the
ignored `.reference/s03-udp-receive.zctu5axg` run directory. Reproduce with
`python3 tools/decision-coverage/s03_udp_destination_single.py`, then pass
its printed directory to the same script with `--replay` to recompute all six
profiles from the retained binary.
The separate [nightly release mapping](release-instrumentation-a7dd593.json)
emitted the same ten line and column locations. Its `--help` profile did not
exercise this adapter, and neither build provides a complete critical
denominator.

[Pinned `tdnsd` release observations](udp-destination-daemon-pairs-804d233.json)
exercise a local `example.test A` query against wildcard and concrete IPv4
listeners in separate daemon processes, twice each. Both modes returned a
30-byte REFUSED response with the request ID and question intact, from the
queried loopback address and port, and exited cleanly. The binary SHA matches
the nightly release instrumentation record. The daemon's compiled
`Destination::send` occurrence at D03 evaluated once per case, yielding 1/0
versus 0/1 in each repeat: one eligible daemon release pair pending review.
`Destination::new` at D01 evaluated **twice** per process (2/0 versus 0/2):
`bind_dns` validates the socket and `serve_datagrams` constructs its own
destination. The [call-site replay](udp-d01-callsite-pair-d43ed0b.json) shows
one execution at each of those two source calls in every raw profile, and the
pinned source has exactly those two calls. Both use the same UDP socket, so
each invocation changes from wildcard to concrete with the case while the
other inputs remain fixed. This supplies one eligible daemon release D01 pair
pending independent review. The later [daemon matrix](RELEASE-SOURCE-CLASSIFICATION.md)
attributes D02 across repeated polls, D05 with an oversized datagram and D06
with two local IPv6 destinations.

The [admission trials](daemon-admission.json) pair
`S03-ADMISSION-DESTINATION-UDP-UNICAST` with
`S03-ADMISSION-DESTINATION-UDP-MULTICAST`. Each sends a single query to
the wildcard socket. D07 is false in both cases. D08 changes from false to
true, and only unicast receives a reply. D09 records one retry in each case.
Its only false result comes from the multicast rejection. The verifier
checks the matching invalid-data exit in `serve_datagrams` and compares
that invocation with the sole unicast retry. D04, D07 and D10 were open
in that historical release cohort. Boundary trials in
[current/faults.json](current/faults.json) and
[current/pktinfo.json](current/pktinfo.json) isolate D04/D10 with synthetic
syscall results and D07 with simulated packet information. Their profiles bind
to binary `493e7061…` and map `1e174e14…`; they do not supply coverage for the
`2a8b119e…` release-pair evidence or the later `caff4a41…` current-source
release record. The separate [current-source edge record](udp-destination-edge-current.json)
now recaptures those three sites against the later binary and current-source
mapping. It records six candidate pairs with zero MC/DC credit, pending
independent review. The old D07 control and simulated unspecified address are
both outside the IPv4 multicast range.
The former compound canonical-peer slot `106.0` is now two explicit source
decisions: an IPv6-family `let-else` and an IPv4-mapped `if let`. The former
let-chain skipped its mapped operand on IPv4, so the family pair had no fixed
mapped operand. Three default-feature release-daemon cases map the family
decision to false/true and the mapped decision to false/true at the same compiled
`canonical_peer` occurrence. See the [condition-pair evidence](canonical-peer-condition-pairs.md).
The three cases run against the current default-feature release daemon and
record both calls for the kernel peer and listener destination. Independent
pair review passed; the historical full-release denominator is
unchanged.
Run `python3 tools/decision-coverage/s03_daemon_udp_destination.py` and replay
the printed run directory with `--replay`. Raw profiles remain ignored under
`.reference`; the committed record is normalized synthetic evidence only.

## Current-source release requalification

The [current-source record](udp-destination-daemon-current.json)
was recaptured at `64530ae2` after the source at `86f043a2` became stale.
The replaced JSON record is preserved in
[the `86f043a2` archive](udp-destination-daemon-current-86f043a2.json); the
earlier `f9a82a1a` record remains documented separately. The historical
`86f043a2` binary occupied the reusable target path and was replaced by the
new build, so that archive preserves its observations but cannot replay its
raw profiles against the former binary.
The new record builds default-feature `tdnsd` in optimized release mode with
isolated `nightly-2026-11-09` condition instrumentation. Incremental
compilation and release debug info are disabled to bound evidence-build
resources. Two independent wildcard and concrete IPv4 repetitions returned
the same 30-byte REFUSED response with the queried destination address and
port preserved as the reply source, and exited cleanly. The collector maps
current source lines and compiled occurrences D01–D03:
| Site | Wildcard | Concrete | Observations |
| --- | ---: | ---: | --- |
| D01 · `Destination::new` | 2/0 | 0/2 | Two evaluations per daemon in each repetition |
| D02 · `Destination::receive` | 3/0 | 0/3 | Three evaluations per daemon; individual invocation attribution remains open |
| D03 · `Destination::send` | 1/0 | 0/1 | One evaluation per daemon in each repetition |

Each row names one compiled occurrence across both listener modes and both
repetitions. These are candidate branch pairs only. LLVM emitted no MC/DC
records, independent review is pending, and this focused run is not the full
release denominator. The registered snapshot campaign passed at `d205ab35`
with `inputs=requalification_required`; its [replay record](replay-udp-destination-current-d205ab35.json)
identifies changed runtime, capture and verifier inputs. Confirmation replay
at `15a12ee8` passed with `unchanged_inputs`; its [record](replay-udp-destination-current-15a12ee8.json)
reports no input drift. After recapture at `64530ae2`, the baseline advanced
to `7546db5e`; the clean snapshot replay at `36b3e5f6` passed with
`unchanged_inputs` in the [current replay record](replay-udp-destination-current-36b3e5f6.json).
D04–D10, other compiled paths in the adapter,
source-only obligations and non-Linux configurations remain open. Replay the
committed record while its ignored binary and profiles are present with:

```sh
python3 -B qualification/s03_udp_destination_current_release.py \
  --replay evidence/s03/udp-destination-daemon-current.json
```

### Current-source edge cases

The [edge release record](udp-destination-edge-current.json) uses the same
current-source release binary (`283b089a…`, source commit `64530ae2…`) and
maps D04, D07 and D10 to their compiled occurrences. It contains two isolated
repetitions per site:

| Site | Control and changed input | Branch counts by case | Observed reply |
| --- | --- | --- | --- |
| D04 · short send | Full `sendmsg` result vs. a synthetic one-byte result | Full `0/1`; short `1/0` | Full result returned the exact REFUSED reply; short result returned none |
| D07 · unspecified destination | Packet information `127.0.0.1` vs. `0.0.0.0` | Loopback `0/1`; unspecified `1/0` | Loopback returned the exact REFUSED reply; unspecified returned none |
| D10 · WouldBlock guard | Synthetic `EIO` vs. `EAGAIN` | EIO `0/1`; EAGAIN `1/0` | Neither run returned a reply |

All six pairs name the same compiled occurrence within each pair. The inputs
are synthetic syscall results or packet information. LLVM emitted zero MC/DC
records; these are candidate pairs only and earn no accepted coverage credit.
The D10 EAGAIN observation records one intercepted `sendmsg` call and no
subsequent send or reply in the observation window. It proves the guard
outcome, not retry completion. The full S03 release denominator, other
adapter decisions, source-only obligations and non-Linux configurations
remain open.

Replay the normalized evidence while its ignored binary and profiles are
present with:

```sh
python3 -B qualification/s03_udp_destination_edge_release.py \
  --replay evidence/s03/udp-destination-edge-current.json
```

## Current-source release pair at `4689c2e4`

The [fresh current-source capture](udp-destination-daemon-current-4689c2e4.json)
uses the `4689c2e4` optimized default-feature daemon and its matching source
inventory. Two independent wildcard and concrete listener repetitions each
returned the exact 30-byte REFUSED response with the request ID and question
intact, from the queried loopback address and port. Four distinct raw profiles
were replayed against the recorded binary and LLVM exports.

| Site | Wildcard | Concrete | Release observation |
| --- | ---: | ---: | --- |
| D01 · `Destination::new` | 2/0 | 0/2 | Two evaluations per daemon; source flow attributes the calls to `bind_dns` and `serve_datagrams` on the same retained UDP listener |
| D03 · `Destination::send` | 1/0 | 0/1 | One evaluation per daemon |

The two rows are candidate release pairs only. The collector now requires the
inventory matching the build and verifies source commit, runtime source,
binary digest, inventory digest, and path on replay. Its ten focused controls
pass. Independent mapping and pair review remain pending; accepted pair credit
is zero. This focused wildcard/concrete capture does not close the multi-
interface Q045 comparison, D02 invocation attribution, the other adapter
decisions, the full S03 release denominator, or S03 acceptance.
