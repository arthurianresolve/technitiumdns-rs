# Original resolver admission across policy views

`S05-ADMISSION-001` and the same-view disconnect portion of
`S05-ADMISSION-002` (Q025) have paired original-server observations with two
Advanced Forwarding policy views. The isolated .NET process used one CPU,
one resolver worker and a 50-entry bounded queue. Two client source addresses
selected distinct groups and UDP peers. The pinned app recorded a private
`/32` shadow subnet for each source and no public ECS option.
[Forward inputs](resolver-view-admission-inputs.json) · [Forward reference](resolver-view-admission-reference.json) ·
[Reverse inputs](resolver-view-admission-reverse-inputs.json) · [Reverse reference](resolver-view-admission-reverse-reference.json)

View 0 held `held0.lab.example.com` at `127.0.0.11:53011`, then filled the
queue with 50 other names. The original task map held 51 entries and the
channel reader counted 50 queued items. A same-view TCP caller sent the held
name from `127.0.0.31`. The app recorded its route to view 0's peer before
the client closed, 13–16 ms after starting. No reply was available at close.
After the 1,000 ms client deadline, the map still held 51 entries and the
queue still held 50; neither peer saw a new question in the quiet checks.

View 1 then asked for the same held name
from `127.0.0.32`. The app selected `127.0.0.12:53012` for that request,
but the client received no reply through a 1,300 ms window. Neither peer
received a new question during the 50 ms quiet checks. The task map and
queue counts remained 51 and 50. The comparator checked the transmitted
view 1 query's source address, DNS ID, held name, flags and EDNS payload.

After the held peer answered, all 50 queued questions reached view 0's peer.
The map and channel then both reached zero. A retry of the excluded question
from the same view 1 socket reached view 1's peer and returned
`192.0.2.2`, TTL 60. View 0's peer supplied `192.0.2.1`; changing the
retry peer label while retaining the answer failed the comparator. All 54
route traces, 51 view 0 peer questions, the view 1 retry question, and the
client retry wire were checked against the pinned inputs. The canceled TCP
query's source, DNS ID, held name, flags and two-byte frame were checked
separately.

The reverse trial used view 1 as the held worker and sole queue owner.
View 1's same-name TCP caller closed before its deadline; the worker and
queue remained occupied after that deadline. View 0's same-name request
then selected `127.0.0.11:53011`, received no reply at capacity, and reached
that peer only after the drain and retry. The retry returned `192.0.2.1`,
while view 1's held and queued work used `127.0.0.12:53012` and
`192.0.2.2`. The comparator checked all 54 route traces and both peer
identities in each direction.

Two paired captures per direction used eight independent processes. The
forward runs used `1044350`, `1044373`, `1044680` and `1044703`; the reverse
runs used `1044513`, `1044536`, `1044847` and `1044870`. Each direction
produced identical normalized reports in its two paired captures. Adding
explicit active-view fields to the forward report preserved every prior
shared observation. Across both directions, queue fill took 8–14 ms, TCP
close took 13–21 ms, and the no-reply window measured 1,298–1,302 ms.
Eleven negative controls failed in each direction, including a
missing canceled-caller route, changed TCP frame, hidden task after close,
wrong cross-view route, false drop, occupied task after cleanup and reused
process. Earlier commands that exited with a missing or outdated comparator
left their raw observations in ignored `run.aU3i4A` and `run.t6uFAA`.
Both were reprocessed after the comparator was corrected. They were harness
failures, not original-server failures.

The pinned server's [task key and queue path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5023)
and the app's [group forwarding selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L214)
provide the source boundary. This trial measures one saturated view, one
same-view caller disconnect and one excluded view in both arrangements.
It does not settle all-waiter cancellation, waiter limits, encrypted
transports or Rust candidate parity. Q025 and S05 resolver selection remain
open.

## Rust candidate capacity boundary

The production peer forwarder now shares one active semaphore, waiter
semaphore and cache budget across selected route peers. In the controlled
`s05_admission_002_distinct_peers_share_the_active_worker_limit` test, peer A
held the only active worker. A request routed to peer B produced zero peer B
packets during a 50 ms hold. Once peer A replied, peer B received its own
query and completed; both answers entered the shared bounded cache under
distinct peer keys. This verifies the active-slot boundary for two Rust
route peers. It does not reproduce the original 50-entry queue, cross-view
overload drop, or same-view TCP disconnect schedule above. Q025 stays open.

The newer [work-admission candidate](RESOLVER-ADMISSION.md#rust-candidate-work-admission)
reserves 50 queue positions per active slot across views. Its full-queue
test rejects a key in a second namespace and confirms retry after drain.
The earlier [daemon adapter test](RESOLVER-ADMISSION.md#rust-candidate-work-admission)
maps `Busy` to a packet drop through the dispatcher. The production replay
below adds both full-queue route directions.

## Production daemon cross-view replay

The [fresh-daemon tests](../../crates/tdnsd/tests/resolver_view_admission.rs)
now run both pinned directions with one active resolver slot, 50 queued keys,
128 waiter permits and a 1,000 ms DNS request deadline. The daemon keeps its
default 16-per-source ingress bound; the isolated replay sets
`--dns-slots-per-peer 64` so 51 concurrent requests from the reference's one
`/32` client address reach the resolver. A separate TCP positive control
bound to that address reaches the selected view peer and receives its answer
before the saturation phase. This control is candidate-only and is kept out
of the pinned route-count comparison.

In each direction, the held question and all 50 drained names reached only
the active view's controlled peer. The canceled same-view TCP caller closed
before its one-second deadline; neither peer saw an extra question after
the later observation window. The other `/32` client's same-name request
received no reply through 1,300 ms and did not reach its selected peer while
the queue was full. After release and drain, retrying from that same socket
reached only the other view's peer and returned the pinned view-specific A
answer under the retry ID. Both directions passed in four fresh daemon runs
each. The first attempted test run failed because the harness resolved a
compile-time-relative fixture path against `CARGO_MANIFEST_DIR`; using
`include_str!` corrected that test-only path error.

The daemon test observes peer packets and client replies, not the original
app's route observer, the daemon's internal task map, queue occupancy or
resident memory. It does not reproduce the original 54 route traces or
measure the precise TCP close time. Full Q025 and S05 acceptance remain open
for those observations, all-waiter cancellation, encrypted transports and
the original independent waiter limit.
The default 16-slot per-kernel-peer ingress limit would stop this 51-request
same-source trial before resolver queue saturation. Its separate
[default-bound regression](RESOLVER-ADMISSION.md) and
[deviation entry](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
keep that deliberate resource-bound difference visible.

```sh
bash tools/reference/capture_resolver_views.sh --admission
bash tools/reference/capture_resolver_views.sh --admission-reverse
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_view_admission
```
