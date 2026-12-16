# Original resolver admission across policy views

`S05-ADMISSION-001` (Q025) has a paired original-server observation with two
Advanced Forwarding policy views. The isolated .NET process used one CPU,
one resolver worker and a 50-entry bounded queue. Two client source addresses
selected distinct groups and UDP peers. The pinned app recorded a private
`/32` shadow subnet for each source and no public ECS option.
[Inputs](resolver-view-admission-inputs.json) · [Paired reference](resolver-view-admission-reference.json)

View 0 held `held0.lab.example.com` at `127.0.0.11:53011`, then filled the
queue with 50 other names. The original task map held 51 entries and the
channel reader counted 50 queued items. View 1 asked for the same held name
from `127.0.0.32`. The app selected `127.0.0.12:53012` for that request,
but the client received no reply through a 1,300 ms window. Neither peer
received a new question during the 50 ms quiet checks. The task map and
queue counts remained 51 and 50. The comparator checked the transmitted
view 1 query's source address, DNS ID, held name, flags and EDNS payload.

After the held peer answered, all 50 queued questions reached view 0's peer.
The map and channel then both reached zero. A retry of the excluded question
from the same view 1 socket reached view 1's peer and returned
`192.0.2.2`, TTL 60. View 0's peer supplied `192.0.2.1`; changing the
retry peer label while retaining the answer failed the comparator. All 53
route traces, 51 view 0 peer questions, the view 1 retry question, and the
client retry wire were checked against the pinned inputs.

Two complete paired captures used four independent processes (`1042770`,
`1042793`, `1042931`, `1042954`) and produced identical normalized reports.
The replacement report adds the checked overflow query; every shared field
matched the earlier paired report. Queue fill took 8–11 ms; the no-reply
window measured 1,301–1,303 ms. Eight negative controls failed as intended:
wrong route, wrong overflow question, wrong retry peer, missing queued
question, false drop, occupied task after cleanup, wrong retry answer and
reused process. The initial capture command exited after collecting its
raw observations because the comparator file had not yet been added. Those
observations remain in the ignored `run.aU3i4A` directory and were
successfully reprocessed before the two complete runs.

The pinned server's [task key and queue path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5023)
and the app's [group forwarding selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L214)
provide the source boundary. This trial measures one saturated view and one
excluded view. It does not settle cancellation, waiter limits, the reverse
capacity arrangement, encrypted transports or Rust candidate parity. Q025
and S05 resolver selection remain open.

```sh
bash tools/reference/capture_resolver_views.sh --admission
python3 -B tools/reference/verify_evidence.py
```
