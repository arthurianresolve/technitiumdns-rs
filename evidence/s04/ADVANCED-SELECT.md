# S04 original Advanced Blocking selector

Two independent pinned Advanced Blocking processes imported each synthetic
configuration via `InitializeAsync`. They used controlled client, listener,
DoT and DoH metadata. The probe observed the original selected group and
called the application's allow and block handlers. For a blocked name it
serialized the application's DNS reply and read the TXT source label back.
[Input cases](advanced-select-inputs.json) · [Reference observations](advanced-select-reference.json)

| Variation | Observed selection |
| --- | --- |
| Overlapping IPv4 and IPv6 | The longest same-family client prefix wins when a listener rule does not match. The mapped IPv4 client did not match a native IPv4 rule. |
| Same listener address and matching port | The first matching entry wins. A zero-port entry wins over the exact port when declared first. Reversing the declaration order changes the selected group. |
| Port or address changed separately | A changed port can match the address's zero-port entry. Changing the address fell back to the client group in the recorded case. |
| DoT and DoH host metadata | Matching host rules precede socket-address rules. Host comparison ignores ASCII case. A different host or port can fall back to the IP endpoint and then the client prefix. |
| Same name, different client groups | The narrow IPv4 group allowed the descendant. The broad IPv4 group returned its blocking report for that same name. |

All 36 observations matched across processes 342198 and 342213. The
comparator rejected a changed group with the same TXT response and reuse of a
process. The first exploratory config omitted required empty list arrays and
failed initialization. The corrected original config supplies those arrays.
This probe controls listener metadata without starting a DoT or DoH service.
It covers the selector and an explicit allow rule.

## Rust replay

The Rust policy selector matches all 36 original group selections. The replay
passes the declared host, numeric listener and client network separately. It
keeps IPv4-mapped clients in their original address family and applies host
before socket before network selection. The result is a group identifier.
The [daemon replay](ADVANCED-DAEMON.md) checks five of these cases over
loopback and compares a separate set of group-specific wire answers.

## Scoped IPv6 listener

`S04-LISTENER-001` through `004` hold the client and configured listener
fixed. The first request matches the address, scope ID and port and selects
the listener group. The next three requests change one of those values at a
time. Each selects the client's `narrow6` group and the original TXT reply
attributes the block to that group. Processes 676568 and 676601 agreed on
all four rows. Processes 677647 and 677662 reproduced the comparison file
byte for byte. The comparator rejected a changed group with an unchanged
TXT report and reuse of a process. [Inputs](advanced-select-ipv6-inputs.json) · [Paired reference](advanced-select-ipv6-reference.json)

The MSRV test replays the group decision with a `SocketAddr` that preserves
the numeric IPv6 scope ID. The daemon replay also matched all four reports
over both UDP and TCP in a private Linux namespace. It holds the bound
endpoint fixed and changes the configured rule. It maps the reference scope
to the kernel's loopback interface ID and admits only the synthetic IPv6
client to avoid conflating the selector with the recursion ACL.

At `5a18dfe` the optional collector used nightly `2026-11-09` and LLVM
23.1.5 to observe one `socket_matches` call per case. It measured eligible
independence pairs `001`/`002` for address and `001`/`003` for scope. The port
control `004` skipped both IPv6 comparisons. The collector rejected six
controls, and replay regenerated the report byte for byte. The result
covers these two IPv6 conditions in the test build. [Decision record](advanced-select-ipv6-decisions.json)

```sh
bash tools/reference/capture_policy_lists.sh --advanced-select
bash tools/reference/capture_policy_lists.sh --advanced-select-ipv6
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-policy --test selector --locked --offline
bash tools/transport/check_scoped_listener.sh
python3 tools/decision-coverage/s04_listener.py
```
