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

```sh
tools/reference/capture_policy_lists.sh --advanced-select
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-policy --test selector --locked --offline
```
