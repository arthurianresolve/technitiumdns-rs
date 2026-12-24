# Listener socket decisions on Linux

`S03-LISTENER-SOCKET-001` links S03 UDP request context to S04 listener
policy. The [observations](report.json) support four candidate pairs in
[socket_matches](../../../crates/tdns-policy/src/selector.rs#L70). Independent
review of the mapping, application observations and skipped-value reasoning
remains open. Accepted credit is zero.

The [mapping review](../current-refresh-1773846f/MAPPING-DISPOSITIONS.md)
identifies one live CFG (`0xe9e18a46b7e88497`) and one zero-counter placeholder.
Physical record 24216 starts at counter 45797 and contains seven counters.
The [build](../current-refresh-1773846f/build.json) and
[ordinary binary](../multi-interface-udp/report-after-client-admission.json)
share runtime commit `1773846f0769d4642aa1a82e06cb0e51c7d38d47`.
Each instrumented process observed one invocation. Ordinary processes
provided separate application checks and contributed no counters.

## Inputs and outcomes

The [fixture](../../../tools/reference/s03_listener_socket_cases.py) defines
one socket rule, a fallback for both client networks, and a TXT report for
`policy.lab.example.com`. Each listener uses port 54053 on the loopback
address of its family. Actual IPv6 scope is zero. Each row ran twice in
each role in a private loopback namespace. A dash means no evaluation.

| Case | Rule endpoint | Reported group | Port nonzero | Port differs | IPv6 equal | Scope equal |
|---|---|---|---|---|---|---|
| port-any | 127.0.0.1:0 | selected | F | – | – | – |
| port-wrong | 127.0.0.1:54054 | fallback | T | T | – | – |
| port-equal | 127.0.0.1:54053 | selected | T | F | – | – |
| ipv6-equal | [::1]:54053 | selected | T | F | T | T |
| ipv6-ip | [::2]:54053 | fallback | T | F | F | – |
| ipv6-scope | [::1%1]:54053 | fallback | T | F | T | F |

Pair port-wrong with port-any and port-equal respectively. For the first
pair, both configured ports differ from 54053. Pair ipv6-equal with ipv6-ip
and ipv6-scope respectively. For the address pair both scopes are zero.
These pure comparisons propose fixed inputs for the skipped operands.
The observed counters stay at [0, 0]. Each target and decision changed.

All 24 processes returned the expected TXT, TTL 30, flags 0x8100 and exact
source endpoint. Received, dispatched and replied each rose from zero to
one. All other UDP counters stayed zero. The observer checked 100 ms of
silence, clean exit, unchanged policy and UDP/TCP rebinding. The verifier
derives allowed packet hashes from the question and expected TXT, including
literal owners and compressed suffixes. It also checks repeat and role
agreement. The [run record](validation.json) includes the first collector
failure before any query. Passing tuples to Python socket calls fixed it.

## Reproduction

Use the two executable digests in the report. The collector requires Linux
user and network namespaces and the build's pinned LLVM tools. Use a fresh
work directory and keep captures outside Git.

```sh
python3 tools/decision-coverage/s03_listener_socket.py "$WORK" --instrumented "$COVERED" --ordinary "$ORDINARY"
python3 tools/reference/verify_s03_listener_socket.py "$WORK/report.json" --work "$WORK" --binary "$COVERED"
python3 tools/reference/verify_s03_listener_socket.py
python3 -m unittest discover -s tools/reference -p test_s03_listener_socket.py
```

The raw audit reconstructed twelve LLVM exports from individual profiles
and checked all 24 wire records. The offline check verifies the submitted
summary and bindings. The six cases lack a pinned original-server comparison.
IPv4 returned equality, family patterns, other compiled sites, multi-interface
link-local behavior and Q045 approval remain separate. Count the shared helper
once across S03 and S04. No critical denominator or percentage follows.
