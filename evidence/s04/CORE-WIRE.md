# S04 core policy wire reference

For `S04-LISTS-001`, two independent pinned-server processes served the same
synthetic list over loopback UDP and TCP in fresh network namespaces. The
isolated server used core NXDOMAIN blocking, TTL 30, DNSSEC and reporting off,
and recursion enabled for the controlled clients. The fixture only queries
names that the list blocks. [Input cases](core-wire-inputs.json) · [Wire observations](core-wire-reference.json)

Both original processes returned exact matching packets for all five inputs.
The SOA owner is the parent of the most specific blocked name. It is the root
for the single-label rule. The SOA uses `fixture.example` and
`hostadmin.fixture.example`. The reply keeps the original query name and case,
clears CD and includes the configured EDNS payload size only for EDNS inputs.
The comparator rejects a changed packet byte and reuse of a process identity.
Raw captures remain under the ignored reference run directory.

The first probe rejected the sender because it used reference equality for
`IPEndPoint` objects. Comparing endpoint values corrected the observer.
The two retained reference processes were 321178 and 321223.

```sh
tools/reference/capture_policy_lists.sh --core-wire
```
