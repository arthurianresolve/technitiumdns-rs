# Current-source destination-selected authority views

At candidate `08d85b1866cbae9d9a79030115fa780aed112700`, the locked Rust 1.99.1
authority view suite passed all four library tests and all 18 daemon authority
tests. Executable identities and commands are in
[`build-environment.json`](build-environment.json).

The daemon cases verify destination-prefix precedence before client-prefix
selection, client-prefix tie breaking, declaration-order independence, default
selection for unmatched destinations, and isolation of a matched empty view.
The empty view refuses non-recursive lookup without leaking the default zone;
its permitted recursive miss reaches the controlled peer, and a warm repeat
uses the view-scoped cache. UDP checks cover IPv4 and IPv6 destinations and
reply sources. A TCP query verifies that listener destination context reaches
the same selector.

The [pinned-original source check](../destination-views-source-gap.md) found
that the core authority query uses one global zone tree and receives the client
address, not the listener destination. These tests support the candidate feature
and its isolation properties; they do not establish matched original-server
parity. Recursive peer-work coverage, publication comparison, independent review
and S06 acceptance remain open.
