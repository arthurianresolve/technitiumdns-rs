# S05 two-client multi-target sharing

The pinned [DnsServer resolver task path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5083)
and [concurrent conditional forwarder path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5640-L5716)
were exercised together with the original Advanced Forwarding app. The
[inputs](resolver-multi-target-sharing-inputs.json) hold two UDP targets and
stagger two EDNS clients by 400 ms. The server uses a 1,000 ms client wait
and a 4,000 ms forwarder timeout. The synthetic peer returns one A record
only after the first client receives its timeout reply. The
[runner](../../tools/reference/ResolverViews/ResolverMultiTargetSharing.cs)
checks the four loaded assembly digests in a fresh network namespace.

The [normalized report](resolver-multi-target-sharing-reference.json) records
two captures of each client-address schedule. In `run.UmxPxu` and
`run.MCPrfm`, all four processes per run had distinct IDs; the independent
normalized reports have the same SHA-256,
`73faa54d203f94ffad3b2f136f6f39271bcb59a326512404e9ef1636b1065f59`.
The report's input and output group digest is
`2182ca74f234be7d2ef12c7091a46c8e2e8e5de141790335a4480a878ebf1841`.
The [comparator](../../tools/reference/compare_resolver_multi_target_sharing.py)
checks client, upstream and synthetic reply wire bytes, route attribution,
private shadow markers, timing classes, reflected pending-worker counts and
peer request counts. It rejects five mutation controls.

| Clients in one named group | Pending workers at first timeout | Peer queries before release | Second client | Warm observation |
| --- | ---: | --- | --- | --- |
| Same IP, different ports | 1 | one per peer | A `192.0.2.12`, TTL 60 | same A, zero peer queries |
| Different IPs | 2 | two per peer | A `192.0.2.12`, TTL 60 | missing by design |

Both first clients received SERVFAIL with EDE 0 and the pinned waiting text.
The second client was still pending at that point. The different-IP clients
had private shadow markers `/32` for their own addresses, although both
selected the same named group and the same two UDP endpoints. Their upstream
queries had the same question and EDNS shape apart from transaction IDs.
That observation supports a private-view work boundary; it does not prove
which internal field caused the two workers.

The different-IP warm state is **missing evidence**, not a measured zero.
Earlier disposable probes queried the timed-out or surviving client after
the second answer. Some runs saw a warm A with no further peer traffic;
others saw another timeout and one new query per peer. Those raw failed
observations remain ignored under `.reference/resolver-multi-target-sharing-runs/`.
The final different-IP schedule ends after the second client's answer. The
same-IP schedule retains its deterministic warm read and zero-peer window.
An initial runner build failed on a local variable name collision, and the
first comparator invocation lacked its script; those failed runs also remain
under the ignored capture directory and received no acceptance credit.

The Rust [route-wide flight key](../../crates/tdns-resolver/src/lib.rs) includes
each selected target's namespace, address, protocol and TLS trust identity,
plus the complete original unsigned A query apart from ID. The
[daemon replay](../../crates/tdnsd/tests/forwarding_config.rs) observes one
query per peer for two clients on the same loopback IP and two queries per
peer for clients on different configured `/32` networks. The first client
receives the pinned waiting EDE, and the later client receives the released
A under its own ID. Candidate warm reads work in both schedules; only the
same-IP warm outcome is matched to stable original evidence. The candidate
uses its fixed three-second client deadline, so this is not a matched
millisecond timing comparison.

These observations support the route-wide sharing and private-view isolation
candidate. They do not close Q025 or Q026: full work admission, other EDNS
shapes, transport combinations, cancellation and all-client-expiration
schedules remain open. S05 acceptance remains open.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target-sharing
bash tools/reference/capture_resolver_views.sh --multi-target-sharing
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_sharing_001_multi_target_daemon
```
