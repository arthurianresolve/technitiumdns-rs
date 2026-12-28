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
plus the unsigned A query apart from ID, with the limited EDNS payload
normalization described below. The
[daemon replay](../../crates/tdnsd/tests/forwarding_config.rs) observes one
query per peer for two clients on the same loopback IP and two queries per
peer for clients on different configured `/32` networks. The first client
receives the pinned waiting EDE, and the later client receives the released
A under its own ID. Candidate warm reads work in both schedules; only the
same-IP warm outcome is matched to stable original evidence. The candidate
uses its fixed three-second client deadline, so this is not a matched
millisecond timing comparison.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target-sharing
bash tools/reference/capture_resolver_views.sh --multi-target-sharing
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_sharing_001_multi_target_daemon
```

### Client EDNS payload normalization

The [mixed-payload inputs](resolver-multi-target-edns-sharing-inputs.json)
send the same unsigned A question from two sockets on one private `/32`.
The first advertises EDNS UDP payload 1232; the second advertises 1400 and
joins 400 ms later. The pinned server sent one 1232-byte-payload query to
each peer and retained one worker when the first client timed out. The first
reply was SERVFAIL with EDE 0; releasing peer 1 then gave the second client
`192.0.2.12` at TTL 60. Both client replies advertised 1232. There were no
additional peer queries before release. This measures a safe sharing case
where both client limits meet the server's 1232-byte limit.

Two isolated captures under ignored `run.yG9Xvk/` and `run.LHl19n/` used
four distinct .NET processes. Their [normalized reports](resolver-multi-target-edns-sharing-reference.json)
have the same SHA-256
`68d6aefa413abecf0f025976475d9daf3e45c96289fc4e3bcf1038b3b28f8c8f`.
The comparator checks exact client, upstream and synthetic reply packets,
private routing, worker and peer counts, assembly digests and process
independence. Seven negative controls were rejected for their intended
reasons in both preserved raw capture sets, and each regenerated report
retained the frozen SHA-256 above. The first script run
captured valid raw observations but exited because the comparator did not
yet exist; it was retained under the ignored capture directory and then
passed the completed comparator. A repeat of the earlier two-client fixture
under `run.XgWCnG/` produced its unchanged normalized digest.

The first Rust daemon replay failed because the second EDNS payload created
another route worker. The route-wide key now clamps only a client EDNS
payload at or above the server limit to that limit before comparing unsigned
A requests. The shared reply is shaped for the joining client. The wire
regression keeps smaller payloads, other EDNS options and DO distinct. The
corrected daemon replay receives one query at each peer and the selected A
answer under the second client's ID. Its client timeout is three seconds,
so the reference's one-second timing class is not claimed as an exact match.
The measured workload and response fields match; other EDNS shapes and route
changes remain open. The [candidate regression record](resolver-multi-target-candidate-regression.json)
retains the failing and corrected test results.

### Distinct opaque EDNS options

The [source-bound input](resolver-multi-target-option-sharing-inputs.json)
sent two same-view, same-name A queries from the same loopback address, with
different opaque option codes and values. The [pinned-original report]
(resolver-multi-target-option-sharing-reference.json) repeats the schedule in
two fresh .NET processes. Each original run observed one pending worker and
one query per peer. Both outgoing peer queries omitted the client options.
The first caller received SERVFAIL with only EDE 0; the second received
`192.0.2.12` at TTL 60 with no unknown option echoed. The report binds
DnsServer commit `9c161760`, TechnitiumLibrary commit `e977ca5c`, the original
DnsServer, TechnitiumLibrary, ApplicationCommon and Advanced Forwarding
assembly digests, and exact capture and comparator source hashes.

The Rust full-daemon regression
(`s05_sharing_001_multi_target_daemon_keeps_distinct_edns_options_separate`)
observes a separate upstream query for each client option, preserves the exact
option code and value, and returns the second peer's distinct answer to the
second client after the first client's timeout. This is an intentional
compatibility difference: Rust preserves opaque client EDNS state and keeps
it outside the shared-work boundary. The original observation shows that the
pinned server strips those options before upstream dispatch and shares this
schedule. Independent compatibility review, signed-request parity and an
original-server same-client policy-view comparison remain open. The
[candidate record](resolver-multi-target-option-sharing-candidate.json)
binds the passing Rust 1.99.1 regression to source commit `a36d83c3` and the
exact original input and report digests.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target-option-sharing
python3 -B tools/reference/test_compare_resolver_multi_target_option_sharing.py
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config \
  s05_sharing_001_multi_target_daemon_keeps_distinct_edns_options_separate \
  -- --exact --test-threads=1
python3 -B tools/reference/verify_evidence.py
```

The full offline evidence verifier currently stops earlier at the integrated
forwarder record because its runtime-source binding is stale; this option
report's comparator tests pass independently.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target-edns-sharing
bash tools/reference/capture_resolver_views.sh --multi-target-edns-sharing
bash tools/reference/capture_resolver_views.sh --multi-target-sharing
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test forwarding_config s05_sharing_001_multi_target_daemon --locked
```

These observations support route-wide sharing and private-view isolation.
The earlier Q025 and Q026 answers remain recorded in [EXIT.md](EXIT.md);
their integrated S05 rerun is open. Full work admission, other EDNS shapes,
transport combinations, cancellation and all-client-expiration schedules
still need review. S05 acceptance remains open.
