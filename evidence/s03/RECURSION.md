# Q009 controlled dispatch review

Codex reviewed Q009 r2 on 2026-12-15 UTC. The tested implementation was
`d9d20cc5c5a9a734053afe33a28c72cfb21317c1` on Linux x86_64 with Rust 1.99.1
and the locked default workspace features. The question is resolved for the
controlled S03 dispatcher. S05 must rerun it against an upstream peer, and
S06 must repeat the miss and the local-answer path through the real authority.
S03 slice acceptance and critical decision coverage are separate.

| Case | RD | Observed permission and RA | RCODE | Correlated completed resolver entries |
| --- | --- | --- | --- | --- |
| S03-RECURSE-001 | True | True | NOERROR | 1 |
| S03-RECURSE-002 | False | True | REFUSED | 0 |
| S03-RECURSE-003 | True | False | REFUSED | 0 |
| S03-RECURSE-004 | False | False | REFUSED | 0 |

Each case used a fresh loopback UDP listener, an IN A query, a controlled
authority miss and an injected resolver that records entry synchronously.
The reply passed identifier, owner and question, RD, RA, AA, RCODE and
answer-count assertions. The observer separately recorded the permission
returned for the kernel peer. The authority event and resolver events were
reconciled after the reply and completed listener shutdown, within a
three-second test deadline. The allowed case disproved the zero-call claim.

A separate real request held its authority miss pending while the observer
snapshot contained zero resolver entries. Releasing the miss yielded the
correlated REFUSED response. The early snapshot yielded `Incomplete` and an
absent record yielded `Missing`. The three standard refusal trials used the
completed observation instead. Neither observer-control verdict earns
condition coverage.

```sh
cargo +1.99.1 test -p tdns-engine --test dispatch --locked --offline q009
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
```

All five Q009 tests and 51 workspace tests passed. The socket and observer
checks are candidate observations. The prerequisite pinned server logic places
its recursion refusal after authority lookup and is the parity reference for
the future integrated comparison. Reopen this question if resolver work can
outlive the request without tracking, permission or RD routing changes, or a
future attributed run conflicts with these results.
[Pinned Technitium dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2933-L2950)

## Pinned release daemon condition pair

The [001/002 and 001/003 daemon record](daemon-recursion-pair-e3ab05b.json)
uses the instrumented `tdnsd` release binary, one process per case and two
repetitions. All cases use a loopback client and controlled local UDP upstream.
With default permission, RD=1 returned the synthetic `192.0.2.53` A answer
and sent one upstream query; RD=0 returned REFUSED and sent none. An explicit
synthetic policy then allowed or denied the same loopback client with RD=1;
the allowed case returned the A answer with one upstream query, while the
denied case returned REFUSED with none. The compiled `route` occurrence at
`tdns-engine/src/lib.rs:372` evaluated RD and permission once per case. RD
flipped 0/1 versus 1/0 while permission was skipped for RD=0; permission
flipped 0/1 versus 1/0 while RD stayed fixed. Replay
raw profiles with `python3 tools/decision-coverage/s03_daemon_recursion.py --replay <printed-run-directory>`; raw profiles remain ignored under
`.reference`. Both pairs await independent review. The remaining recursion
source inventory and full release denominator remain open.

## Release daemon startup and dispatch pairs

The [startup pair record](recursion-start-pairs-d43ed0b.json) compares the
retained daemon profiles for a concrete listener without a resolver, a
default-loopback resolver, and explicit allow and deny client policies. Each
of six pairs uses distinct passing process profiles, one evaluation per case,
the same compiled occurrence across two repetitions, and the linked response
and upstream observations. It attributes these conditions:

| Source condition | Pair cases | Non-target control |
| --- | --- | --- |
| `dns.rs:681:28` · resolver present | no resolver / default resolver | Policy is absent in both; skipped `is_none()` is pure. |
| `dns.rs:681:44` · policy absent | explicit allow / default resolver | Resolver present in both. |
| `dns.rs:702:25` · dispatcher resolver selector | no resolver / default resolver | Same loopback request and listener. |
| `dns.rs:694:13` · client network match | explicit deny / explicit allow | Same resolver and otherwise empty policy group. |
| `dns.rs:697:21` · default-loopback operand | explicit deny / default resolver | Client list result false in both; loopback peer fixed. |
| `tdns-engine/src/lib.rs:244:35` · client allowed | explicit deny / explicit allow | Resolver present in both; skipped check is fixed. |

The no-resolver UDP case has no upstream counter; its record leaves that value
missing rather than calling it a measured zero. The explicit denial case has
a measured zero. All six pairs await independent review. Referral, resolver
availability after UDP admission and other source-only
paths remain open; the six-scope release denominator is still unmeasured.

## Resolver availability after client admission

The [availability pair record](recursion-availability-pairs-bee5a1e.json)
adds `S03-RECURSE-005`: the same RD=1 loopback A query under an explicit
allow policy, with no configured resolver. It returned REFUSED. The paired
`S03-RECURSE-001` policy case had a synthetic local resolver, returned the
expected A answer and measured one upstream request. The no-resolver case
has no upstream counter; the record leaves it missing, rather than calling
it a measured zero. Two repetitions and raw-profile replay attribute one
evaluation each of `dispatch`'s `self.has_resolver` operand at
`tdns-engine/src/lib.rs:244:46` and `route`'s later `!self.has_resolver`
guard at line 392. `allowed` stays true in both cases. These two pairs await
independent review and do not close the referral or source-only obligations.

## Default client loopback condition

The [loopback pair record](recursion-loopback-daemon-pair-ed0664f.json) adds
`S03-RECURSE-006/007` to the pinned release daemon. With the same wildcard
listener, default client policy, RD=1 query and local synthetic upstream, a
loopback peer received the expected A answer and sent one measured upstream
request. A nonloopback address assigned to this host, routed back to the same
host, received REFUSED and sent zero measured upstream requests. The collector
records only the address class; it confirms the self-route before starting
the daemon. Two independent repetitions attribute one evaluation per process
of `tdnsd/src/dns.rs:697:41`: `1/0` versus `0/1`. The client-list condition
is false and the default-loopback operand true in both cases. Replay the four
ignored raw profiles with
`python3 tools/decision-coverage/s03_daemon_loopback_policy.py --replay <run-directory>`.
The pair awaits independent review. Referral, `LookupResult` and source-only
paths remain open; the six-scope release denominator is unmeasured.
