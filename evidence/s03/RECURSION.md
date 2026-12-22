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
